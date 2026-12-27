//! Stage the initial, signed distributed barrier and its exact notification.
//!
//! This is a candidate transaction primitive, not a live admission path. The
//! caller owns the transaction and must roll back on every error or cancellation.
//! COMMIT must not be repeated after an unknown result. Neither this staged
//! value, a broker acknowledgement, nor any member row authorizes source writes.

use std::time::Instant;

use astral_db::{
    unified_governance_admission::GovernanceAdmissionError,
    unified_governance_fence::lock_fence_membership_in_transaction,
};
use astral_mq::{
    unified_governance_fence::{GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{
    AuthorizationId, FencePlan, FenceScope, SignedGovernanceAdmission,
};
use sha2::{Digest, Sha256};

use super::{
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority, UnifiedGovernancePreflightError,
};
use astral_db::unified_candidate::LockedGovernanceScope;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencePrepareError {
    #[error("the governance fence plan conflicts with the locked request or membership")]
    Conflict,
    #[error("the governance fence prepare outcome is unknown; reconcile before retry")]
    Unknown,
}

/// Information about uncommitted rows only. It is not a receipt or a permit.
pub struct UncommittedFencePrepare {
    batch_id: AuthorizationId,
    message_id: AuthorizationId,
    plan_digest: [u8; 32],
    wire_digest: [u8; 32],
}

impl UncommittedFencePrepare {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn wire_digest(&self) -> &[u8; 32] {
        &self.wire_digest
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Atomically stage PREPARING, its canonical scopes, every pinned member
    /// (including isolated ones), and the exact PREPARE outbox bytes under the
    /// same transaction as the previously evaluated governance scope.
    ///
    /// Lock order is existing actor/source scope, cluster, all members, new
    /// barrier, scopes, participants and outbox. Readers that start at the
    /// cluster must not subsequently lock actor/source scope. All writers and
    /// DDL paths must enforce this order and writer fencing before deployment.
    /// The caller must commit at most once and independently reconcile an
    /// unknown COMMIT, and must never wait for nodes while holding these locks.
    pub async fn stage_governance_fence_prepare(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        admission: &SignedGovernanceAdmission,
        context: &SessionFenceContext,
    ) -> Result<UncommittedFencePrepare, FencePrepareError> {
        let started = Instant::now();
        let result = tokio::time::timeout(self.limits.timeout, async {
            self.stage_governance_fence_prepare_inner(scope, trusted, plan, admission, context)
                .await
        })
        .await
        .unwrap_or(Err(FencePrepareError::Unknown));
        metrics::histogram!("astral_unified_governance_fence_prepare_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fence_prepare_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
        result
    }

    async fn stage_governance_fence_prepare_inner(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        admission: &SignedGovernanceAdmission,
        context: &SessionFenceContext,
    ) -> Result<UncommittedFencePrepare, FencePrepareError> {
        use FencePrepareError as Error;
        let signed = self
            .sign_governance_fence_plan(scope, trusted, plan, admission)
            .await
            .map_err(|error| match error {
                UnifiedGovernancePreflightError::Changed => Error::Conflict,
                _ => Error::Unknown,
            })?;
        let fence_verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        let governance_verifier = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        fence_verifier
            .verify_plan_admission(plan, &signed, &governance_verifier)
            .map_err(|_| Error::Conflict)?;
        let verified = governance_verifier
            .verify_locked(scope, trusted.request(), admission, self.limits.timeout)
            .await
            .map_err(|error| match error {
                GovernanceAdmissionError::Invalid | GovernanceAdmissionError::Conflict => {
                    Error::Conflict
                }
                GovernanceAdmissionError::Unknown => Error::Unknown,
            })?;
        let now = verified.checked_at();
        if Instant::now() >= trusted.gateway_deadline {
            return Err(Error::Conflict);
        }
        let notice = UnifiedGovernanceFenceNotice::new(
            plan,
            GovernanceFenceNoticePhase::Prepare,
            1,
            context,
            now,
        )
        .map_err(|_| Error::Conflict)?;
        let wire = notice.encode().map_err(|_| Error::Conflict)?;
        let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
        let message_id = notice.message_id();
        let membership = plan.membership();
        let material = &signed.governance_admission.material;
        let locked = lock_fence_membership_in_transaction(
            scope.transaction(),
            &self.database,
            plan.membership(),
            self.limits.timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let revision = locked.cluster_revision().get();
        let active = locked.active_barriers();
        if active >= 4096 || revision >= u64::MAX - 1 {
            return Err(Error::Conflict);
        }
        drop(locked);
        let tx = scope.transaction();
        let updated = sqlx::query("UPDATE unified_auth_gf_cluster SET barrier_count=barrier_count+1,revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count=? AND barrier_count<4096")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(revision).bind(active)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if updated.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        sqlx::query("INSERT INTO unified_auth_gf_barrier (batch_id,cluster_id,batch_digest,plan_digest,membership_generation,membership_digest,expected_nodes,scope_count,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,request_digest,admission_scope_id,admission_scope_digest,admission_decisions_digest,admission_observed_at,admission_issued_at,admission_valid_until,admission_signature,plan_signature,barrier_state,transition_generation,created_at,updated_at,action_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'PREPARING',1,?,?,?)")
            .bind(plan.batch_id().as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
            .bind(plan.batch_digest().as_slice()).bind(plan.digest().as_slice()).bind(membership.generation().get()).bind(membership.digest().as_slice())
            .bind(membership.members().len() as u16).bind(plan.scopes().items().len() as u16)
            .bind(material.actor.user_id.as_bytes().as_slice()).bind(material.actor.identity_card_id.as_bytes().as_slice())
            .bind(material.actor.user_card_id.as_bytes().as_slice()).bind(material.actor.tenant_id.as_bytes().as_slice())
            .bind(material.target_tenant_id.as_bytes().as_slice()).bind(signed.request_digest.as_slice())
            .bind(material.scope_id.as_bytes().as_slice()).bind(material.scope_digest.as_slice()).bind(material.decisions_digest.as_slice())
            .bind(material.observed_at).bind(material.issued_at).bind(material.valid_until)
            .bind(signed.governance_admission.signature.as_slice()).bind(signed.plan_signature.as_slice())
            .bind(now).bind(now).bind(trusted.request().gateway().context().issued_at_ms / 1000).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        // Preserve the signed ordinal and pinned member order. The two
        // bounded inserts avoid a round trip per scope and per participant.
        let batch = plan.batch_id();
        let cluster = membership.cluster_id();
        let mut scopes=sqlx::QueryBuilder::<sqlx::MySql>::new("INSERT INTO unified_auth_gf_scope (batch_id,scope_ordinal,scope_kind,tenant_id,aggregate_id) ");
        scopes.push_values(
            plan.scopes().items().iter().enumerate(),
            |mut row, (index, item)| {
                let (kind, tenant, aggregate) = match item {
                    FenceScope::Card { tenant, card } => {
                        ("CARD", *tenant.as_bytes(), *card.as_bytes())
                    }
                    FenceScope::SharedRuleSet { rule_set } => {
                        ("RULE_SET", [0; 16], *rule_set.as_bytes())
                    }
                };
                row.push_bind(batch.as_bytes().as_slice())
                    .push_bind(index as u16)
                    .push_bind(kind)
                    .push_bind(tenant.to_vec())
                    .push_bind(aggregate.to_vec());
            },
        );
        if scopes
            .build()
            .execute(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .rows_affected()
            != plan.scopes().items().len() as u64
        {
            return Err(Error::Conflict);
        }
        let mut participants=sqlx::QueryBuilder::<sqlx::MySql>::new("INSERT INTO unified_auth_gf_participant (cluster_id,batch_id,node_id,participant_state,row_generation,updated_at) ");
        participants.push_values(membership.members(), |mut row, member| {
            row.push_bind(cluster.as_bytes().as_slice())
                .push_bind(batch.as_bytes().as_slice())
                .push_bind(member.node_id().as_bytes().to_vec())
                .push("'WAITING'")
                .push("1")
                .push_bind(now);
        });
        if participants
            .build()
            .execute(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .rows_affected()
            != membership.members().len() as u64
        {
            return Err(Error::Conflict);
        }
        sqlx::query("INSERT INTO unified_auth_gf_outbox (message_id,batch_id,transition_generation,notice_kind,wire_bytes,wire_sha256,delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,available_at) VALUES (?,?,1,'PREPARE',?,?,'PENDING',NULL,NULL,0,NULL,0,?)")
            .bind(message_id.as_bytes().as_slice()).bind(plan.batch_id().as_bytes().as_slice()).bind(&wire).bind(wire_digest.as_slice()).bind(now)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        let final_time = scope
            .database_time(&self.database, self.limits.timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        if final_time < now
            || final_time >= material.valid_until
            || Instant::now() >= trusted.gateway_deadline
        {
            return Err(Error::Conflict);
        }
        Ok(UncommittedFencePrepare {
            batch_id: plan.batch_id(),
            message_id,
            plan_digest: *plan.digest(),
            wire_digest,
        })
    }
}
