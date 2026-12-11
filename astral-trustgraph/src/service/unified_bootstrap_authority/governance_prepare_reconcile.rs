//! Independent read-only reconciliation of an initial PREPARE transaction.

use std::time::Instant;

use astral_common::unified_gateway::UNIFIED_GOVERNANCE_RECONCILE_PATH;
use astral_db::unified_governance_fence::{
    lock_fence_membership_in_transaction, verify_preparing_participant_history_in_transaction,
    verify_preparing_plan_under_membership,
};
use astral_db::unified_session_candidate::lock_access_session_candidate;
use astral_mq::{
    unified_governance_fence::{GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan};
use sha2::{Digest, Sha256};
use sqlx::{Connection, Row};

use super::{TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencePrepareReconcileError {
    #[error("invalid request, fence plan, or configured authority")]
    Invalid,
    #[error("the original prepare outcome remains unknown")]
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FencePrepareDeliveryObservation {
    Pending,
    Leased,
    Sending,
    Delivered,
    InDoubt,
    Quarantined,
}

/// Exact durable prepare observation, not permission or a complete barrier.
pub struct FencePrepareReceipt {
    batch_id: AuthorizationId,
    message_id: AuthorizationId,
    plan_digest: [u8; 32],
    wire_digest: [u8; 32],
    delivery: FencePrepareDeliveryObservation,
    delivery_generation: u64,
    pub(super) authority_instance: AuthorizationId,
    pub(super) request_digest: [u8; 32],
}
impl FencePrepareReceipt {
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
    pub fn delivery(&self) -> FencePrepareDeliveryObservation {
        self.delivery
    }
    pub fn delivery_generation(&self) -> u64 {
        self.delivery_generation
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Recover the original PREPARE transport context after a coordinator
    /// restart without trusting new request metadata or repeating a write.
    /// The current actor and session, exact signed plan and original canonical
    /// notice are checked under one writer transaction. This observation is not
    /// authorization to commit and does not prove that any node is serving.
    pub async fn recover_governance_prepare_context(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<SessionFenceContext, FencePrepareReconcileError> {
        use FencePrepareReconcileError as Error;
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || trusted.request().gateway().context().path_and_query
                != UNIFIED_GOVERNANCE_RECONCILE_PATH
            || Instant::now() >= trusted.gateway_deadline
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Invalid)?
                != *plan
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|verifier| verifier.matches_membership(plan.membership()))
        {
            return Err(Error::Invalid);
        }
        let started = Instant::now();
        let deadline = started
            .checked_add(self.limits.timeout)
            .ok_or(Error::Invalid)?
            .min(trusted.gateway_deadline);
        let result = tokio::time::timeout_at(deadline.into(), async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let observed = async {
                let mut session = lock_access_session_candidate(
                    &mut tx,
                    &self.database,
                    trusted.request().gateway(),
                    trusted.request().gateway().context().issued_at_ms / 1_000,
                    self.limits.timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let mut actor = session
                    .lock_current_actor_identity(&self.database, self.limits.timeout)
                    .await
                    .map_err(|_| Error::Unknown)?;
                if actor.actor() != trusted.request().batch().actor() {
                    return Err(Error::Invalid);
                }
                let verifier = self
                    .governance_fence_verifier
                    .as_ref()
                    .ok_or(Error::Invalid)?;
                let governance = self
                    .governance_admission_verifier()
                    .map_err(|_| Error::Unknown)?;
                let mut membership = lock_fence_membership_in_transaction(
                    actor.transaction(),
                    &self.database,
                    plan.membership(),
                    self.limits.timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                if membership.active_barriers() == 0 {
                    return Err(Error::Unknown);
                }
                verify_preparing_plan_under_membership(
                    &mut membership,
                    plan,
                    &trusted.request().gateway().context().body_digest,
                    verifier,
                    &governance,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let tx = membership.transaction();
                let created_at: i64 = sqlx::query_scalar(
                    "SELECT created_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE",
                )
                .bind(plan.batch_id().as_bytes().as_slice())
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Error::Unknown)?;
                let context = super::governance_published::recover_prepare_context_in_transaction(
                    tx, plan, created_at,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                drop(membership);
                actor
                    .recheck_time(&self.database, self.limits.timeout)
                    .await
                    .map_err(|_| Error::Unknown)?;
                if Instant::now() >= deadline {
                    return Err(Error::Unknown);
                }
                Ok(context)
            }
            .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            observed
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_prepare_context_recovery_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_prepare_context_recovery_total", "outcome" => if result.is_ok() { "observed" } else { "unknown" }).increment(1);
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        result
    }

    /// Recognize the exact PREPARING plan and outbox even when delivery or
    /// node acknowledgements have advanced. A receipt is a historical writer
    /// observation: it neither proves live node fencing nor retries delivery.
    /// Changed, invalid or later barrier states remain UNKNOWN.
    pub async fn reconcile_governance_fence_prepare(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        context: &SessionFenceContext,
    ) -> Result<FencePrepareReceipt, FencePrepareReconcileError> {
        use FencePrepareReconcileError as Error;
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || Instant::now() >= trusted.gateway_deadline
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Invalid)?
                != *plan
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|v| v.matches_membership(plan.membership()))
        {
            return Err(Error::Invalid);
        }
        let started = Instant::now();
        let history_deadline = started
            .checked_add(self.limits.timeout)
            .ok_or(Error::Invalid)?
            .min(trusted.gateway_deadline);
        let result = tokio::time::timeout(self.limits.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ").execute(&mut *connection).await.map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let observed = async {
                let mut session = lock_access_session_candidate(
                    &mut tx, &self.database, trusted.request().gateway(),
                    trusted.request().gateway().context().issued_at_ms / 1_000,
                    self.limits.timeout,
                ).await.map_err(|_| Error::Unknown)?;
                let mut actor = session.lock_current_actor_identity(&self.database, self.limits.timeout)
                    .await.map_err(|_| Error::Unknown)?;
                if actor.actor() != trusted.request().batch().actor() { return Err(Error::Invalid); }
                let verifier = self.governance_fence_verifier.as_ref().ok_or(Error::Invalid)?;
                let governance = self.governance_admission_verifier().map_err(|_| Error::Unknown)?;
                let mut membership = lock_fence_membership_in_transaction(actor.transaction(), &self.database, plan.membership(), self.limits.timeout)
                    .await.map_err(|_| Error::Unknown)?;
                if membership.active_barriers() == 0 { return Err(Error::Unknown); }
                verify_preparing_plan_under_membership(&mut membership, plan, &trusted.request().gateway().context().body_digest, verifier, &governance)
                    .await.map_err(|_| Error::Unknown)?;
                let tx = membership.transaction();
                let barrier = sqlx::query("SELECT created_at,updated_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE")
                    .bind(plan.batch_id().as_bytes().as_slice()).fetch_one(&mut **tx).await.map_err(|_| Error::Unknown)?;
                let created_at: i64 = barrier.try_get("created_at").map_err(|_| Error::Unknown)?;
                let updated_at: i64 = barrier.try_get("updated_at").map_err(|_| Error::Unknown)?;
                if created_at != updated_at { return Err(Error::Unknown); }
                let participants = sqlx::query("SELECT node_id FROM unified_auth_gf_participant WHERE batch_id=? ORDER BY node_id LIMIT ? FOR UPDATE")
                    .bind(plan.batch_id().as_bytes().as_slice()).bind((plan.membership().members().len() + 1) as u64)
                    .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
                if participants.len() != plan.membership().members().len() { return Err(Error::Unknown); }
                for (row, member) in participants.iter().zip(plan.membership().members()) {
                    let node: Vec<u8> = row.try_get("node_id").map_err(|_| Error::Unknown)?;
                    if node.as_slice() != member.node_id().as_bytes() { return Err(Error::Unknown); }
                    verify_preparing_participant_history_in_transaction(tx, plan, member.node_id(), verifier, history_deadline)
                        .await.map_err(|_| Error::Unknown)?;
                }
                let notice = UnifiedGovernanceFenceNotice::new(plan, GovernanceFenceNoticePhase::Prepare, 1, context, created_at)
                    .map_err(|_| Error::Unknown)?;
                let expected = notice.encode().map_err(|_| Error::Unknown)?;
                let digest: [u8; 32] = Sha256::digest(&expected).into();
                let transitions = sqlx::query("SELECT transition_generation FROM unified_auth_gf_outbox WHERE batch_id=? LIMIT 2 FOR UPDATE")
                    .bind(plan.batch_id().as_bytes().as_slice()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
                if transitions.len()!=1 { return Err(Error::Unknown); }
                let row = sqlx::query("SELECT message_id,transition_generation,CAST(notice_kind AS CHAR) AS notice_kind,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256,CAST(delivery_state AS CHAR) AS delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,available_at FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1 FOR UPDATE")
                    .bind(plan.batch_id().as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
                let message_id: Vec<u8> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
                let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
                let wire_digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
                let kind: String = row.try_get("notice_kind").map_err(|_| Error::Unknown)?;
                let state: String = row.try_get("delivery_state").map_err(|_| Error::Unknown)?;
                let generation: u64 = row.try_get("transition_generation").map_err(|_| Error::Unknown)?;
                let lease_generation: u64 = row.try_get("lease_generation").map_err(|_| Error::Unknown)?;
                let attempts: u32 = row.try_get("attempt_count").map_err(|_| Error::Unknown)?;
                let available: i64 = row.try_get("available_at").map_err(|_| Error::Unknown)?;
                let owner: Option<Vec<u8>> = row.try_get("lease_owner").map_err(|_| Error::Unknown)?;
                let token: Option<Vec<u8>> = row.try_get("lease_token").map_err(|_| Error::Unknown)?;
                let until: Option<i64> = row.try_get("lease_until").map_err(|_| Error::Unknown)?;
                let delivery = match state.as_str() {
                    "PENDING" => FencePrepareDeliveryObservation::Pending,
                    "LEASED" => FencePrepareDeliveryObservation::Leased,
                    "SENDING" => FencePrepareDeliveryObservation::Sending,
                    "DELIVERED" => FencePrepareDeliveryObservation::Delivered,
                    "IN_DOUBT" => FencePrepareDeliveryObservation::InDoubt,
                    "QUARANTINED" => FencePrepareDeliveryObservation::Quarantined,
                    _ => return Err(Error::Unknown),
                };
                let valid_id = |value: &Option<Vec<u8>>| value.as_ref().is_some_and(|bytes|
                    bytes.len() == 16 && bytes.iter().any(|byte| *byte != 0));
                let initial = lease_generation == 0 && attempts == 0 && token.is_none()
                    && delivery == FencePrepareDeliveryObservation::Pending && available == created_at;
                let advanced = (1..=8).contains(&lease_generation) && lease_generation == u64::from(attempts) && valid_id(&token);
                let leased = matches!(delivery, FencePrepareDeliveryObservation::Leased | FencePrepareDeliveryObservation::Sending);
                if message_id.as_slice()!=notice.message_id().as_bytes() || generation!=1 || kind!="PREPARE"
                    || wire!=expected || wire_digest.as_slice()!=digest.as_slice() || available <= 0
                    || !(initial || advanced)
                    || (leased && (!valid_id(&owner) || until.is_none_or(|value| value <= 0)))
                    || (!leased && (owner.is_some() || until.is_some())) {
                    return Err(Error::Unknown);
                }
                drop(membership);
                actor.recheck_time(&self.database, self.limits.timeout).await.map_err(|_| Error::Unknown)?;
                if Instant::now() >= history_deadline { return Err(Error::Unknown); }
                Ok(FencePrepareReceipt { batch_id: plan.batch_id(), message_id: notice.message_id(), plan_digest: *plan.digest(), wire_digest: digest,
                    delivery, delivery_generation: lease_generation,
                    authority_instance: self.instance_id, request_digest: trusted.request().gateway().context().body_digest })
            }.await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            observed
        }).await.unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_fence_prepare_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fence_prepare_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
        if Instant::now() >= trusted.gateway_deadline {
            return Err(Error::Unknown);
        }
        result
    }
}
