//! Stage an already committed batch's published fence notification.
//!
//! The caller owns the transaction and eventual COMMIT. This operation does
//! not publish to a broker, prove node application, or release any fence.

use std::time::Instant;

use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{
        reconcile_committed_fence_in_transaction, recover_committed_fence_ledger_in_transaction,
    },
    unified_publication::{
        reconcile_authorized_publication_event_in_transaction, PublicationReadBudget,
        PublicationWriteBudget,
    },
};
use astral_mq::{
    unified_governance_fence::{GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{
    AuthorizationId, FencePlan, GovernanceBatch, GovernanceEvent, GovernanceEventKind,
    PublicationScope, PublicationScopeKind,
};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use super::UnifiedBootstrapSelfAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencePublishedStageError {
    #[error("the original committed batch, plan or notice context conflicts")]
    Conflict,
    #[error("publication is incomplete or the staging result is unknown")]
    Unknown,
}

/// Identifies uncommitted outbox bytes; not broker delivery or node application.
pub struct UncommittedFencePublished {
    batch_id: AuthorizationId,
    message_id: AuthorizationId,
    plan_digest: [u8; 32],
    wire_digest: [u8; 32],
    recorded_at: i64,
}

/// Recovered transaction-local identity and original PREPARE context. Neither
/// this value nor dropping it proves COMMIT, delivery or node application.
pub struct UncommittedRecoveredFencePublished {
    staged: UncommittedFencePublished,
    context: SessionFenceContext,
}
impl UncommittedRecoveredFencePublished {
    pub fn staged(&self) -> &UncommittedFencePublished {
        &self.staged
    }
    pub fn context(&self) -> &SessionFenceContext {
        &self.context
    }
}
impl UncommittedFencePublished {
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
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Reconcile the committed signed plan/ledger and every original event in
    /// the pinned publication chains, then atomically stage PUBLISHED, its
    /// exact outbox bytes and the next cluster revision. `context` must exactly
    /// reproduce the original PREPARE notice. The caller must roll back and
    /// discard this connection after any error or cancellation; unknown COMMIT
    /// is reconciled by the original stable message identity, never replayed.
    pub async fn stage_fence_published(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<UncommittedFencePublished, FencePublishedStageError> {
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.stage_fence_published_inner(tx, plan, batch, request_digest, context),
        )
        .await
        .unwrap_or(Err(FencePublishedStageError::Unknown));
        metrics::histogram!("astral_unified_governance_fence_published_stage_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fence_published_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
        result
    }

    async fn stage_fence_published_inner(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<UncommittedFencePublished, FencePublishedStageError> {
        use FencePublishedStageError as Error;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if !verifier.matches_membership(plan.membership()) {
            return Err(Error::Conflict);
        }
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let committed = reconcile_committed_fence_in_transaction(
            tx,
            &self.database,
            plan,
            request_digest,
            batch,
            astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                verifier,
                &governance,
            ),
            self.limits.timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let barrier = sqlx::query(
            "SELECT created_at,updated_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE",
        )
        .bind(plan.batch_id().as_bytes().as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
        let created_at: i64 = barrier.try_get("created_at").map_err(|_| Error::Unknown)?;
        let previous_updated: i64 = barrier.try_get("updated_at").map_err(|_| Error::Unknown)?;
        if committed.ledger().ledger().batch_id() != batch.batch_id()
            || committed.plan_digest() != plan.digest()
        {
            return Err(Error::Conflict);
        }
        verify_notice_in_transaction(
            tx,
            plan,
            GovernanceFenceNoticePhase::Prepare,
            1,
            context,
            created_at,
        )
        .await?;
        self.verify_governance_publications(tx, batch, &governance)
            .await?;
        self.write_published_fence(tx, plan, context, previous_updated)
            .await
    }

    /// Rebuild the authorized COMMITTED ledger, original PREPARE context and
    /// projected events from the pinned writer without the HTTP request body.
    /// This stages only; on error or cancellation the caller must roll back
    /// and discard the connection. Unknown COMMIT must be reconciled.
    pub async fn stage_recovered_fence_published(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        request_digest: &[u8; 32],
    ) -> Result<UncommittedRecoveredFencePublished, FencePublishedStageError> {
        let started = Instant::now();
        let result = tokio::time::timeout(self.limits.timeout, async {
            use FencePublishedStageError as Error;
            let verifier = self
                .governance_fence_verifier
                .as_ref()
                .ok_or(Error::Conflict)?;
            if !verifier.matches_membership(plan.membership()) {
                return Err(Error::Conflict);
            }
            let governance = self
                .governance_admission_verifier()
                .map_err(|_| Error::Unknown)?;
            let recovered = recover_committed_fence_ledger_in_transaction(
                tx,
                &self.database,
                plan,
                request_digest,
                verifier,
                &governance,
                self.limits.timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let context =
                recover_prepare_context_in_transaction(tx, plan, recovered.created_at()).await?;
            let events: Vec<_> = recovered
                .ledger()
                .capture()
                .items
                .iter()
                .map(|item| &item.event)
                .collect();
            self.verify_governance_publication_events(tx, &events, &governance)
                .await?;
            let staged = self
                .write_published_fence(tx, plan, &context, recovered.updated_at())
                .await?;
            Ok(UncommittedRecoveredFencePublished { staged, context })
        })
        .await
        .unwrap_or(Err(FencePublishedStageError::Unknown));
        metrics::histogram!("astral_unified_recovered_fence_publication_stage_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_recovered_fence_publication_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
        result
    }

    async fn write_published_fence(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        context: &SessionFenceContext,
        previous_updated: i64,
    ) -> Result<UncommittedFencePublished, FencePublishedStageError> {
        use FencePublishedStageError as Error;
        sqlx::query("SET timestamp=DEFAULT")
            .execute(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if now < previous_updated || now <= 0 {
            return Err(Error::Unknown);
        }
        let revision: u64 = sqlx::query_scalar(
            "SELECT revision FROM unified_auth_gf_cluster WHERE cluster_id=? FOR UPDATE",
        )
        .bind(plan.membership().cluster_id().as_bytes().as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
        if revision == 0 || revision >= u64::MAX - 1 {
            return Err(Error::Conflict);
        }
        let notice = UnifiedGovernanceFenceNotice::new(
            plan,
            GovernanceFenceNoticePhase::Published,
            3,
            context,
            now,
        )
        .map_err(|_| Error::Conflict)?;
        let wire = notice.encode().map_err(|_| Error::Conflict)?;
        let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
        let barrier = sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='PUBLISHED',transition_generation=3,updated_at=? WHERE batch_id=? AND cluster_id=? AND batch_digest=? AND plan_digest=? AND barrier_state='COMMITTED' AND transition_generation=2")
            .bind(now).bind(plan.batch_id().as_bytes().as_slice()).bind(plan.membership().cluster_id().as_bytes().as_slice())
            .bind(plan.batch_digest().as_slice()).bind(plan.digest().as_slice()).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if barrier.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let cluster = sqlx::query("UPDATE unified_auth_gf_cluster SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count>0")
            .bind(plan.membership().cluster_id().as_bytes().as_slice()).bind(revision).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if cluster.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        sqlx::query("INSERT INTO unified_auth_gf_outbox (message_id,batch_id,transition_generation,notice_kind,wire_bytes,wire_sha256,delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,available_at) VALUES (?,?,3,'PUBLISHED',?,?,'PENDING',NULL,NULL,0,NULL,0,?)")
            .bind(notice.message_id().as_bytes().as_slice()).bind(plan.batch_id().as_bytes().as_slice())
            .bind(&wire).bind(wire_digest.as_slice()).bind(now).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        Ok(UncommittedFencePublished {
            batch_id: plan.batch_id(),
            message_id: notice.message_id(),
            plan_digest: *plan.digest(),
            wire_digest,
            recorded_at: now,
        })
    }

    pub(super) async fn verify_governance_publications(
        &self,
        tx: &mut Transaction<'_, MySql>,
        batch: &GovernanceBatch,
        governance: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<(), FencePublishedStageError> {
        let events: Vec<_> = batch
            .changes()
            .iter()
            .map(|change| change.event())
            .collect();
        self.verify_governance_publication_events(tx, &events, governance)
            .await
    }

    pub(super) async fn verify_governance_publication_events(
        &self,
        tx: &mut Transaction<'_, MySql>,
        events: &[&GovernanceEvent],
        governance: &UnifiedGovernanceAdmissionVerifier,
    ) -> Result<(), FencePublishedStageError> {
        use FencePublishedStageError as Error;
        let read = PublicationReadBudget::new(
            self.limits.max_revisions,
            self.limits.max_events,
            self.limits.max_batches,
            self.limits.max_batch_items,
            self.limits.timeout,
        )
        .map_err(|_| Error::Unknown)?;
        let budget =
            PublicationWriteBudget::new(read, self.limits.max_bindings, self.limits.timeout)
                .map_err(|_| Error::Unknown)?;
        for &event in events {
            let kind = match event.kind {
                GovernanceEventKind::CardBindingChanged => PublicationScopeKind::CardBindings,
                GovernanceEventKind::RuleSetVersionChanged => PublicationScopeKind::SharedRuleSet,
            };
            let scope = PublicationScope {
                tenant_id: event.tenant_id,
                aggregate_id: event.aggregate_id,
                kind,
            };
            let anchor = match kind {
                PublicationScopeKind::CardBindings => self
                    .resolve_card_anchor_in_transaction(tx, scope)
                    .await
                    .map_err(|_| Error::Unknown)?,
                PublicationScopeKind::SharedRuleSet => self
                    .resolve_rule_set_anchor_in_transaction(tx, scope)
                    .await
                    .map_err(|_| Error::Unknown)?,
            };
            reconcile_authorized_publication_event_in_transaction(
                tx,
                &self.database,
                &anchor,
                event,
                governance,
                budget,
            )
            .await
            .map_err(|_| Error::Unknown)?;
        }
        Ok(())
    }
}

/// Recover metadata only from the canonical durable PREPARE wire and then
/// compare the complete reconstructed notice and digest under the same lock.
pub(super) async fn recover_prepare_context_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    created_at: i64,
) -> Result<SessionFenceContext, FencePublishedStageError> {
    use FencePublishedStageError as Error;
    let row = sqlx::query("SELECT LEFT(wire_bytes,8193) AS wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1 FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_optional(&mut **tx).await
        .map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).map_err(|_| Error::Unknown)?;
    let context = notice.context().map_err(|_| Error::Unknown)?;
    verify_notice_in_transaction(
        tx,
        plan,
        GovernanceFenceNoticePhase::Prepare,
        1,
        &context,
        created_at,
    )
    .await?;
    Ok(context)
}

pub(super) async fn verify_notice_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    phase: GovernanceFenceNoticePhase,
    generation: u64,
    context: &SessionFenceContext,
    at: i64,
) -> Result<UnifiedGovernanceFenceNotice, FencePublishedStageError> {
    use FencePublishedStageError as Error;
    let kind = match phase {
        GovernanceFenceNoticePhase::Prepare if generation == 1 => "PREPARE",
        GovernanceFenceNoticePhase::Published if generation == 3 => "PUBLISHED",
        _ => return Err(Error::Conflict),
    };
    let expected = UnifiedGovernanceFenceNotice::new(plan, phase, generation, context, at)
        .map_err(|_| Error::Conflict)?;
    let expected_wire = expected.encode().map_err(|_| Error::Conflict)?;
    let expected_digest: [u8; 32] = Sha256::digest(&expected_wire).into();
    let stored = sqlx::query("SELECT message_id,CAST(notice_kind AS CHAR) AS notice_kind,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256 FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(generation).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let id: Vec<u8> = stored.try_get("message_id").map_err(|_| Error::Unknown)?;
    let actual_kind: String = stored.try_get("notice_kind").map_err(|_| Error::Unknown)?;
    let wire: Vec<u8> = stored.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let digest: Vec<u8> = stored.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    if id.as_slice() != expected.message_id().as_bytes()
        || actual_kind != kind
        || wire != expected_wire
        || digest.as_slice() != expected_digest.as_slice()
    {
        return Err(Error::Conflict);
    }
    Ok(expected)
}
