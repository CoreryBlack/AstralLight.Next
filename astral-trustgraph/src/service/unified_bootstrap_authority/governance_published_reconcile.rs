//! Independently reconcile exact PUBLISHED outbox bytes after uncertain COMMIT.

use std::time::Instant;

use astral_db::unified_governance_fence::{
    reconcile_published_fence_in_transaction, recover_published_fence_ledger_in_transaction,
    CommittedFenceReceipt, RecoveredPublishedFenceLedger,
};
use astral_mq::{
    unified_governance_fence::GovernanceFenceNoticePhase,
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan, GovernanceBatch};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, Row, Transaction};

use super::{
    governance_published::{recover_prepare_context_in_transaction, verify_notice_in_transaction},
    UnifiedBootstrapSelfAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencePublishedReconcileError {
    #[error("the original publication intent or configured fence conflicts")]
    Conflict,
    #[error("the publication notice outcome remains unknown")]
    Unknown,
}

/// Exact historical outbox observation, not broker delivery or node recovery.
pub struct FencePublishedReceipt {
    committed: CommittedFenceReceipt,
    message_id: AuthorizationId,
    wire_digest: [u8; 32],
    recorded_at: i64,
    pub(super) authority_instance: AuthorizationId,
    pub(super) request_digest: [u8; 32],
}

/// A recovered historical publication from the writer, with no original
/// request body. It is not a node application or a service-release proof.
pub struct RecoveredFencePublishedReceipt {
    ledger: RecoveredPublishedFenceLedger,
    message_id: AuthorizationId,
    wire_digest: [u8; 32],
    pub(super) authority_instance: AuthorizationId,
    pub(super) request_digest: [u8; 32],
}
impl RecoveredFencePublishedReceipt {
    pub fn ledger(&self) -> &RecoveredPublishedFenceLedger {
        &self.ledger
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }
    pub fn wire_digest(&self) -> &[u8; 32] {
        &self.wire_digest
    }
    pub fn matches(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        plan: &FencePlan,
        request_digest: &[u8; 32],
    ) -> bool {
        self.authority_instance == authority.instance_id
            && self.ledger.plan_digest() == plan.digest()
            && &self.request_digest == request_digest
    }
}
impl FencePublishedReceipt {
    pub fn committed(&self) -> &CommittedFenceReceipt {
        &self.committed
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }
    pub fn wire_digest(&self) -> &[u8; 32] {
        &self.wire_digest
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Recover the original context from the authenticated PREPARE outbox and
    /// then independently recheck the PUBLISHED ledger, events and notice.
    /// No original HTTP body or caller-supplied trace context is required.
    pub async fn recover_fence_published_after_restart(
        &self,
        plan: &FencePlan,
        request_digest: &[u8; 32],
    ) -> Result<RecoveredFencePublishedReceipt, FencePublishedReconcileError> {
        use FencePublishedReconcileError as Error;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if !verifier.matches_membership(plan.membership()) {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.limits.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let governance = self
                .governance_admission_verifier()
                .map_err(|_| Error::Unknown)?;
            let ledger = recover_published_fence_ledger_in_transaction(
                &mut tx,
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
                recover_prepare_context_in_transaction(&mut tx, plan, ledger.created_at())
                    .await
                    .map_err(|_| Error::Unknown)?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            drop(connection);
            self.recover_fence_published(plan, request_digest, &context)
                .await
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_fence_published_restart_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_fence_published_restart_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
        result
    }

    /// Recover a signed PUBLISHED barrier, ledger, all affected publication
    /// events and exact notice bytes using the authenticated durable plan.
    /// This does not prove node liveness, local content or permission to serve.
    pub async fn recover_fence_published(
        &self,
        plan: &FencePlan,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<RecoveredFencePublishedReceipt, FencePublishedReconcileError> {
        use FencePublishedReconcileError as Error;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if !verifier.matches_membership(plan.membership()) {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.limits.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let observed = async {
                let governance = self
                    .governance_admission_verifier()
                    .map_err(|_| Error::Unknown)?;
                let ledger = recover_published_fence_ledger_in_transaction(
                    &mut tx,
                    &self.database,
                    plan,
                    request_digest,
                    verifier,
                    &governance,
                    self.limits.timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                verify_notice_in_transaction(
                    &mut tx,
                    plan,
                    GovernanceFenceNoticePhase::Prepare,
                    1,
                    context,
                    ledger.created_at(),
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let published = verify_notice_in_transaction(
                    &mut tx,
                    plan,
                    GovernanceFenceNoticePhase::Published,
                    3,
                    context,
                    ledger.published_at(),
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let events: Vec<_> = ledger
                    .ledger()
                    .capture()
                    .items
                    .iter()
                    .map(|item| &item.event)
                    .collect();
                self.verify_governance_publication_events(&mut tx, &events, &governance)
                    .await
                    .map_err(|_| Error::Unknown)?;
                let wire_digest =
                    Sha256::digest(published.encode().map_err(|_| Error::Unknown)?).into();
                Ok(RecoveredFencePublishedReceipt {
                    ledger,
                    message_id: published.message_id(),
                    wire_digest,
                    authority_instance: self.instance_id,
                    request_digest: *request_digest,
                })
            }
            .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            observed
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_fence_published_recovery_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fence_published_recovery_total", "outcome" => if result.is_ok() { "verified" } else { "unavailable" }).increment(1);
        result
    }

    /// Read the original writer once. Missing, conflicting or advanced state
    /// remains UNKNOWN, and this method never dispatches or retries a write.
    pub async fn reconcile_fence_published(
        &self,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<FencePublishedReceipt, FencePublishedReconcileError> {
        use FencePublishedReconcileError as Error;
        if !self
            .governance_fence_verifier
            .as_ref()
            .is_some_and(|v| v.matches_membership(plan.membership()))
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.limits.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let result = self
                .reconcile_fence_published_in_transaction(
                    &mut tx,
                    plan,
                    batch,
                    request_digest,
                    context,
                )
                .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            result
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_fence_published_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fence_published_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
        result
    }

    async fn reconcile_fence_published_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<FencePublishedReceipt, FencePublishedReconcileError> {
        use FencePublishedReconcileError as Error;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let committed = reconcile_published_fence_in_transaction(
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
        let row = sqlx::query(
            "SELECT created_at,updated_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE",
        )
        .bind(plan.batch_id().as_bytes().as_slice())
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
        let created_at: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
        let published_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
        verify_notice_in_transaction(
            tx,
            plan,
            GovernanceFenceNoticePhase::Prepare,
            1,
            context,
            created_at,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let published = verify_notice_in_transaction(
            tx,
            plan,
            GovernanceFenceNoticePhase::Published,
            3,
            context,
            published_at,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        self.verify_governance_publications(tx, batch, &governance)
            .await
            .map_err(|_| Error::Unknown)?;
        let wire_digest: [u8; 32] =
            Sha256::digest(published.encode().map_err(|_| Error::Unknown)?).into();
        Ok(FencePublishedReceipt {
            committed,
            message_id: published.message_id(),
            wire_digest,
            recorded_at: published_at,
            authority_instance: self.instance_id,
            request_digest: *request_digest,
        })
    }
}
