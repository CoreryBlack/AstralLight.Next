//! Actor-bound, read-only recovery of a committed distributed governance batch.

use std::time::Instant;

use astral_common::unified_gateway::{
    UNIFIED_GOVERNANCE_BATCH_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_db::{
    unified_governance_fence::{reconcile_committed_fence_in_transaction, CommittedFenceReceipt},
    unified_session_candidate::lock_access_session_candidate,
};
use astral_types::unified_authorization::FencePlan;
use sqlx::Connection;

use super::{TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencedCommitReconcileError {
    #[error("the reconciliation request or configured fence does not match")]
    Conflict,
    #[error("the committed result remains unknown; do not replay")]
    Unknown,
}

impl UnifiedBootstrapSelfAuthority {
    /// Recheck the current actor session, the original signed plan and exact
    /// historical ACKs, and the signed batch ledger under one writer
    /// transaction. A successful observation does not release any fence,
    /// prove publication, or establish that remote nodes can currently serve.
    pub async fn reconcile_fenced_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<CommittedFenceReceipt, FencedCommitReconcileError> {
        self.reconcile_fenced_governance_for_path(trusted, plan, UNIFIED_GOVERNANCE_RECONCILE_PATH)
            .await
    }

    /// Internal post-COMMIT observation for the original authenticated batch
    /// request. Public recovery still requires the dedicated reconcile route.
    pub(super) async fn reconcile_fenced_submission(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<CommittedFenceReceipt, FencedCommitReconcileError> {
        self.reconcile_fenced_governance_for_path(trusted, plan, UNIFIED_GOVERNANCE_BATCH_PATH)
            .await
    }

    async fn reconcile_fenced_governance_for_path(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        expected_path: &str,
    ) -> Result<CommittedFenceReceipt, FencedCommitReconcileError> {
        use FencedCommitReconcileError as Error;
        if trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != expected_path
            || Instant::now() >= trusted.gateway_deadline
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
            || !self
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
            let result = async {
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
                let governance = self
                    .governance_admission_verifier()
                    .map_err(|_| Error::Unknown)?;
                let verifier = self
                    .governance_fence_verifier
                    .as_ref()
                    .ok_or(Error::Conflict)?;
                let receipt = reconcile_committed_fence_in_transaction(
                    actor.transaction(),
                    &self.database,
                    plan,
                    &trusted.request().gateway().context().body_digest,
                    trusted.request().batch(),
                    astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                        verifier,
                        &governance,
                    ),
                    self.limits.timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                if receipt.ledger().admission().material.actor != actor.actor()
                    || Instant::now() >= trusted.gateway_deadline
                {
                    return Err(Error::Unknown);
                }
                Ok(receipt)
            }
            .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            result
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_fenced_commit_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fenced_commit_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
        if Instant::now() >= trusted.gateway_deadline {
            return Err(Error::Unknown);
        }
        result
    }
}
