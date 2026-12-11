//! Execute the authorized PREPARE transaction exactly once and reconcile it.
//!
//! This is only the first phase of distributed governance. It does not send a
//! broker message, wait for remote nodes, commit the source mutation, release
//! fences or establish topology/writer completeness.

use super::{
    governance_commit::{preflight_error, session_error},
    FencePrepareError, FencePrepareReceipt, FencePublishedReceipt, FencePublishedStageError,
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError,
};
use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use astral_db::unified_session_candidate::lock_access_session_candidate;
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::{FencePlan, GovernanceBatch};
use sqlx::Connection;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencePublicationCoordinatorError {
    #[error("the original publication intent conflicts; no commit was sent")]
    Conflict,
    #[error("the publication outcome is unknown; reconcile the original intent")]
    Unknown,
}

impl UnifiedBootstrapSelfAuthority {
    /// Authenticate/authorize the exact request under its actor/source locks,
    /// stage its stable PREPARE operation and outbox in that transaction,
    /// then perform independent read-only reconciliation after COMMIT.
    ///
    /// On UNKNOWN or cancellation the caller must retain the original plan,
    /// request and context and reconcile; it must not automatically replay.
    /// This method does not imply that any node has received the notice.
    pub async fn prepare_distributed_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        context: &SessionFenceContext,
    ) -> Result<FencePrepareReceipt, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || Instant::now() >= trusted.gateway_deadline
            || self.local_request_fence.is_none()
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|verifier| verifier.matches_membership(plan.membership()))
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let deadline = started
            .checked_add(self.limits.timeout)
            .ok_or(Error::Unknown)?
            .min(trusted.gateway_deadline);
        let result = tokio::time::timeout_at(
            deadline.into(),
            self.prepare_distributed_governance_inner(trusted, plan, context),
        )
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_prepare_coordinator_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_prepare_coordinator_total", "outcome" => match &result {
            Ok(_) => "reconciled", Err(Error::Denied(_)) => "denied", Err(Error::Conflict) => "conflict", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }

    async fn prepare_distributed_governance_inner(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        context: &SessionFenceContext,
    ) -> Result<FencePrepareReceipt, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let staged = async {
            let mut session = lock_access_session_candidate(
                &mut tx,
                &self.database,
                trusted.request().gateway(),
                trusted.request().gateway().context().issued_at_ms / 1_000,
                self.limits.timeout,
            )
            .await
            .map_err(session_error)?;
            let mut actor = session
                .lock_actor_policy_scope(&self.database, self.limits.timeout)
                .await
                .map_err(session_error)?;
            let mut scope = actor
                .lock_governance_scope(&self.database, trusted.request(), self.limits.timeout)
                .await
                .map_err(|_| Error::Unknown)?;
            let preflight = self
                .preflight_governance(&mut scope, trusted)
                .await
                .map_err(preflight_error)?;
            let admission = self
                .sign_governance_admission(&mut scope, trusted, &preflight)
                .await
                .map_err(preflight_error)?;
            self.stage_governance_fence_prepare(&mut scope, trusted, plan, &admission, context)
                .await
                .map_err(|error| match error {
                    FencePrepareError::Conflict => Error::Conflict,
                    FencePrepareError::Unknown => Error::Unknown,
                })?;
            let now = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(|_| Error::Unknown)?;
            if now < admission.material.issued_at
                || now >= admission.material.valid_until
                || Instant::now() >= trusted.gateway_deadline
                || !preflight.is_current_at(now)
            {
                return Err(Error::Conflict);
            }
            Ok::<_, Error>(preflight)
        }
        .await;
        let preflight = match staged {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(error);
            }
        };
        if Instant::now() >= trusted.gateway_deadline || !preflight.is_locally_current() {
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            return Err(Error::Unknown);
        }
        // COMMIT is issued once. Even an error can mean it reached the writer;
        // independently read the exact durable state before reporting success.
        let committed = tx.commit().await;
        drop(preflight);
        drop(connection);
        let receipt = self
            .reconcile_governance_fence_prepare(trusted, plan, context)
            .await
            .map_err(|_| Error::Unknown)?;
        if committed.is_err() {
            metrics::counter!(
                "astral_unified_governance_prepare_commit_ambiguous_reconciled_total"
            )
            .increment(1);
        }
        Ok(receipt)
    }

    /// Publish one already-authorized durable batch into the fence outbox.
    /// The original ledger, publication chains, plan and notice context are
    /// verified again under writer locks. This is an internal materialization
    /// step: it grants no new source authorization or node-serving permission.
    ///
    /// After UNKNOWN or cancellation, retain the exact intent and reconcile
    /// before deciding whether another attempt is safe. Broker delivery and
    /// node application remain separate operations.
    pub async fn commit_fence_publication(
        &self,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<FencePublishedReceipt, FencePublicationCoordinatorError> {
        use FencePublicationCoordinatorError as Error;
        if !self
            .governance_fence_verifier
            .as_ref()
            .is_some_and(|verifier| verifier.matches_membership(plan.membership()))
            || FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Conflict)?
                != *plan
            || request_digest == &[0; 32]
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
            if let Err(error) = self
                .stage_fence_published(&mut tx, plan, batch, request_digest, context)
                .await
            {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(match error {
                    FencePublishedStageError::Conflict => Error::Conflict,
                    FencePublishedStageError::Unknown => Error::Unknown,
                });
            }
            // A failed COMMIT can still have reached the writer. Read its exact
            // durable postcondition using a fresh connection in either case.
            let committed = tx.commit().await;
            drop(connection);
            let receipt = self
                .reconcile_fence_published(plan, batch, request_digest, context)
                .await
                .map_err(|_| Error::Unknown)?;
            if committed.is_err() {
                metrics::counter!(
                    "astral_unified_governance_publication_commit_ambiguous_reconciled_total"
                )
                .increment(1);
            }
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_publication_coordinator_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_publication_coordinator_total", "outcome" => match &result {
            Ok(_) => "reconciled", Err(Error::Conflict) => "conflict", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }
}
