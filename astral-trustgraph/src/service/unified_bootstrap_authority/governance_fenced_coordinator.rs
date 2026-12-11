//! Execute one fenced source transaction and reconcile its exact outcome.
//!
//! This does not establish deployment-wide writer or ingress fencing, publish
//! a batch, acknowledge broker delivery, or release any node or scope fence.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use astral_db::{
    unified_governance_fence::CommittedFenceReceipt,
    unified_session_candidate::lock_access_session_candidate,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan};
use policy_engine::unified_request_fence::LocalFenceEvaluationPermit;
use sqlx::Connection;

use super::{
    governance_commit::session_error, FencedCommitStageError, TrustedUnifiedGovernanceRequest,
    UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError,
};

/// One in-process dispatch for the original stable operation. Retain the
/// original request and plan across cancellation or UNKNOWN; after restart use
/// the actor-bound read-only reconcile endpoint, never blindly repeat COMMIT.
pub struct PreparedFencedCommit {
    authority_instance: AuthorizationId,
    authority_digest: [u8; 32],
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    plan_digest: [u8; 32],
    request_digest: [u8; 32],
    started: AtomicBool,
}

impl UnifiedBootstrapSelfAuthority {
    /// Prepare only a process-local dispatch identity; no source or barrier
    /// row is written and this value grants no authorization to commit.
    pub fn prepare_fenced_commit(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<PreparedFencedCommit, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        if trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || Instant::now() >= trusted.gateway_deadline
            || self.local_request_fence.is_none()
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|v| v.matches_membership(plan.membership()))
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
            || trusted.request().gateway().context().body_digest == [0; 32]
        {
            return Err(Error::Conflict);
        }
        Ok(PreparedFencedCommit {
            authority_instance: self.instance_id,
            authority_digest: self.authority_digest,
            batch_id: plan.batch_id(),
            batch_digest: *plan.batch_digest(),
            plan_digest: *plan.digest(),
            request_digest: trusted.request().gateway().context().body_digest,
            started: AtomicBool::new(false),
        })
    }

    /// Commit at most once using the exact active local permit and the full
    /// signed durable acknowledgement set. An error after dispatch is UNKNOWN;
    /// the caller must retain this intent and reconcile rather than retry it.
    pub async fn commit_prepared_fenced_governance(
        &self,
        intent: &PreparedFencedCommit,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        timeout: Duration,
    ) -> Result<CommittedFenceReceipt, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        if timeout.is_zero()
            || timeout > self.limits.timeout
            || timeout > Duration::from_secs(30)
            || intent.authority_instance != self.instance_id
            || intent.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || trusted.request().gateway().context().body_digest != intent.request_digest
            || plan.batch_id() != intent.batch_id
            || plan.batch_digest() != &intent.batch_digest
            || plan.digest() != &intent.plan_digest
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let deadline = started
            .checked_add(timeout)
            .ok_or(Error::Conflict)?
            .min(trusted.gateway_deadline);
        if started >= deadline {
            return Err(Error::Unknown);
        }
        if intent
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Unknown);
        }
        let result = tokio::time::timeout_at(deadline.into(), async {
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
                let staged = self
                    .stage_fenced_governance_with_permit(&mut scope, trusted, plan, permit)
                    .await
                    .map_err(|error| match error {
                        FencedCommitStageError::Conflict => Error::Conflict,
                        FencedCommitStageError::Unknown => Error::Unknown,
                    })?;
                self.recheck_fenced_governance_before_commit(&mut scope, &staged, trusted, plan)
                    .await
                    .map_err(|_| Error::Unknown)?;
                if Instant::now() >= deadline {
                    return Err(Error::Unknown);
                }
                Ok::<_, Error>(staged)
            }
            .await;
            let staged = match staged {
                Ok(staged) => staged,
                Err(error) => {
                    tx.rollback().await.map_err(|_| Error::Unknown)?;
                    return Err(error);
                }
            };
            if Instant::now() >= deadline {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            // `pending_commit` is declared after `staged`, so cancellation or
            // an unreconciled result isolates before the retained preflight is
            // dropped. A reconciled original result resolves even a lost reply.
            let mut pending_commit = super::commit_uncertainty::PendingCommitIsolation::new(
                self.local_request_fence.as_ref(),
            );
            pending_commit.arm();
            let committed = tx.commit().await;
            drop(connection);
            let receipt = self
                .reconcile_fenced_submission(trusted, plan)
                .await
                .map_err(|_| Error::Unknown)?;
            pending_commit.resolved();
            if committed.is_err() {
                metrics::counter!("astral_unified_fenced_commit_ambiguous_reconciled_total")
                    .increment(1);
            }
            if Instant::now() >= deadline || !staged.is_locally_current(plan) {
                return Err(Error::Unknown);
            }
            drop(staged);
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_fenced_commit_coordinator_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_fenced_commit_coordinator_total", "outcome" => match &result {
            Ok(_) => "committed", Err(Error::Conflict) => "conflict", Err(Error::Denied(_)) => "denied", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }
}
