//! Own the governance transaction from locked session through reconciliation.

use std::time::Instant;

use astral_db::{
    unified_atomic_commit::{
        stage_atomic_governance, AtomicGovernanceStageError as GovernanceWriteError,
        AtomicGovernanceWriteOptions,
    },
    unified_governance_reconcile::{reconcile_signed_governance, SignedGovernanceLedgerReceipt},
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
};
use policy_engine::UnifiedPolicyDecision;
use sqlx::Connection;

use super::{
    governance_fence::OpenedLocalGovernanceFence, TrustedUnifiedGovernanceRequest,
    UnifiedBootstrapSelfAuthority, UnifiedGovernancePreflight, UnifiedGovernancePreflightError,
};

#[derive(Debug, thiserror::Error)]
pub enum UnifiedGovernanceCommitError {
    #[error("a required governance action was denied with durable audit")]
    Denied(Box<UnifiedPolicyDecision>),
    #[error("governance preconditions conflict; no commit was sent")]
    Conflict,
    #[error("governance outcome is unknown; reconcile the original batch")]
    Unknown,
}

pub(super) fn session_error(error: SessionCandidateError) -> UnifiedGovernanceCommitError {
    match error {
        SessionCandidateError::InvalidBudget
        | SessionCandidateError::Missing
        | SessionCandidateError::Invalid
        | SessionCandidateError::Inactive => UnifiedGovernanceCommitError::Conflict,
        SessionCandidateError::Timeout
        | SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Database(_) => UnifiedGovernanceCommitError::Unknown,
    }
}

pub(super) fn preflight_error(
    error: UnifiedGovernancePreflightError,
) -> UnifiedGovernanceCommitError {
    if let UnifiedGovernancePreflightError::Policy(decision) = &error {
        if let UnifiedPolicyDecision::Pending { reason, .. } = decision.as_ref() {
            tracing::warn!(?reason, "governance authorization pending");
        }
    }
    match error {
        UnifiedGovernancePreflightError::Policy(decision) if decision.is_denial() => {
            UnifiedGovernanceCommitError::Denied(decision)
        }
        UnifiedGovernancePreflightError::Delegation(_) => UnifiedGovernanceCommitError::Conflict,
        UnifiedGovernancePreflightError::Unavailable
        | UnifiedGovernancePreflightError::Policy(_)
        | UnifiedGovernancePreflightError::Changed => UnifiedGovernanceCommitError::Unknown,
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Execute once under the exact signed operation ID. The method does not
    /// publish the result. Any timeout or ambiguous COMMIT remains UNKNOWN;
    /// callers must reconcile the original batch and must not blindly replay.
    pub async fn commit_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<SignedGovernanceLedgerReceipt, UnifiedGovernanceCommitError> {
        self.commit_governance_guarded(trusted)
            .await
            .map(|(receipt, _)| receipt)
    }

    pub(super) async fn commit_governance_guarded(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<
        (SignedGovernanceLedgerReceipt, UnifiedGovernancePreflight),
        UnifiedGovernanceCommitError,
    > {
        // Distributed runtime assembly and a membership pin both forbid the
        // local-only path. The distributed barrier owner is not yet wired
        // through commit, reconciliation and restart recovery.
        if self.distributed_governance_required || self.governance_fence_verifier.is_some() {
            return Err(UnifiedGovernanceCommitError::Unknown);
        }
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
        {
            return Err(UnifiedGovernanceCommitError::Conflict);
        }
        let started = Instant::now();
        let operation = async {
            let opened = if self.local_request_fence.is_some() {
                let opened = self.prepare_local_governance_fence(trusted).await?;
                // The first transaction has rolled back before this wait. Leave
                // time for the separate, fully reauthorized commit attempt.
                if let Err(error) = self
                    .wait_for_local_governance_drain(&opened, self.limits.timeout / 2)
                    .await
                {
                    self.close_local_fence_after_rollback(Some(opened))?;
                    return Err(error);
                }
                Some(opened)
            } else {
                None
            };
            self.commit_governance_inner(trusted, opened).await
        };
        let result = tokio::time::timeout(self.limits.timeout, operation)
            .await
            .unwrap_or(Err(UnifiedGovernanceCommitError::Unknown));
        let result = if Instant::now() >= trusted.gateway_deadline
            || result
                .as_ref()
                .is_ok_and(|(_, preflight)| !preflight.is_locally_current())
        {
            Err(UnifiedGovernanceCommitError::Unknown)
        } else {
            result
        };
        let outcome = match &result {
            Ok(_) => "verified",
            Err(UnifiedGovernanceCommitError::Denied(_)) => "denied",
            Err(UnifiedGovernanceCommitError::Conflict) => "conflict",
            Err(UnifiedGovernanceCommitError::Unknown) => "unknown",
        };
        metrics::histogram!("astral_unified_governance_commit_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_commit_total", "outcome" => outcome)
            .increment(1);
        result
    }

    async fn commit_governance_inner(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        mut local_fence: Option<OpenedLocalGovernanceFence>,
    ) -> Result<
        (SignedGovernanceLedgerReceipt, UnifiedGovernancePreflight),
        UnifiedGovernanceCommitError,
    > {
        let engine = match match local_fence.as_ref() {
            Some(opened) => self.policy_engine_for_local_attempt(trusted.request().batch(), opened),
            None => self
                .policy_engine()
                .map_err(|_| UnifiedGovernanceCommitError::Unknown),
        } {
            Ok(engine) => engine,
            Err(error) => {
                self.close_local_fence_after_rollback(local_fence.take())?;
                return Err(error);
            }
        };
        let mut connection = match self.pool.acquire().await {
            Ok(connection) => connection,
            Err(_) => {
                self.close_local_fence_after_rollback(local_fence.take())?;
                return Err(UnifiedGovernanceCommitError::Unknown);
            }
        };
        connection.close_on_drop();
        if sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .is_err()
        {
            self.close_local_fence_after_rollback(local_fence.take())?;
            return Err(UnifiedGovernanceCommitError::Unknown);
        }
        let mut tx = match connection.begin().await {
            Ok(tx) => tx,
            Err(_) => {
                self.close_local_fence_after_rollback(local_fence.take())?;
                return Err(UnifiedGovernanceCommitError::Unknown);
            }
        };
        let staged = async {
            let observed_at = trusted.request().gateway().context().issued_at_ms / 1_000;
            let mut session = lock_access_session_candidate(
                &mut tx,
                &self.database,
                trusted.request().gateway(),
                observed_at,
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
                .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
            let preflight = self
                .preflight_governance_with_engine(&mut scope, trusted, &engine)
                .await
                .map_err(preflight_error)?;
            let signed = self
                .sign_governance_admission_with_engine(&mut scope, trusted, &preflight, &engine)
                .await
                .map_err(preflight_error)?;
            if let (Some(fence), Some(opened)) =
                (self.local_request_fence.as_ref(), local_fence.as_ref())
            {
                // Do not wait while holding DB locks: a still-running reader
                // may itself need those locks. Only this exact attempt's
                // retained preflights are exempt from its local commit check;
                // strict drain evidence and other operations still count them.
                let observations = preflight
                    .local_observations()
                    .ok_or(UnifiedGovernanceCommitError::Unknown)?;
                if !fence
                    .operation_drained_except_owned(opened.lease(), &observations)
                    .map_err(|_| UnifiedGovernanceCommitError::Unknown)?
                {
                    return Err(UnifiedGovernanceCommitError::Conflict);
                }
            }
            let verifier = self
                .governance_admission_verifier()
                .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
            stage_atomic_governance(
                &mut scope,
                &self.database,
                &verifier,
                trusted.request(),
                &signed,
                &AtomicGovernanceWriteOptions::new(
                    &self.signer,
                    self.limits.max_bindings,
                    self.limits.timeout,
                ),
            )
            .await
            .map_err(|error| match error {
                GovernanceWriteError::Conflict => UnifiedGovernanceCommitError::Conflict,
                GovernanceWriteError::Unknown => UnifiedGovernanceCommitError::Unknown,
            })?;
            let now = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
            if now < signed.material.issued_at
                || now >= signed.material.valid_until
                || !preflight.is_current_at(now)
            {
                return Err(UnifiedGovernanceCommitError::Conflict);
            }
            Ok::<_, UnifiedGovernanceCommitError>(preflight)
        }
        .await;
        let preflight = match staged {
            Ok(preflight) => preflight,
            Err(error) => {
                return match tx.rollback().await {
                    Ok(()) => {
                        self.close_local_fence_after_rollback(local_fence.take())?;
                        Err(error)
                    }
                    Err(_) => Err(UnifiedGovernanceCommitError::Unknown),
                };
            }
        };
        if Instant::now() >= trusted.gateway_deadline {
            tx.rollback()
                .await
                .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
            self.close_local_fence_after_rollback(local_fence.take())?;
            return Err(UnifiedGovernanceCommitError::Unknown);
        }
        let mut pending_commit = super::commit_uncertainty::PendingCommitIsolation::new(
            self.local_request_fence.as_ref(),
        );
        pending_commit.arm();
        tx.commit()
            .await
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        drop(connection);
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        let receipt = reconcile_signed_governance(
            &self.pool,
            &self.database,
            &verifier,
            trusted.request().batch(),
            self.limits.timeout,
        )
        .await
        .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        pending_commit.resolved();
        if !preflight.is_locally_current() {
            return Err(UnifiedGovernanceCommitError::Unknown);
        }
        Ok((receipt, preflight))
    }
}
