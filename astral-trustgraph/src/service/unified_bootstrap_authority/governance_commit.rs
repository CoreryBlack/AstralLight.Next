//! Own the governance transaction from locked session through reconciliation.

use std::time::Instant;

use astral_db::{
    unified_governance_reconcile::{reconcile_signed_governance, SignedGovernanceLedgerReceipt},
    unified_governance_write::{stage_verified_governance, GovernanceWriteError},
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
};
use policy_engine::UnifiedPolicyDecision;
use sqlx::Connection;

use super::{
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority, UnifiedGovernancePreflightError,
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

fn session_error(error: SessionCandidateError) -> UnifiedGovernanceCommitError {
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

fn preflight_error(error: UnifiedGovernancePreflightError) -> UnifiedGovernanceCommitError {
    match error {
        UnifiedGovernancePreflightError::Policy(decision)
            if matches!(*decision, UnifiedPolicyDecision::Deny { .. }) =>
        {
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
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
        {
            return Err(UnifiedGovernanceCommitError::Conflict);
        }
        let started = Instant::now();
        let result =
            tokio::time::timeout(self.limits.timeout, self.commit_governance_inner(trusted))
                .await
                .unwrap_or(Err(UnifiedGovernanceCommitError::Unknown));
        let result = if Instant::now() >= trusted.gateway_deadline {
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
    ) -> Result<SignedGovernanceLedgerReceipt, UnifiedGovernanceCommitError> {
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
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
                .preflight_governance(&mut scope, trusted)
                .await
                .map_err(preflight_error)?;
            let signed = self
                .sign_governance_admission(&mut scope, trusted, &preflight)
                .await
                .map_err(preflight_error)?;
            let verifier = self
                .governance_admission_verifier()
                .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
            stage_verified_governance(
                &mut scope,
                &self.database,
                &verifier,
                trusted.request(),
                &signed,
                self.limits.timeout,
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
            if now < signed.material.issued_at || now >= signed.material.valid_until {
                return Err(UnifiedGovernanceCommitError::Conflict);
            }
            Ok::<_, UnifiedGovernanceCommitError>(())
        }
        .await;
        if let Err(error) = staged {
            return match tx.rollback().await {
                Ok(()) => Err(error),
                Err(_) => Err(UnifiedGovernanceCommitError::Unknown),
            };
        }
        if Instant::now() >= trusted.gateway_deadline {
            tx.rollback()
                .await
                .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
            return Err(UnifiedGovernanceCommitError::Unknown);
        }
        tx.commit()
            .await
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        drop(connection);
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        reconcile_signed_governance(
            &self.pool,
            &self.database,
            &verifier,
            trusted.request().batch(),
            self.limits.timeout,
        )
        .await
        .map_err(|_| UnifiedGovernanceCommitError::Unknown)
    }
}
