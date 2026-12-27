//! Ownership and finalization for one future admitted governance transaction.
//!
//! No production constructor exists. The future admission owner must establish
//! PolicyEngine decisions and revalidate the actor, impact, clock and complete
//! source-writer coverage under these exact locks before opening this path.

use std::time::{Duration, Instant};

use astral_common::unified_gateway::BoundUnifiedGovernanceRequest;
use astral_types::unified_authorization::AuthorizationId;
use sqlx::{Connection, MySqlPool};

use super::{AuthorizedGovernanceWrite, GovernanceWriteError};
use crate::{
    unified_candidate::{lock_governance_binding_candidates, GovernanceBindingLockError},
    unified_governance_reconcile::{
        reconcile_governance_ledger, CommittedGovernanceLedgerReceipt, GovernanceLedgerExpectation,
    },
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
    UnifiedDatabaseAuthority,
};

const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Owns the connection and transaction through rollback or COMMIT, and checks
/// the exact committed ledger before returning. There is no constructor until
/// the real same-transaction authorization and revalidation gates exist.
pub struct AuthorizedGovernanceTransaction<'a> {
    pub(super) pool: &'a MySqlPool,
    pub(super) authority: &'a UnifiedDatabaseAuthority,
    pub(super) request: &'a BoundUnifiedGovernanceRequest,
    pub(super) admission_digest: [u8; 32],
    pub(super) scope_digest: [u8; 32],
    pub(super) confirmation_ids: &'a [Option<AuthorizationId>],
    pub(super) observed_at: i64,
    pub(super) timeout: Duration,
}

fn session_lock_error(error: SessionCandidateError) -> GovernanceCommitError {
    match error {
        SessionCandidateError::InvalidBudget
        | SessionCandidateError::Missing
        | SessionCandidateError::Invalid
        | SessionCandidateError::Inactive => GovernanceCommitError::Conflict,
        SessionCandidateError::Timeout
        | SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Database(_) => GovernanceCommitError::Unknown,
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GovernanceCommitError {
    #[error("invalid governance transaction parameters")]
    InvalidRequest,
    #[error("governance transaction precondition conflicts; no commit was sent")]
    Conflict,
    #[error("governance outcome is unknown; reconcile the original batch before retry")]
    Unknown,
}

fn lock_error(error: GovernanceBindingLockError) -> GovernanceCommitError {
    match error {
        GovernanceBindingLockError::InvalidRequest
        | GovernanceBindingLockError::Conflict
        | GovernanceBindingLockError::BudgetExceeded => GovernanceCommitError::Conflict,
        GovernanceBindingLockError::Unknown => GovernanceCommitError::Unknown,
    }
}

fn write_error(error: GovernanceWriteError) -> GovernanceCommitError {
    match error {
        GovernanceWriteError::Conflict => GovernanceCommitError::Conflict,
        GovernanceWriteError::Unknown => GovernanceCommitError::Unknown,
    }
}

impl AuthorizedGovernanceTransaction<'_> {
    /// Commit at most once. Errors before COMMIT explicitly roll back and the
    /// connection is discarded. Cancellation, timeout, COMMIT failure or an
    /// inconclusive post-COMMIT read stay UNKNOWN under the original batch ID;
    /// callers must reconcile and must not blindly retry.
    pub async fn commit(self) -> Result<CommittedGovernanceLedgerReceipt, GovernanceCommitError> {
        if self.timeout.is_zero() || self.timeout > MAX_TIMEOUT || self.observed_at <= 0 {
            return Err(GovernanceCommitError::InvalidRequest);
        }
        let expectation = GovernanceLedgerExpectation::new(
            self.request.batch(),
            self.admission_digest,
            self.scope_digest,
            self.confirmation_ids,
            self.observed_at,
        )
        .map_err(|_| GovernanceCommitError::InvalidRequest)?;
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, self.commit_inner(&expectation))
            .await
            .unwrap_or(Err(GovernanceCommitError::Unknown));
        let outcome = match &result {
            Ok(_) => "ledger_verified",
            Err(GovernanceCommitError::InvalidRequest) => "invalid",
            Err(GovernanceCommitError::Conflict) => "conflict",
            Err(GovernanceCommitError::Unknown) => "unknown",
        };
        metrics::histogram!("astral_unified_governance_transaction_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_transaction_total", "outcome" => outcome)
            .increment(1);
        result
    }

    async fn commit_inner(
        &self,
        expectation: &GovernanceLedgerExpectation<'_>,
    ) -> Result<CommittedGovernanceLedgerReceipt, GovernanceCommitError> {
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| GovernanceCommitError::Unknown)?;
        // A cancelled future must not return a connection with an outstanding
        // statement or one-shot isolation setting back into the shared pool.
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| GovernanceCommitError::Unknown)?;
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| GovernanceCommitError::Unknown)?;
        let staged = async {
            // Keep the signed request's exact family/session/token rows locked
            // until COMMIT or rollback, before taking governance source locks.
            // A matching candidate is not proof of a trusted sender, clock,
            // writer coverage or a PolicyEngine decision.
            let mut session = lock_access_session_candidate(
                &mut tx,
                self.authority,
                self.request.gateway(),
                self.observed_at,
                self.timeout,
            )
            .await
            .map_err(session_lock_error)?;
            let batch = self.request.batch();
            let mut actor = session
                .lock_governance_actor(self.authority, batch.target_tenant_id(), self.timeout)
                .await
                .map_err(session_lock_error)?;
            let mut cards = lock_governance_binding_candidates(
                actor.transaction(),
                self.authority,
                batch,
                self.observed_at,
                self.timeout,
            )
            .await
            .map_err(lock_error)?;
            let mut sets = cards
                .lock_rule_sets(self.authority, batch, self.timeout)
                .await
                .map_err(lock_error)?;
            let mut confirmations = sets
                .lock_binding_confirmations(self.authority, batch, self.observed_at, self.timeout)
                .await
                .map_err(lock_error)?;
            let impacts = confirmations
                .lock_affected_bindings(self.authority, batch, self.timeout)
                .await
                .map_err(lock_error)?;
            // This private construction is unreachable from production until
            // actual admission and all revalidation are implemented here.
            AuthorizedGovernanceWrite {
                action_at: self.request.gateway().context().issued_at_ms / 1000,
                guard: impacts,
                batch,
                admission_digest: self.admission_digest,
                scope_digest: self.scope_digest,
                confirmation_ids: self.confirmation_ids,
                observed_at: self.observed_at,
                recorded_at: self.observed_at,
                signed_admission: None,
            }
            .apply()
            .await
            .map_err(write_error)
        }
        .await;
        if let Err(error) = staged {
            return match tx.rollback().await {
                Ok(()) => Err(error),
                Err(_) => Err(GovernanceCommitError::Unknown),
            };
        }
        tx.commit()
            .await
            .map_err(|_| GovernanceCommitError::Unknown)?;
        drop(connection);

        // COMMIT's acknowledgement alone is not the ledger postcondition.
        // This observation is still not proof of admission or publication.
        reconcile_governance_ledger(self.pool, self.authority, expectation, self.timeout)
            .await
            .map_err(|_| GovernanceCommitError::Unknown)
    }
}
