//! Exact, bounded reconciliation of committed governance ledger records.
//!
//! A matching ledger does not prove that a source mutation was committed in
//! the same transaction, that PolicyEngine admitted it, or that publication
//! succeeded. Those guarantees require the source writer and deployment
//! invariants. In particular, a missing row is never proof of rollback.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::{
    confirmation_timeline_valid_at, AuthorizationId, GovernanceAction, GovernanceBatch,
};
use sqlx::{Connection, MySqlPool};

use crate::{
    unified_governance_ledger::{capture_batch_ledger_in_tx, BatchLedgerCapture, BatchLedgerError},
    UnifiedDatabaseAuthority,
};

mod signed;
mod signed_recovery;
pub use signed::{
    reconcile_signed_governance, reconcile_signed_governance_in_transaction,
    SignedGovernanceLedgerReceipt,
};
pub use signed_recovery::{
    recover_signed_governance_in_transaction, RecoveredSignedGovernanceLedger,
};

const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// The caller retains the original batch and expected audit associations until
/// the result is known. Digests here are correlation values, not approvals.
pub struct GovernanceLedgerExpectation<'a> {
    batch: &'a GovernanceBatch,
    admission_digest: [u8; 32],
    scope_digest: [u8; 32],
    confirmation_ids: &'a [Option<AuthorizationId>],
    committed_at: Option<i64>,
}

impl<'a> GovernanceLedgerExpectation<'a> {
    pub fn new(
        batch: &'a GovernanceBatch,
        admission_digest: [u8; 32],
        scope_digest: [u8; 32],
        confirmation_ids: &'a [Option<AuthorizationId>],
        committed_at: i64,
    ) -> Result<Self, GovernanceReconcileError> {
        Self::build(
            batch,
            admission_digest,
            scope_digest,
            confirmation_ids,
            Some(committed_at),
        )
    }

    /// Reconcile after losing the server-recorded time. Exact batch, audit,
    /// operation, message and confirmation identities are still mandatory;
    /// all recorded item times must equal the observed positive batch time.
    pub fn without_commit_time(
        batch: &'a GovernanceBatch,
        admission_digest: [u8; 32],
        scope_digest: [u8; 32],
        confirmation_ids: &'a [Option<AuthorizationId>],
    ) -> Result<Self, GovernanceReconcileError> {
        Self::build(
            batch,
            admission_digest,
            scope_digest,
            confirmation_ids,
            None,
        )
    }

    fn build(
        batch: &'a GovernanceBatch,
        admission_digest: [u8; 32],
        scope_digest: [u8; 32],
        confirmation_ids: &'a [Option<AuthorizationId>],
        committed_at: Option<i64>,
    ) -> Result<Self, GovernanceReconcileError> {
        if admission_digest == [0; 32]
            || scope_digest == [0; 32]
            || confirmation_ids.len() != batch.changes().len()
            || committed_at.is_some_and(|time| time <= 0)
            || confirmation_ids
                .iter()
                .flatten()
                .any(|id| id.as_bytes() == &[0; 16])
        {
            return Err(GovernanceReconcileError::InvalidRequest);
        }
        for (change, expected_confirmation) in batch.changes().iter().zip(confirmation_ids) {
            let required = if matches!(
                change.draft().action,
                GovernanceAction::UnbindRuleSet { .. }
            ) {
                // Unbinding can carry an independently supplied impact confirmation.
                *expected_confirmation
            } else {
                change.draft().action.inserted_confirmation_id()
            };
            if required != *expected_confirmation {
                return Err(GovernanceReconcileError::InvalidRequest);
            }
        }
        Ok(Self {
            batch,
            admission_digest,
            scope_digest,
            confirmation_ids,
            committed_at,
        })
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GovernanceReconcileError {
    #[error("invalid governance ledger expectation or timeout")]
    InvalidRequest,
    #[error("governance ledger identity or contents conflict")]
    Conflict,
    #[error("governance ledger outcome is unknown; do not replay")]
    Unknown,
}

/// An exact ledger observation from one checked MySQL snapshot, not a source
/// mutation, policy admission, publication or failover proof.
pub struct CommittedGovernanceLedgerReceipt {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    operation_count: usize,
    committed_at: i64,
    admission_digest: [u8; 32],
    scope_digest: [u8; 32],
    confirmation_ids: Vec<Option<AuthorizationId>>,
    authority: UnifiedDatabaseAuthority,
}

impl CommittedGovernanceLedgerReceipt {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn batch_digest(&self) -> &[u8; 32] {
        &self.batch_digest
    }
    pub fn operation_count(&self) -> usize {
        self.operation_count
    }
    pub fn committed_at(&self) -> i64 {
        self.committed_at
    }

    /// Compare this observation with the exact original attempt and selected
    /// writer. A match still does not prove source mutation or admission.
    pub fn matches(
        &self,
        authority: &UnifiedDatabaseAuthority,
        expected: &GovernanceLedgerExpectation<'_>,
    ) -> bool {
        self.authority == *authority
            && self.batch_id == expected.batch.batch_id()
            && self.batch_digest == *expected.batch.digest()
            && self.operation_count == expected.batch.changes().len()
            && expected
                .committed_at
                .is_none_or(|time| self.committed_at == time)
            && self.admission_digest == expected.admission_digest
            && self.scope_digest == expected.scope_digest
            && self.confirmation_ids == expected.confirmation_ids
    }
}

fn matches_expectation(
    capture: &BatchLedgerCapture,
    expected: &GovernanceLedgerExpectation<'_>,
) -> Result<(), GovernanceReconcileError> {
    let header = &capture.header;
    if header.batch_id != expected.batch.batch_id()
        || header.actor != expected.batch.actor()
        || header.target_tenant_id != expected.batch.target_tenant_id()
        || header.batch_digest != *expected.batch.digest()
        || header.admission_digest != expected.admission_digest
        || header.scope_digest != expected.scope_digest
        || header.committed_at <= 0
        || expected
            .committed_at
            .is_some_and(|time| header.committed_at != time)
        || capture.items.len() != expected.batch.changes().len()
    {
        return Err(GovernanceReconcileError::Conflict);
    }
    for ((item, change), confirmation) in capture
        .items
        .iter()
        .zip(expected.batch.changes())
        .zip(expected.confirmation_ids)
    {
        let timeline_valid = match &change.draft().action {
            GovernanceAction::ConfirmBinding { confirmation, .. }
            | GovernanceAction::BindRuleSet { confirmation, .. } => confirmation_timeline_valid_at(
                &confirmation.confirmed_at,
                confirmation.revocation,
                header.committed_at,
            ),
            GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => {
                confirmation_timeline_valid_at(
                    &confirmation.confirmed_at,
                    confirmation.revocation,
                    header.committed_at,
                )
            }
            GovernanceAction::SetUserCardState { .. } | GovernanceAction::RetireRuleSet => true,
            GovernanceAction::RevokeConfirmation {
                revoked_at: removed_at,
                ..
            }
            | GovernanceAction::UnbindRuleSet { removed_at, .. } => {
                *removed_at <= header.committed_at
            }
        };
        if !timeline_valid
            || item.event != *change.event()
            || item.confirmation_id != *confirmation
            || item.committed_at != header.committed_at
            || item.audit_change_hash != Some(change.event().change_digest)
            || item.audit_change_len != Some(change.canonical_change_bytes().len() as u64)
        {
            return Err(GovernanceReconcileError::Conflict);
        }
    }
    Ok(())
}

fn ledger_error(error: BatchLedgerError) -> GovernanceReconcileError {
    match error {
        BatchLedgerError::Conflict
        | BatchLedgerError::InvalidField
        | BatchLedgerError::InvalidRequest => GovernanceReconcileError::Conflict,
        BatchLedgerError::Missing
        | BatchLedgerError::Incomplete
        | BatchLedgerError::BudgetExceeded
        | BatchLedgerError::Timeout
        | BatchLedgerError::Database(_) => GovernanceReconcileError::Unknown,
    }
}

/// Inspect only the selected writer; failures, missing/incomplete rows and
/// timeouts stay Unknown and must not be retried as if rollback were proven.
/// The selected server identity does not establish safe replication/failover.
pub async fn reconcile_governance_ledger(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    expected: &GovernanceLedgerExpectation<'_>,
    timeout: Duration,
) -> Result<CommittedGovernanceLedgerReceipt, GovernanceReconcileError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(GovernanceReconcileError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, reconcile_inner(pool, authority, expected))
        .await
        .unwrap_or(Err(GovernanceReconcileError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(GovernanceReconcileError::InvalidRequest) => "invalid",
        Err(GovernanceReconcileError::Conflict) => "conflict",
        Err(GovernanceReconcileError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_governance_reconcile_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_reconcile_total", "outcome" => outcome)
        .increment(1);
    result
}

async fn reconcile_inner(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    expected: &GovernanceLedgerExpectation<'_>,
) -> Result<CommittedGovernanceLedgerReceipt, GovernanceReconcileError> {
    let mut connection = pool
        .acquire()
        .await
        .map_err(|_| GovernanceReconcileError::Unknown)?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await
        .map_err(|_| GovernanceReconcileError::Unknown)?;
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await
        .map_err(|_| GovernanceReconcileError::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| GovernanceReconcileError::Unknown)?;
    let capture = capture_batch_ledger_in_tx(&mut tx, expected.batch.batch_id())
        .await
        .map_err(ledger_error)?;
    matches_expectation(&capture, expected)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| GovernanceReconcileError::Unknown)?;
    tx.commit()
        .await
        .map_err(|_| GovernanceReconcileError::Unknown)?;
    Ok(CommittedGovernanceLedgerReceipt {
        batch_id: expected.batch.batch_id(),
        batch_digest: *expected.batch.digest(),
        operation_count: capture.items.len(),
        committed_at: capture.header.committed_at,
        admission_digest: expected.admission_digest,
        scope_digest: expected.scope_digest,
        confirmation_ids: expected.confirmation_ids.to_vec(),
        authority: authority.clone(),
    })
}

#[cfg(test)]
mod tests;
