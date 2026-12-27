//! Confirmation before-image locks following card and rule-set candidate locks.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    confirmation_timeline_valid_at, AuthorizationId, BindingConfirmationRecord, GovernanceAction,
    GovernanceBatch,
};
use policy_engine::unified_governance::{
    plan_binding_confirmation_sequence, BindingConfirmationSetCandidate,
    BindingConfirmationStepCandidate, ConfirmationSequenceError,
};
use sqlx::{MySql, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

use super::{id, removal, GovernanceBindingLockError};

const MAX_CONFIRMATIONS_PER_BINDING: usize = 64;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Holds the same transaction and its locks. These observations do not prove
/// confirmation authority, impact coverage, policy admission or publication.
pub struct LockedGovernanceConfirmationCandidates<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    steps: Vec<BindingConfirmationStepCandidate>,
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    observed_at: i64,
}

impl<'db> LockedGovernanceConfirmationCandidates<'_, 'db> {
    pub fn steps(&self) -> &[BindingConfirmationStepCandidate] {
        &self.steps
    }

    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    /// Capture candidate affected bindings after the earlier batch locks.
    /// The result does not prove the full authorization impact.
    pub async fn lock_affected_bindings<'b>(
        &'b mut self,
        authority: &UnifiedDatabaseAuthority,
        batch: &GovernanceBatch,
        timeout: Duration,
    ) -> Result<super::LockedGovernanceImpactCandidates<'b, 'db>, GovernanceBindingLockError> {
        if self.batch_id != batch.batch_id() || self.batch_digest != *batch.digest() {
            return Err(GovernanceBindingLockError::Conflict);
        }
        super::governance_impact_lock::lock(
            self.transaction,
            authority,
            batch,
            self.observed_at,
            timeout,
        )
        .await
    }
}

fn unknown<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Unknown
}
fn conflict<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Conflict
}

/// Only invoked through the rule-set guard for the same batch and transaction.
/// All writers must use compatible locks. A caller must bound the entire
/// transaction and discard the connection after an error or cancellation.
pub(super) async fn lock<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    batch: &GovernanceBatch,
    observed_at: i64,
    timeout: Duration,
) -> Result<LockedGovernanceConfirmationCandidates<'a, 'db>, GovernanceBindingLockError> {
    if observed_at <= 0 || timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(GovernanceBindingLockError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        lock_inner(transaction, authority, batch, observed_at),
    )
    .await
    .unwrap_or(Err(GovernanceBindingLockError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(GovernanceBindingLockError::InvalidRequest) => "invalid",
        Err(GovernanceBindingLockError::Conflict) => "conflict",
        Err(GovernanceBindingLockError::BudgetExceeded) => "budget",
        Err(GovernanceBindingLockError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_governance_confirmation_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_confirmation_lock_total", "outcome" => outcome)
        .increment(1);
    Ok(LockedGovernanceConfirmationCandidates {
        transaction,
        steps: result?,
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        observed_at,
    })
}

async fn lock_inner(
    transaction: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    batch: &GovernanceBatch,
    observed_at: i64,
) -> Result<Vec<BindingConfirmationStepCandidate>, GovernanceBindingLockError> {
    authority.verify_in_tx(transaction).await.map_err(unknown)?;
    let rows = lock_rows(transaction, batch, observed_at).await?;
    authority.verify_in_tx(transaction).await.map_err(unknown)?;
    Ok(rows)
}

pub(super) async fn lock_rows(
    transaction: &mut Transaction<'_, MySql>,
    batch: &GovernanceBatch,
    observed_at: i64,
) -> Result<Vec<BindingConfirmationStepCandidate>, GovernanceBindingLockError> {
    let mut new_bindings = BTreeSet::new();
    let mut new_binding_confirmations = BTreeSet::new();
    let mut new_rule_confirmations = BTreeSet::new();
    for change in batch.changes() {
        match &change.draft().action {
            GovernanceAction::ConfirmBinding {
                binding,
                confirmation,
                ..
            }
            | GovernanceAction::BindRuleSet {
                binding,
                confirmation,
                ..
            } => {
                if !confirmation_timeline_valid_at(
                    &confirmation.confirmed_at,
                    confirmation.revocation,
                    observed_at,
                ) || (matches!(change.draft().action, GovernanceAction::BindRuleSet { .. })
                    && !new_bindings.insert(binding.binding_id))
                    || !new_binding_confirmations.insert(confirmation.confirmation_id)
                {
                    return Err(GovernanceBindingLockError::Conflict);
                }
            }
            GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => {
                if !confirmation_timeline_valid_at(
                    &confirmation.confirmed_at,
                    confirmation.revocation,
                    observed_at,
                ) || !new_rule_confirmations.insert(confirmation.confirmation_id)
                {
                    return Err(GovernanceBindingLockError::Conflict);
                }
            }
            GovernanceAction::SetUserCardState { .. } | GovernanceAction::RetireRuleSet => {}
            GovernanceAction::RevokeConfirmation {
                revoked_at: removed_at,
                ..
            }
            | GovernanceAction::UnbindRuleSet { removed_at, .. } => {
                if *removed_at > observed_at {
                    return Err(GovernanceBindingLockError::Conflict);
                }
            }
        }
    }
    let mut existing = BTreeMap::new();
    for change in batch.changes() {
        if let GovernanceAction::ConfirmBinding {
            binding: binding_before,
            ..
        }
        | GovernanceAction::RevokeConfirmation { binding_before, .. }
        | GovernanceAction::UnbindRuleSet { binding_before, .. } = &change.draft().action
        {
            if !new_bindings.contains(&binding_before.binding_id)
                && existing
                    .insert(binding_before.binding_id, binding_before.rule_set_id)
                    .is_some_and(|prior| prior != binding_before.rule_set_id)
            {
                return Err(GovernanceBindingLockError::Conflict);
            }
        }
    }
    let mut candidates = Vec::with_capacity(existing.len());
    let mut remaining = MAX_TOTAL_BYTES;
    for (binding_id, rule_set_id) in existing {
        let rows = sqlx::query("SELECT LEFT(confirmation_id,17) AS confirmation_id, LEFT(binding_id,17) AS binding_id, LEFT(rule_set_id,17) AS rule_set_id, LEFT(version_bytes,256) AS version_bytes, LEFT(confirmer_user_id,17) AS confirmer_user_id, LEFT(scope_bytes,65537) AS scope_bytes, LEFT(operation_id,256) AS operation_id, LEFT(confirmed_at_bytes,256) AS confirmed_at_bytes, revoked_at, LEFT(revoked_by,17) AS revoked_by FROM memory_binding_confirmation WHERE binding_id=? ORDER BY confirmation_id LIMIT ? FOR UPDATE")
            .bind(binding_id.as_bytes().as_slice()).bind((MAX_CONFIRMATIONS_PER_BINDING + 1) as i64)
            .fetch_all(&mut **transaction).await.map_err(unknown)?;
        if rows.len() > MAX_CONFIRMATIONS_PER_BINDING {
            return Err(GovernanceBindingLockError::BudgetExceeded);
        }
        let mut confirmations = Vec::with_capacity(rows.len());
        for row in rows {
            let observed_version: Vec<u8> = row.try_get("version_bytes").map_err(unknown)?;
            let scope: Vec<u8> = row.try_get("scope_bytes").map_err(unknown)?;
            let operation_id: Vec<u8> = row.try_get("operation_id").map_err(unknown)?;
            let confirmed_at: Vec<u8> = row.try_get("confirmed_at_bytes").map_err(unknown)?;
            for length in [
                observed_version.len(),
                scope.len(),
                operation_id.len(),
                confirmed_at.len(),
            ] {
                remaining = remaining
                    .checked_sub(length)
                    .ok_or(GovernanceBindingLockError::BudgetExceeded)?;
            }
            let revocation = removal(
                row.try_get("revoked_at").map_err(unknown)?,
                row.try_get("revoked_by").map_err(unknown)?,
            )
            .map_err(conflict)?;
            if !confirmation_timeline_valid_at(&confirmed_at, revocation, observed_at) {
                return Err(GovernanceBindingLockError::Conflict);
            }
            confirmations.push(BindingConfirmationRecord {
                confirmation_id: id(row.try_get("confirmation_id").map_err(unknown)?)
                    .map_err(conflict)?,
                binding_id: id(row.try_get("binding_id").map_err(unknown)?).map_err(conflict)?,
                rule_set_id: id(row.try_get("rule_set_id").map_err(unknown)?).map_err(conflict)?,
                observed_version,
                confirmer_user_id: id(row.try_get("confirmer_user_id").map_err(unknown)?)
                    .map_err(conflict)?,
                scope,
                operation_id,
                confirmed_at,
                revocation,
            });
        }
        candidates.push(BindingConfirmationSetCandidate {
            binding_id,
            rule_set_id,
            confirmations,
        });
    }
    for confirmation_id in new_binding_confirmations {
        let existing = sqlx::query("SELECT confirmation_id FROM memory_binding_confirmation WHERE confirmation_id=? FOR UPDATE")
            .bind(confirmation_id.as_bytes().as_slice()).fetch_optional(&mut **transaction).await.map_err(unknown)?;
        if existing.is_some() {
            return Err(GovernanceBindingLockError::Conflict);
        }
    }
    for confirmation_id in new_rule_confirmations {
        let existing = sqlx::query("SELECT confirmation_id FROM memory_rule_set_change_confirmation WHERE confirmation_id=? FOR UPDATE")
            .bind(confirmation_id.as_bytes().as_slice()).fetch_optional(&mut **transaction).await.map_err(unknown)?;
        if existing.is_some() {
            return Err(GovernanceBindingLockError::Conflict);
        }
    }
    let steps =
        plan_binding_confirmation_sequence(batch, &candidates).map_err(|error| match error {
            ConfirmationSequenceError::BudgetExceeded => GovernanceBindingLockError::BudgetExceeded,
            ConfirmationSequenceError::Invalid
            | ConfirmationSequenceError::Incomplete
            | ConfirmationSequenceError::Conflict => GovernanceBindingLockError::Conflict,
        })?;
    Ok(steps)
}
