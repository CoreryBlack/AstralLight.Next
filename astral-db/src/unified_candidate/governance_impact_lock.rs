//! Bounded reverse binding scan after the governance candidate locks.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{GovernanceAction, GovernanceBatch, ValidityWindow};
use policy_engine::unified_governance::{
    plan_governance_impact_sequence, AffectedBindingCandidate, GovernanceImpactStepCandidate,
    ImpactCoverageCandidate, ImpactSequenceError, RuleSetConsumersCandidate,
};
use sqlx::{mysql::MySqlRow, MySql, Row, Transaction};

use super::{id, owner_scope, tenant_scope, GovernanceBindingLockError};
use crate::UnifiedDatabaseAuthority;

const MAX_CONSUMERS: usize = 4096;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Holds the same transaction. Impact rows are not a proof of complete scope,
/// per-resource effects, confirmer authority, policy admission or publication.
pub struct LockedGovernanceImpactCandidates<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    steps: Vec<GovernanceImpactStepCandidate>,
    observed_at: i64,
}

impl<'db> LockedGovernanceImpactCandidates<'_, 'db> {
    pub fn steps(&self) -> &[GovernanceImpactStepCandidate] {
        &self.steps
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    /// The candidate time shared by all preceding locks. It is not a trusted
    /// clock or a proof that the observations remain valid until commit.
    pub(crate) fn observed_at(&self) -> i64 {
        self.observed_at
    }
}

fn unknown<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Unknown
}
fn conflict<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Conflict
}

fn decode_binding(row: MySqlRow) -> Result<AffectedBindingCandidate, GovernanceBindingLockError> {
    let removed_at: Option<i64> = row.try_get("removed_at").map_err(unknown)?;
    let removed_by: Option<Vec<u8>> = row.try_get("removed_by").map_err(unknown)?;
    if removed_at.is_some() || removed_by.is_some() {
        return Err(GovernanceBindingLockError::Conflict);
    }
    let card = id(row.try_get("binding_card_id").map_err(unknown)?).map_err(conflict)?;
    let linked_card = id(row
        .try_get::<Option<Vec<u8>>, _>("card_id")
        .map_err(unknown)?
        .ok_or(GovernanceBindingLockError::Conflict)?)
    .map_err(conflict)?;
    if card != linked_card {
        return Err(GovernanceBindingLockError::Conflict);
    }
    let user = row
        .try_get::<Option<Vec<u8>>, _>("user_id")
        .map_err(unknown)?
        .ok_or(GovernanceBindingLockError::Conflict)?;
    let tenant = row
        .try_get::<Option<Vec<u8>>, _>("tenant_id")
        .map_err(unknown)?
        .ok_or(GovernanceBindingLockError::Conflict)?;
    let owner: Vec<u8> = row.try_get("owner_scope").map_err(unknown)?;
    let tenant_scope_bytes: Vec<u8> = row.try_get("tenant_scope").map_err(unknown)?;
    let validity = ValidityWindow::normalize_optional(Some(ValidityWindow {
        from: row.try_get("valid_from").map_err(unknown)?,
        until: row.try_get("valid_until").map_err(unknown)?,
    }));
    Ok(AffectedBindingCandidate {
        binding_id: id(row.try_get("binding_id").map_err(unknown)?).map_err(conflict)?,
        rule_set_id: id(row.try_get("rule_set_id").map_err(unknown)?).map_err(conflict)?,
        user_card_id: card,
        beneficiary_user_id: id(user).map_err(conflict)?,
        tenant_id: id(tenant).map_err(conflict)?,
        owner_scope: owner_scope(&owner).map_err(conflict)?,
        tenant_scope: tenant_scope(&tenant_scope_bytes).map_err(conflict)?,
        validity,
    })
}

/// Called only after the same batch's card, rule-set and confirmation guards.
/// The whole transaction, lock order and authoritative time must be bounded
/// and verified by the caller; unknown results require rollback and disposal.
pub(super) async fn lock<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    batch: &GovernanceBatch,
    observed_at: i64,
    timeout: Duration,
) -> Result<LockedGovernanceImpactCandidates<'a, 'db>, GovernanceBindingLockError> {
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
    metrics::histogram!("astral_unified_governance_impact_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_impact_lock_total", "outcome" => outcome)
        .increment(1);
    Ok(LockedGovernanceImpactCandidates {
        transaction,
        steps: result?,
        observed_at,
    })
}

async fn lock_inner(
    transaction: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    batch: &GovernanceBatch,
    observed_at: i64,
) -> Result<Vec<GovernanceImpactStepCandidate>, GovernanceBindingLockError> {
    authority.verify_in_tx(transaction).await.map_err(unknown)?;
    let sets: BTreeSet<_> = batch
        .changes()
        .iter()
        .map(|change| change.draft().expected_rule_set.rule_set_id)
        .collect();
    let mut full_sets = BTreeSet::new();
    let mut created = BTreeSet::new();
    for change in batch.changes() {
        match &change.draft().action {
            GovernanceAction::BindRuleSet { binding, .. } => {
                created.insert(binding.binding_id);
            }
            GovernanceAction::ReplaceRuleSetVersion { .. } => {
                full_sets.insert(change.draft().expected_rule_set.rule_set_id);
            }
            GovernanceAction::UnbindRuleSet { .. } => {}
        }
    }
    let mut removed = BTreeMap::<_, BTreeSet<_>>::new();
    for change in batch.changes() {
        if let GovernanceAction::UnbindRuleSet { binding_before, .. } = &change.draft().action {
            if !created.contains(&binding_before.binding_id) {
                removed
                    .entry(change.draft().expected_rule_set.rule_set_id)
                    .or_default()
                    .insert(binding_before.binding_id);
            }
        }
    }
    let mut candidates = Vec::with_capacity(sets.len());
    let mut total = 0usize;
    for rule_set_id in sets {
        let remaining = MAX_CONSUMERS
            .checked_sub(total)
            .ok_or(GovernanceBindingLockError::BudgetExceeded)?;
        let (coverage, rows) = if full_sets.contains(&rule_set_id) {
            let rows = sqlx::query("SELECT LEFT(b.binding_id,17) AS binding_id, LEFT(b.rule_set_id,17) AS rule_set_id, LEFT(b.user_card_id,17) AS binding_card_id, b.valid_from, b.valid_until, LEFT(b.owner_scope,25) AS owner_scope, LEFT(b.tenant_scope,25) AS tenant_scope, b.removed_at, LEFT(b.removed_by,17) AS removed_by, LEFT(c.user_card_id,17) AS card_id, LEFT(c.user_id,17) AS user_id, LEFT(c.tenant_id,17) AS tenant_id FROM unified_auth_card_rule_set_binding b LEFT JOIN unified_auth_user_card c ON c.user_card_id=b.user_card_id WHERE b.rule_set_id=? AND (b.removed_at IS NULL OR b.removed_at<=0 OR b.removed_at>? OR b.removed_by IS NULL OR b.removed_by=X'00000000000000000000000000000000') ORDER BY b.binding_id LIMIT ? FOR UPDATE")
            .bind(rule_set_id.as_bytes().as_slice()).bind(observed_at).bind((remaining + 1) as i64)
            .fetch_all(&mut **transaction).await.map_err(unknown)?;
            (ImpactCoverageCandidate::FullRuleSet, rows)
        } else {
            let mut rows = Vec::new();
            if let Some(binding_ids) = removed.get(&rule_set_id) {
                for binding_id in binding_ids {
                    let row = sqlx::query("SELECT LEFT(b.binding_id,17) AS binding_id, LEFT(b.rule_set_id,17) AS rule_set_id, LEFT(b.user_card_id,17) AS binding_card_id, b.valid_from, b.valid_until, LEFT(b.owner_scope,25) AS owner_scope, LEFT(b.tenant_scope,25) AS tenant_scope, b.removed_at, LEFT(b.removed_by,17) AS removed_by, LEFT(c.user_card_id,17) AS card_id, LEFT(c.user_id,17) AS user_id, LEFT(c.tenant_id,17) AS tenant_id FROM unified_auth_card_rule_set_binding b LEFT JOIN unified_auth_user_card c ON c.user_card_id=b.user_card_id WHERE b.rule_set_id=? AND b.binding_id=? FOR UPDATE")
                        .bind(rule_set_id.as_bytes().as_slice()).bind(binding_id.as_bytes().as_slice())
                        .fetch_optional(&mut **transaction).await.map_err(unknown)?
                        .ok_or(GovernanceBindingLockError::Conflict)?;
                    rows.push(row);
                }
            }
            (ImpactCoverageCandidate::ChangedBindingsOnly, rows)
        };
        if rows.len() > remaining {
            return Err(GovernanceBindingLockError::BudgetExceeded);
        }
        total += rows.len();
        let bindings = rows
            .into_iter()
            .map(decode_binding)
            .collect::<Result<_, _>>()?;
        candidates.push(RuleSetConsumersCandidate {
            rule_set_id,
            coverage,
            bindings,
        });
    }
    let steps =
        plan_governance_impact_sequence(batch, &candidates).map_err(|error| match error {
            ImpactSequenceError::BudgetExceeded => GovernanceBindingLockError::BudgetExceeded,
            ImpactSequenceError::Invalid
            | ImpactSequenceError::Incomplete
            | ImpactSequenceError::Conflict => GovernanceBindingLockError::Conflict,
        })?;
    authority.verify_in_tx(transaction).await.map_err(unknown)?;
    Ok(steps)
}
