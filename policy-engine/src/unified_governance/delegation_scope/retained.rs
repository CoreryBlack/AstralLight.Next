//! Narrowly recognize unchanged rules on the actor's own confirmed binding.

use std::collections::{BTreeMap, BTreeSet};

use astral_types::unified_authorization::{
    BindingConfirmationState, BindingRecord, RuleSetChangeConfirmationState, ValidityWindow,
};

use crate::unified_rules::{BindingInput, LoadedBindingRow};

use super::{
    BatchDelegationCoverageRequest, GovernanceRuleImpactCandidate, ImpactKey, RuleImpactSide,
    MAX_BINDINGS,
};

pub(super) fn key(impact: &GovernanceRuleImpactCandidate) -> ImpactKey {
    (
        impact.operation_id(),
        impact.binding().binding_id,
        impact.rule().rule_id.clone(),
    )
}

/// The caller must authenticate these observations and preserve the same locks
/// through admission and commit. Incomplete or ambiguous facts retain the
/// original conservative assessment; this function never issues a permit.
pub(super) fn confirmed_self_rules(
    request: &BatchDelegationCoverageRequest<'_>,
    rows: &[LoadedBindingRow<'_>],
    candidates: &[BindingInput<'_>],
) -> BTreeSet<ImpactKey> {
    let mut retained = BTreeSet::new();
    if rows.len() != candidates.len()
        || rows.len() > MAX_BINDINGS
        || !request.plan.matches_inputs(request.batch, request.steps)
    {
        return retained;
    }
    let actor = request.batch.actor();
    let mut confirmed: BTreeMap<_, (&BindingRecord, [u8; 32])> = BTreeMap::new();
    for (row, candidate) in rows.iter().zip(candidates) {
        let (
            LoadedBindingRow::Loaded(loaded),
            BindingInput::Present {
                version,
                binding_confirmation: BindingConfirmationState::Active,
                change_confirmation: RuleSetChangeConfirmationState::Active,
                ..
            },
        ) = (row, candidate)
        else {
            continue;
        };
        if loaded.binding.user_card_id != actor.user_card_id
            || loaded.binding.removal.is_some()
            || confirmed
                .insert(loaded.binding.binding_id, (loaded.binding, *version.hash()))
                .is_some()
        {
            return BTreeSet::new();
        }
    }
    let mut before = BTreeMap::new();
    for impact in request.plan.impacts() {
        if impact.side() == RuleImpactSide::Before && before.insert(key(impact), impact).is_some() {
            return BTreeSet::new();
        }
    }
    for after in request.plan.impacts() {
        if after.side() != RuleImpactSide::After {
            continue;
        }
        let key = key(after);
        let Some(previous) = before.get(&key) else {
            continue;
        };
        let affected = after.binding();
        let Some((binding, hash)) = confirmed.get(&affected.binding_id) else {
            continue;
        };
        if affected != previous.binding()
            || affected.beneficiary_user_id != actor.user_id
            || affected.user_card_id != actor.user_card_id
            || affected.tenant_id != actor.tenant_id
            || affected.rule_set_id != binding.rule_set_id
            || affected.owner_scope != binding.owner_scope
            || affected.tenant_scope != binding.tenant_scope
            || ValidityWindow::normalize_optional(affected.validity)
                != ValidityWindow::normalize_optional(binding.validity)
            || previous.version_hash() != hash
            || previous.rule() != after.rule()
        {
            continue;
        }
        retained.insert(key);
    }
    retained
}
