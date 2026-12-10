//! Conservative candidate check for the possible scope of an access expansion.
//!
//! The caller must still establish complete actor bindings, identity, target
//! ancestry, confirmation authority, trusted time, and same-transaction
//! PolicyEngine admission. No result here is an authorization or receipt.

use std::collections::BTreeSet;

use astral_types::unified_authorization::{
    AuthorizationId, BindingConfirmationState, GovernanceBatch, OwnerScope, RuleEffect,
    RuleSetChangeConfirmationState, TenantScope, ValidityWindow,
};

use crate::unified_rules::{
    candidate_bindings_from_loaded, BindingInput, CandidateRegistry, LoadedBindingRow,
    RegistryState, TenantRelation,
};

use super::{
    GovernanceImpactStepCandidate, GovernanceRuleImpactCandidate, GovernanceRuleImpactPlan,
    RuleImpactSide,
};

const MAX_BINDINGS: usize = 64;
const MAX_RULES: usize = 4096;
const MAX_BATCH_RULE_CHECKS: usize = 65_536;

mod retained;
type ImpactKey = (AuthorizationId, AuthorizationId, String);

pub struct DelegationCoverageRequest<'a> {
    pub impact: &'a GovernanceRuleImpactCandidate,
    /// The target tenant's relation to the actor's tenant, resolved separately.
    pub target_relation: TenantRelation,
    pub observed_at: i64,
    pub actor_card_validity: Option<ValidityWindow>,
}

pub struct BatchDelegationCoverageRequest<'a> {
    pub batch: &'a GovernanceBatch,
    pub steps: &'a [GovernanceImpactStepCandidate],
    pub plan: &'a GovernanceRuleImpactPlan,
    pub target_relation: TenantRelation,
    pub observed_at: i64,
    pub actor_card_validity: Option<ValidityWindow>,
}

/// A mathematical candidate only. Missing observations never become Covered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegationCoverageCandidate {
    NoExpansion,
    Covered,
    Denied,
    SelfConfirmation,
    NotCovered,
    Incomplete,
    BudgetExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Interval {
    start: i64,
    end: Option<i64>,
}

fn interval(now: i64, windows: &[Option<ValidityWindow>]) -> Option<Interval> {
    let mut result = Interval {
        start: now,
        end: None,
    };
    for window in windows.iter().flatten() {
        if let Some(from) = window.from {
            result.start = result.start.max(from);
        }
        if let Some(until) = window.until {
            result.end = Some(result.end.map_or(until, |current| current.min(until)));
        }
    }
    result
        .end
        .is_none_or(|end| result.start < end)
        .then_some(result)
}

fn overlaps(left: Interval, right: Interval) -> bool {
    left.end.is_none_or(|end| right.start < end) && right.end.is_none_or(|end| left.start < end)
}

fn covers(target: Interval, intervals: &mut [Interval]) -> bool {
    intervals.sort_unstable_by_key(|row| row.start);
    let mut cursor = target.start;
    for row in intervals {
        if row.start > cursor {
            return false;
        }
        match row.end {
            None => return true,
            Some(end) if end > cursor => cursor = end,
            Some(_) => continue,
        }
        if target.end.is_some_and(|end| cursor >= end) {
            return true;
        }
    }
    false
}

fn narrower_owner(a: OwnerScope, b: OwnerScope) -> OwnerScope {
    if a == OwnerScope::SelfUser || b == OwnerScope::SelfUser {
        OwnerScope::SelfUser
    } else {
        OwnerScope::AllUsers
    }
}

fn narrower_tenant(a: TenantScope, b: TenantScope) -> TenantScope {
    if a == TenantScope::SelfTenant || b == TenantScope::SelfTenant {
        TenantScope::SelfTenant
    } else {
        TenantScope::SelfAndDescendants
    }
}

/// Determine whether all potential targets and times of one candidate
/// expansion are covered. ALLOW intervals may join; any overlapping DENY from
/// any supplied applicable binding wins. This never grants a governance action.
pub fn assess_delegation_candidate(
    request: &DelegationCoverageRequest<'_>,
    registry: &impl CandidateRegistry,
    bindings: &[BindingInput<'_>],
) -> DelegationCoverageCandidate {
    use DelegationCoverageCandidate as Outcome;
    let impact = request.impact;
    if request.observed_at <= 0
        || request
            .actor_card_validity
            .is_some_and(|window| !window.contains(request.observed_at))
        || bindings.len() > MAX_BINDINGS
    {
        return if bindings.len() > MAX_BINDINGS {
            Outcome::BudgetExceeded
        } else {
            Outcome::Incomplete
        };
    }
    if !impact.may_expand_access() {
        return Outcome::NoExpansion;
    }
    if impact.may_self_expand() {
        return Outcome::SelfConfirmation;
    }
    let target = impact.binding();
    let same_tenant = impact.actor_tenant_id() == target.tenant_id;
    if !same_tenant {
        match request.target_relation {
            TenantRelation::Descendant => {}
            TenantRelation::Unrelated => return Outcome::NotCovered,
            TenantRelation::Unknown => return Outcome::Incomplete,
        }
    }
    let target_owner = narrower_owner(target.owner_scope, impact.rule().owner_scope);
    let target_tenant = narrower_tenant(target.tenant_scope, impact.rule().tenant_scope);
    let Some(affected_time) = interval(
        request.observed_at,
        &[target.validity, impact.rule().validity],
    ) else {
        return Outcome::NoExpansion;
    };
    if registry.state(&impact.rule().resource, &impact.rule().action) != RegistryState::Active {
        return Outcome::Incomplete;
    }
    let mut incomplete = false;
    let mut rule_count = 0usize;
    let mut allows = Vec::new();
    let mut current_allow = false;
    for binding in bindings {
        let BindingInput::Present {
            version,
            validity,
            owner_scope,
            tenant_scope,
            binding_confirmation,
            change_confirmation,
        } = binding
        else {
            if matches!(binding, BindingInput::Incomplete) {
                incomplete = true;
            }
            continue;
        };
        if *binding_confirmation == BindingConfirmationState::Withdrawn {
            continue;
        }
        if *binding_confirmation != BindingConfirmationState::Active
            || *change_confirmation != RuleSetChangeConfirmationState::Active
            || validity.is_some_and(|window| !window.is_valid())
        {
            incomplete = true;
            continue;
        }
        rule_count = match rule_count.checked_add(version.rules().rules().len()) {
            Some(count) if count <= MAX_RULES => count,
            _ => return Outcome::BudgetExceeded,
        };
        if version
            .rules()
            .rules()
            .iter()
            .any(|rule| registry.state(&rule.resource, &rule.action) != RegistryState::Active)
        {
            incomplete = true;
            continue;
        }
        for rule in version.rules().rules() {
            if rule.resource != impact.rule().resource || rule.action != impact.rule().action {
                continue;
            }
            let Some(active_time) = interval(
                request.observed_at,
                &[*validity, rule.validity, request.actor_card_validity],
            ) else {
                continue;
            };
            let active_now = active_time.start == request.observed_at;
            let overlaps_affected = overlaps(affected_time, active_time);
            if !overlaps_affected && !active_now {
                continue;
            }
            let actor_owner = narrower_owner(*owner_scope, rule.owner_scope);
            let actor_tenant = narrower_tenant(*tenant_scope, rule.tenant_scope);
            let beneficiary_is_actor = target.beneficiary_user_id == impact.actor_user_id();
            match rule.effect {
                RuleEffect::Deny => {
                    // A type-only request has no object scope predicate. Even
                    // a self-scoped DENY can therefore overlap the expansion.
                    return Outcome::Denied;
                }
                RuleEffect::Allow => {
                    let owners_cover = actor_owner == OwnerScope::AllUsers
                        || (target_owner == OwnerScope::SelfUser && beneficiary_is_actor);
                    let tenants_cover = if same_tenant {
                        target_tenant == TenantScope::SelfTenant
                            || actor_tenant == TenantScope::SelfAndDescendants
                    } else {
                        actor_tenant == TenantScope::SelfAndDescendants
                    };
                    if owners_cover && tenants_cover {
                        current_allow |= active_now;
                        if overlaps_affected {
                            allows.push(active_time);
                        }
                    }
                }
            }
        }
    }
    if incomplete {
        Outcome::Incomplete
    } else if current_allow && covers(affected_time, &mut allows) {
        Outcome::Covered
    } else {
        Outcome::NotCovered
    }
}

/// Evaluate every candidate expansion in one correlated plan. This does not
/// replace the separate management-action checks or prove source completeness.
pub fn assess_batch_delegation_candidates(
    request: &BatchDelegationCoverageRequest<'_>,
    registry: &impl CandidateRegistry,
    bindings: &[BindingInput<'_>],
) -> DelegationCoverageCandidate {
    assess_batch(request, registry, bindings, &BTreeSet::new())
}

/// Identify exactly retained rules for the actor's own still-confirmed card.
/// Rows and the result remain candidates: the runtime must authenticate the
/// actor, prove complete source/publication coverage and recheck in the same
/// transaction before a write. Other cards receive the conservative treatment.
pub fn assess_loaded_batch_delegation_candidates(
    request: &BatchDelegationCoverageRequest<'_>,
    registry: &impl CandidateRegistry,
    rows: &[LoadedBindingRow<'_>],
) -> DelegationCoverageCandidate {
    let bindings = candidate_bindings_from_loaded(request.batch.actor(), request.observed_at, rows);
    let retained = retained::confirmed_self_rules(request, rows, &bindings);
    assess_batch(request, registry, &bindings, &retained)
}

fn assess_batch(
    request: &BatchDelegationCoverageRequest<'_>,
    registry: &impl CandidateRegistry,
    bindings: &[BindingInput<'_>],
    retained: &BTreeSet<ImpactKey>,
) -> DelegationCoverageCandidate {
    use DelegationCoverageCandidate as Outcome;
    if request.observed_at <= 0
        || request
            .actor_card_validity
            .is_some_and(|window| !window.contains(request.observed_at))
        || !request.plan.matches_inputs(request.batch, request.steps)
        || request
            .plan
            .impacts()
            .iter()
            .any(|impact| !impact.matches_batch(request.batch))
    {
        return Outcome::Incomplete;
    }
    if bindings.len() > MAX_BINDINGS {
        return Outcome::BudgetExceeded;
    }
    let potential = request
        .plan
        .impacts()
        .iter()
        .filter(|impact| impact.may_expand_access() && !retained.contains(&retained::key(impact)))
        .count();
    if potential == 0 {
        return Outcome::NoExpansion;
    }
    let actor_rules = bindings.iter().try_fold(0usize, |total, binding| {
        let count = match binding {
            BindingInput::Present { version, .. } => version.rules().rules().len(),
            _ => 0,
        };
        total.checked_add(count).filter(|count| *count <= MAX_RULES)
    });
    if actor_rules
        .and_then(|count| count.checked_mul(potential))
        .is_none_or(|checks| checks > MAX_BATCH_RULE_CHECKS)
    {
        return Outcome::BudgetExceeded;
    }
    let mut covered = false;
    let mut self_confirmation = false;
    let mut incomplete = false;
    let mut not_covered = false;
    for impact in
        request.plan.impacts().iter().filter(|impact| {
            impact.may_expand_access() && !retained.contains(&retained::key(impact))
        })
    {
        let per_impact = DelegationCoverageRequest {
            impact,
            target_relation: request.target_relation,
            observed_at: request.observed_at,
            actor_card_validity: request.actor_card_validity,
        };
        match assess_delegation_candidate(&per_impact, registry, bindings) {
            Outcome::Denied => return Outcome::Denied,
            Outcome::SelfConfirmation => self_confirmation = true,
            Outcome::Incomplete => incomplete = true,
            Outcome::NotCovered => not_covered = true,
            Outcome::Covered => covered = true,
            Outcome::NoExpansion => {}
            Outcome::BudgetExceeded => return Outcome::BudgetExceeded,
        }
    }
    if self_confirmation {
        Outcome::SelfConfirmation
    } else if incomplete {
        Outcome::Incomplete
    } else if not_covered {
        Outcome::NotCovered
    } else if covered {
        Outcome::Covered
    } else {
        Outcome::NoExpansion
    }
}

#[cfg(test)]
mod tests;
