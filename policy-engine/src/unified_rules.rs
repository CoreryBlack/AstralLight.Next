//! Pure rule-match planning for the unified authorization model.
//!
//! This module cannot issue an admission: callers must still prove session and
//! dual-card identity, confirmation authority, publication completeness,
//! resource ownership, fresh dependencies, trusted time and applicable audit.
//! In particular, `PossibleAllow` must never be translated directly into a
//! `PolicyDecision`. The existing formal entry remains `PolicyEngine::evaluate`.

use astral_types::unified_authorization::{
    AuthorizationId, BindingConfirmationState, IntegrityCheckedRuleSetVersion, OwnerScope,
    RegistryLookup, RegistrySnapshot, RuleEffect, RuleSetChangeConfirmationState, TenantScope,
    ValidityWindow,
};

mod freshness;
mod loaded;
pub use freshness::{
    compare_candidate_dependencies, CandidateDependencyError, CandidateDependencyInput,
    CandidateDependencySnapshot, CandidateFreshness, CandidateSessionBinding,
    CandidateSessionDependency, CandidateTokenSession, RuleSetDependency, TargetDependency,
};
pub use loaded::{
    analyze_loaded_candidates, candidate_bindings_from_loaded, LoadedBinding, LoadedBindingRow,
};

/// A registry observation supplied by a caller. This is not a proof of freshness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryState {
    Active,
    Inactive,
    Unknown,
}

/// Exact resource/action lookup, including retired and unavailable states.
pub trait CandidateRegistry {
    fn state(&self, resource: &str, action: &str) -> RegistryState;
    fn validates_version(&self, version: &IntegrityCheckedRuleSetVersion) -> bool {
        version
            .rules()
            .resource_actions()
            .all(|(r, a)| self.state(r, a) == RegistryState::Active)
    }
}

impl CandidateRegistry for RegistrySnapshot {
    fn validates_version(&self, version: &IntegrityCheckedRuleSetVersion) -> bool {
        version.rules().registered_in(self)
    }

    fn state(&self, resource: &str, action: &str) -> RegistryState {
        match self.lookup(resource, action) {
            RegistryLookup::Active => RegistryState::Active,
            RegistryLookup::Inactive | RegistryLookup::Missing => RegistryState::Inactive,
        }
    }
}

/// An ancestry observation for the exact card and target tenants in the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantRelation {
    Descendant,
    Unrelated,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateTarget {
    /// Type-level request; the eventual admission must return a filtering scope.
    TypeOnly,
    /// Object attributes must come from the trusted business owner.
    Object {
        owner: Option<AuthorizationId>,
        tenant: Option<AuthorizationId>,
        relation: TenantRelation,
    },
    /// The target owner explicitly established a tenant-owned object with no
    /// personal user owner. This is distinct from an unknown/missing owner.
    TenantObject {
        tenant: Option<AuthorizationId>,
        relation: TenantRelation,
    },
}

pub struct CandidateRequest<'a> {
    pub user_id: AuthorizationId,
    pub card_tenant_id: AuthorizationId,
    pub resource: &'a str,
    pub action: &'a str,
    pub observed_at: i64,
    pub target: CandidateTarget,
}

/// Candidate facts from a binding. None of these variants is durable proof.
pub enum BindingInput<'a> {
    /// The caller observed a withdrawn binding or revoked binding confirmation.
    Withdrawn,
    /// A binding, confirmation, version or other required fact is unavailable.
    Incomplete,
    /// A structurally valid candidate; confirmation and authority are checked elsewhere.
    Present {
        version: &'a IntegrityCheckedRuleSetVersion,
        validity: Option<ValidityWindow>,
        owner_scope: OwnerScope,
        tenant_scope: TenantScope,
        binding_confirmation: BindingConfirmationState,
        change_confirmation: RuleSetChangeConfirmationState,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateOutcome {
    MatchingDeny,
    Incomplete,
    PossibleAllow,
    NoMatch,
    Unregistered,
}

/// Planning result only; it carries no proof and is not an admission token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateAnalysis {
    pub outcome: CandidateOutcome,
    /// Earliest subsequent matching binding/rule window boundary, if any.
    pub next_transition: Option<i64>,
    /// Most restrictive scope among matching ALLOWs for a type-level request.
    pub owner_scope: Option<OwnerScope>,
    pub tenant_scope: Option<TenantScope>,
}

fn stricter_owner(left: OwnerScope, right: OwnerScope) -> OwnerScope {
    if left == OwnerScope::SelfUser || right == OwnerScope::SelfUser {
        OwnerScope::SelfUser
    } else {
        OwnerScope::AllUsers
    }
}

fn stricter_tenant(left: TenantScope, right: TenantScope) -> TenantScope {
    if left == TenantScope::SelfTenant || right == TenantScope::SelfTenant {
        TenantScope::SelfTenant
    } else {
        TenantScope::SelfAndDescendants
    }
}

fn record_transition(next: &mut Option<i64>, window: Option<ValidityWindow>, now: i64) {
    if let Some(window) = window {
        for boundary in [window.from, window.until].into_iter().flatten() {
            if boundary > now {
                *next = Some(next.map_or(boundary, |current| current.min(boundary)));
            }
        }
    }
}

fn scope_matches(
    request: &CandidateRequest<'_>,
    owner_scope: OwnerScope,
    tenant_scope: TenantScope,
) -> Option<bool> {
    let (tenant, relation) = match request.target {
        CandidateTarget::TypeOnly => return Some(true),
        CandidateTarget::Object {
            owner,
            tenant,
            relation,
        } => {
            let owner = owner?;
            if owner_scope == OwnerScope::SelfUser && owner != request.user_id {
                return Some(false);
            }
            (tenant, relation)
        }
        CandidateTarget::TenantObject { tenant, relation } => {
            if owner_scope == OwnerScope::SelfUser {
                return Some(false);
            }
            (tenant, relation)
        }
    };

    let tenant = tenant?;
    if tenant == request.card_tenant_id {
        return Some(true);
    }
    if tenant_scope == TenantScope::SelfTenant {
        return Some(false);
    }
    match relation {
        TenantRelation::Descendant => Some(true),
        TenantRelation::Unrelated => Some(false),
        TenantRelation::Unknown => None,
    }
}

/// Aggregate exact candidate matches across every supplied binding.
///
/// A verified caller must separately prove the supplied binding set is complete,
/// every present binding belongs to the selected card, both confirmations are
/// authorized and current, the registry and target facts are fresh, and the
/// result is rechecked against all dependencies before any actual decision.
pub fn analyze_candidates(
    request: &CandidateRequest<'_>,
    registry: &impl CandidateRegistry,
    bindings: &[BindingInput<'_>],
) -> CandidateAnalysis {
    let mut analysis = CandidateAnalysis {
        outcome: CandidateOutcome::NoMatch,
        next_transition: None,
        owner_scope: None,
        tenant_scope: None,
    };
    match registry.state(request.resource, request.action) {
        RegistryState::Inactive => {
            analysis.outcome = CandidateOutcome::Unregistered;
            return analysis;
        }
        RegistryState::Unknown => {
            analysis.outcome = CandidateOutcome::Incomplete;
            return analysis;
        }
        RegistryState::Active => {}
    }

    let mut deny = false;
    let mut incomplete = false;
    let mut allow = false;
    let mut allowed_owner = OwnerScope::AllUsers;
    let mut allowed_tenant = TenantScope::SelfAndDescendants;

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

        match binding_confirmation {
            BindingConfirmationState::Withdrawn => continue,
            BindingConfirmationState::Invalid => {
                incomplete = true;
                continue;
            }
            BindingConfirmationState::Active => {}
        }
        if *change_confirmation != RuleSetChangeConfirmationState::Active {
            incomplete = true;
            continue;
        }
        if validity.is_some_and(|window| !window.is_valid()) {
            incomplete = true;
            continue;
        }
        // A corrupt or unregistered unrelated entry makes the whole version
        // unusable; it cannot be ignored just because a different rule matched.
        if !registry.validates_version(version) {
            incomplete = true;
            continue;
        }

        record_transition(
            &mut analysis.next_transition,
            *validity,
            request.observed_at,
        );
        for rule in version.rules().matching(request.resource, request.action) {
            record_transition(
                &mut analysis.next_transition,
                rule.validity,
                request.observed_at,
            );
            if validity.is_some_and(|window| !window.contains(request.observed_at))
                || rule
                    .validity
                    .is_some_and(|window| !window.contains(request.observed_at))
            {
                continue;
            }
            let owner = stricter_owner(*owner_scope, rule.owner_scope);
            let tenant = stricter_tenant(*tenant_scope, rule.tenant_scope);
            match scope_matches(request, owner, tenant) {
                Some(false) => continue,
                None => {
                    incomplete = true;
                    continue;
                }
                Some(true) => {}
            }
            match rule.effect {
                RuleEffect::Deny => deny = true,
                RuleEffect::Allow => {
                    allow = true;
                    allowed_owner = stricter_owner(allowed_owner, owner);
                    allowed_tenant = stricter_tenant(allowed_tenant, tenant);
                }
            }
        }
    }

    analysis.outcome = if deny {
        CandidateOutcome::MatchingDeny
    } else if incomplete {
        CandidateOutcome::Incomplete
    } else if allow {
        analysis.owner_scope = Some(allowed_owner);
        analysis.tenant_scope = Some(allowed_tenant);
        CandidateOutcome::PossibleAllow
    } else {
        CandidateOutcome::NoMatch
    };
    analysis
}

#[cfg(test)]
mod tests;
