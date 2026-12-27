//! Pure rule-match planning for the unified authorization model.
//!
//! This module cannot issue an admission: callers must still prove session and
//! dual-card identity, confirmation authority, publication completeness,
//! resource ownership, fresh dependencies, trusted time and applicable audit.
//! In particular, `PossibleAllow` must never be translated directly into a
//! `PolicyDecision`. The existing formal entry remains `PolicyEngine::evaluate`.

use crate::memory_v1_formal::{
    card::{CardRules, Target, Verdict},
    MemoryV1PendingSource,
};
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TenantRelation {
    Descendant,
    Unrelated,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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
    ScopeDenied,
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

fn record_transition(next: &mut Option<i64>, window: Option<ValidityWindow>, now: i64) {
    if let Some(window) = window {
        for boundary in [window.from, window.until].into_iter().flatten() {
            if boundary > now {
                *next = Some(next.map_or(boundary, |current| current.min(boundary)));
            }
        }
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

    let (target, relation) = match request.target {
        CandidateTarget::TypeOnly => (Target::TypeOnly, TenantRelation::Unknown),
        CandidateTarget::Object {
            owner,
            tenant,
            relation,
        } => (
            Target::Object {
                owner_is_user: owner.map(|user| user == request.user_id),
                ownerless: false,
                same_tenant: tenant.map(|id| id == request.card_tenant_id),
            },
            relation,
        ),
        CandidateTarget::TenantObject { tenant, relation } => (
            Target::Object {
                owner_is_user: None,
                ownerless: true,
                same_tenant: tenant.map(|id| id == request.card_tenant_id),
            },
            relation,
        ),
    };
    let mut rules = CardRules::new(request.observed_at, target);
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
                rules.pending(MemoryV1PendingSource::ContextInvalid);
            }
            continue;
        };

        if !rules.confirmed(*binding_confirmation, *change_confirmation) {
            continue;
        }
        if validity.is_some_and(|window| !window.is_valid()) {
            rules.pending(MemoryV1PendingSource::ContextInvalid);
            continue;
        }
        // A corrupt or unregistered unrelated entry makes the whole version
        // unusable; it cannot be ignored just because a different rule matched.
        if !registry.validates_version(version) {
            rules.pending(MemoryV1PendingSource::ContextInvalid);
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
            if validity.is_some_and(|window| !window.contains(request.observed_at)) {
                continue;
            }
            // A tenant-wide grant must never confer control of another
            // person's credentials. Keep DENYs in the normal priority order.
            if request.resource == "personal_security"
                && rule
                    .validity
                    .is_none_or(|window| window.contains(request.observed_at))
                && rule.effect == RuleEffect::Allow
                && (rule.owner_scope != OwnerScope::SelfUser
                    || !matches!(request.target, CandidateTarget::Object{owner:Some(user),tenant:Some(tenant),..}
                        if user==request.user_id && tenant==request.card_tenant_id))
            {
                rules.outside_scope();
                continue;
            }
            if let Err(source) = rules.consider(rule.into(), *owner_scope, *tenant_scope, || {
                Ok(match relation {
                    TenantRelation::Descendant => Some(true),
                    TenantRelation::Unrelated => Some(false),
                    TenantRelation::Unknown => None,
                })
            }) {
                rules.pending(source);
            }
        }
    }

    analysis.outcome = match rules.finish() {
        Verdict::RuleDenied => CandidateOutcome::MatchingDeny,
        Verdict::Pending(_) => CandidateOutcome::Incomplete,
        Verdict::Allow(owner, tenant) => {
            analysis.owner_scope = Some(owner);
            analysis.tenant_scope = Some(tenant);
            CandidateOutcome::PossibleAllow
        }
        Verdict::ScopeDenied => CandidateOutcome::ScopeDenied,
        Verdict::NoMatch => CandidateOutcome::NoMatch,
    };
    analysis
}

#[cfg(test)]
mod tests;
