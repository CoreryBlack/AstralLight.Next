//! DarkStar card evaluation. Readers supply verified facts and retain their
//! own proof for the final check. This aggregate cannot authorize a request.
use super::MemoryV1PendingSource;
use astral_authorization_root::memory_v1_rules::{
    BindingConfirmationState, ChangeConfirmationState, MemoryV1RuleHit, OwnerScope, RuleEffect,
    TenantScope,
};

// memory—v1 §4.10: the effective owner scope is the strictest of the layers.
pub(super) fn strictest_owner_scope(entry: OwnerScope, binding: OwnerScope) -> OwnerScope {
    match (entry, binding) {
        (OwnerScope::SelfUser, _) | (_, OwnerScope::SelfUser) => OwnerScope::SelfUser,
        _ => OwnerScope::AllUsers,
    }
}

// memory—v1 §4.10: the effective tenant scope is the strictest of the layers.
pub(super) fn strictest_tenant_scope(entry: TenantScope, binding: TenantScope) -> TenantScope {
    match (entry, binding) {
        (TenantScope::SelfTenant, _) | (_, TenantScope::SelfTenant) => TenantScope::SelfTenant,
        _ => TenantScope::SelfAndDescendants,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Target {
    TypeOnly,
    Object {
        owner_is_user: Option<bool>,
        ownerless: bool,
        same_tenant: Option<bool>,
    },
}

pub(crate) enum Verdict {
    RuleDenied,
    Pending(MemoryV1PendingSource),
    Allow(OwnerScope, TenantScope),
    ScopeDenied,
    NoMatch,
}

pub(crate) struct CardRules {
    now: i64,
    target: Target,
    allow: Option<(OwnerScope, TenantScope)>,
    deny: bool,
    scope_denied: bool,
    pending: Option<MemoryV1PendingSource>,
}

impl CardRules {
    pub(crate) fn new(now: i64, target: Target) -> Self {
        Self {
            now,
            target,
            allow: None,
            deny: false,
            scope_denied: false,
            pending: None,
        }
    }

    pub(crate) fn pending(&mut self, source: MemoryV1PendingSource) {
        self.pending.get_or_insert(source);
    }

    pub(crate) fn outside_scope(&mut self) {
        self.scope_denied = true;
    }

    // §4.11/§4.12: a revoked binding withdraws all its rules. An active
    // binding also needs a valid confirmation of exactly the current version.
    pub(crate) fn confirmed(
        &mut self,
        binding: BindingConfirmationState,
        change: ChangeConfirmationState,
    ) -> bool {
        match binding {
            BindingConfirmationState::Withdrawn => false,
            BindingConfirmationState::Active if change == ChangeConfirmationState::Active => true,
            _ => {
                self.pending(MemoryV1PendingSource::ContextInvalid);
                false
            }
        }
    }

    // The reader resolves ancestry lazily. A failed root read aborts evaluation,
    // while incomplete attribution still permits a verified denial to win.
    // Only matching ALLOWs contribute final-check windows.
    pub(crate) fn consider(
        &mut self,
        hit: MemoryV1RuleHit<'_>,
        binding_owner: OwnerScope,
        binding_tenant: TenantScope,
        descendant: impl FnOnce() -> Result<Option<bool>, MemoryV1PendingSource>,
    ) -> Result<bool, MemoryV1PendingSource> {
        if hit
            .validity
            .is_some_and(|window| !window.contains(self.now))
        {
            return Ok(false);
        }
        let owner = strictest_owner_scope(hit.owner_scope, binding_owner);
        let tenant = strictest_tenant_scope(hit.tenant_scope, binding_tenant);
        if let Target::Object {
            owner_is_user,
            ownerless,
            same_tenant,
        } = self.target
        {
            let owner_ok = match owner_is_user {
                Some(is_user) => Some(is_user || owner == OwnerScope::AllUsers),
                None if ownerless => Some(owner == OwnerScope::AllUsers),
                None => None,
            };
            let tenant_ok = match same_tenant {
                Some(false) if tenant == TenantScope::SelfAndDescendants => descendant()?,
                other => other,
            };
            match (owner_ok, tenant_ok) {
                (Some(true), Some(true)) => {}
                (None, _) | (_, None) => {
                    self.pending(MemoryV1PendingSource::ContextInvalid);
                    return Ok(false);
                }
                _ => {
                    self.outside_scope();
                    return Ok(false);
                }
            }
        }
        match hit.effect {
            RuleEffect::Deny => {
                self.deny = true;
                Ok(false)
            }
            RuleEffect::Allow => {
                self.allow = Some(match self.allow {
                    None => (owner, tenant),
                    Some((previous_owner, previous_tenant)) => (
                        strictest_owner_scope(previous_owner, owner),
                        strictest_tenant_scope(previous_tenant, tenant),
                    ),
                });
                Ok(true)
            }
        }
    }

    // §4.8/§4.10: out-of-scope rules never contribute.
    pub(crate) fn finish(self) -> Verdict {
        if self.deny {
            Verdict::RuleDenied
        } else if let Some(source) = self.pending {
            Verdict::Pending(source)
        } else if let Some((owner, tenant)) = self.allow {
            Verdict::Allow(owner, tenant)
        } else if self.scope_denied {
            Verdict::ScopeDenied
        } else {
            Verdict::NoMatch
        }
    }
}
