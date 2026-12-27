//! Request-local read proof for an owner retaining the same transaction and locks.
use super::{
    evaluate, recheck_allow, sealed, DecisionProof, Instant, OwnerScope, PolicyEngine, PolicyInput,
    TenantScope, UnifiedDecisionValidity, UnifiedPendingReason, UnifiedPolicyDecision,
    UnifiedPolicyRepository, UnifiedPolicyRequest, UnifiedPolicyRequestError, UnifiedRequestKind,
};

pub(super) struct ReadAllow {
    pub(super) owner_scope: OwnerScope,
    pub(super) tenant_scope: TenantScope,
    pub(super) validity: UnifiedDecisionValidity,
    pub(super) proof: DecisionProof,
    pub(super) evaluated_at: Instant,
}

impl ReadAllow {
    pub(super) fn into_decision(self) -> UnifiedPolicyDecision {
        UnifiedPolicyDecision::Allow {
            owner_scope: self.owner_scope,
            tenant_scope: self.tenant_scope,
            validity: self.validity,
        }
    }
}

/// Opt in only when the owner needs another check before reading.
pub struct UnifiedLockedReadProbe<'a>(&'a UnifiedPolicyRequest);

impl<'a> UnifiedLockedReadProbe<'a> {
    pub fn new(request: &'a UnifiedPolicyRequest) -> Result<Self, UnifiedPolicyRequestError> {
        if request.kind != UnifiedRequestKind::Read {
            return Err(UnifiedPolicyRequestError);
        }
        Ok(Self(request))
    }
}

/// Opaque, non-serializable and bound to the exact request. Never a write permit.
pub struct UnifiedLockedRead {
    request: UnifiedPolicyRequest,
    allow: ReadAllow,
}

impl UnifiedLockedRead {
    pub fn request(&self) -> &UnifiedPolicyRequest {
        &self.request
    }
    pub fn validity(&self) -> &UnifiedDecisionValidity {
        &self.allow.validity
    }
    pub fn owner_scope(&self) -> OwnerScope {
        self.allow.owner_scope
    }
    pub fn tenant_scope(&self) -> TenantScope {
        self.allow.tenant_scope
    }
    pub fn into_validity(self) -> UnifiedDecisionValidity {
        self.allow.validity
    }
}

impl<R: UnifiedPolicyRepository> PolicyInput<R> for UnifiedLockedReadProbe<'_> {
    type Decision = Result<UnifiedLockedRead, Box<UnifiedPolicyDecision>>;
}

#[async_trait::async_trait]
impl<R: UnifiedPolicyRepository> sealed::Evaluator<R> for UnifiedLockedReadProbe<'_> {
    type Output = Result<UnifiedLockedRead, Box<UnifiedPolicyDecision>>;

    async fn evaluate_by_engine(&self, engine: &PolicyEngine, repository: &R) -> Self::Output {
        let allow = evaluate(engine, self.0, repository)
            .await
            .map_err(Box::new)?;
        Ok(UnifiedLockedRead {
            request: self.0.clone(),
            allow,
        })
    }
}

impl<R: UnifiedPolicyRepository> PolicyInput<R> for UnifiedLockedRead {
    type Decision = Result<(), UnifiedPendingReason>;
}

#[async_trait::async_trait]
impl<R: UnifiedPolicyRepository> sealed::Evaluator<R> for UnifiedLockedRead {
    type Output = Result<(), UnifiedPendingReason>;

    async fn evaluate_by_engine(&self, engine: &PolicyEngine, repository: &R) -> Self::Output {
        let original = &self.allow.validity;
        if !super::request_scope::owns(original.phase.as_ref()) || original.remaining().is_none() {
            super::request_scope::invalidate_on_change(&UnifiedPendingReason::Changed);
            return Err(UnifiedPendingReason::Changed);
        }
        let current = recheck_allow(
            engine,
            &self.request,
            repository,
            &self.allow.proof,
            self.allow.evaluated_at,
            original.local_fence.as_ref(),
        )
        .await?;
        if current.evidence.observed_at >= original.valid_until || original.remaining().is_none() {
            super::request_scope::invalidate_on_change(&UnifiedPendingReason::Changed);
            return Err(UnifiedPendingReason::Changed);
        }
        Ok(())
    }
}
