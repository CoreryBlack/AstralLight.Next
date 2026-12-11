//! Compose represented local policy source facts under one immutable root.
//! This is not a publication, writer coverage or service admission proof.

use std::{num::NonZeroU64, sync::Arc, time::Instant};

use super::{ContentMirror, ContentMirrorError as Error, LocalRulesReadLimits, ScopedContentStamp};
use crate::{
    unified_candidate::{CandidateSourceGenerations, CaptureCoverage, CardCandidateCapture},
    unified_session_candidate::SessionDependencyCandidate,
    unified_tenant_tree::UnifiedTenantRelationObservation,
};
use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, PublicationBoundary, PublicationScope, PublicationScopeKind,
};
use policy_engine::{
    unified_rules::{CandidateTarget, CandidateTokenSession},
    UnifiedPolicyEvidence, UnifiedPolicyRepositoryError, UnifiedPolicyRequest,
};

/// Inputs must be bound by the service to verified transport, independently
/// configured registry pins, trusted time and a bounded request lifetime.
pub struct LocalPolicySourceInput {
    pub identity: CandidateIdentity,
    pub token: CandidateTokenSession,
    pub observed_at: i64,
    pub registry_generation: NonZeroU64,
    pub registry_hash: [u8; 32],
    /// Exact target tenant from the verified target owner, or None for type-only.
    pub target_tenant: Option<AuthorizationId>,
    pub rules: LocalRulesReadLimits,
    pub deadline: Instant,
}

/// Local data and its exact scope observations. Coverage stays Unknown; this
/// value can only invalidate a decision, never establish source authority.
pub struct LocalPolicySourceObservation {
    mirror: Arc<ContentMirror>,
    source: CardCandidateCapture,
    session: SessionDependencyCandidate,
    tenant_relation: Option<UnifiedTenantRelationObservation>,
    publication_heads: Vec<PublicationBoundary>,
    scopes: [ScopedContentStamp; 5],
    tenant_scope: Option<ScopedContentStamp>,
    capture_started_at: Instant,
}
impl LocalPolicySourceObservation {
    pub fn source(&self) -> &CardCandidateCapture {
        &self.source
    }
    pub fn session(&self) -> &SessionDependencyCandidate {
        &self.session
    }
    pub fn tenant_relation(&self) -> Option<&UnifiedTenantRelationObservation> {
        self.tenant_relation.as_ref()
    }
    /// Local head bytes only; signed publication and ledger proof are separate.
    pub fn publication_heads(&self) -> &[PublicationBoundary] {
        &self.publication_heads
    }
    pub fn capture_started_at(&self) -> Instant {
        self.capture_started_at
    }
    /// Build engine input without asserting authority or durable publication.
    /// Unknown coverage makes the result unsuitable for an ALLOW or a durable DENY.
    pub fn unverified_policy_evidence(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        authority_digest: [u8; 32],
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let invalid = || UnifiedPolicyRepositoryError;
        if !self.is_current()
            || bound.identity() != self.source.requested
            || bound.token() != self.session.dependency.token
        {
            return Err(invalid());
        }
        crate::unified_snapshot::validate_bound_policy_request(
            bound,
            request,
            self.source.observed_at,
        )?;
        let target = bound
            .candidate_request(self.source.observed_at)
            .map_err(|_| invalid())?
            .target;
        let tenant_path_hash = match target {
            CandidateTarget::TypeOnly if self.tenant_relation.is_none() => None,
            CandidateTarget::Object {
                tenant: Some(tenant),
                relation,
                ..
            }
            | CandidateTarget::TenantObject {
                tenant: Some(tenant),
                relation,
            } => {
                let observed = self.tenant_relation.as_ref().ok_or_else(invalid)?;
                if observed.actor_tenant() != self.source.requested.tenant_id
                    || observed.target_tenant() != tenant
                    || Some(observed.tree_generation()) != self.source.generations.tenant_tree
                    || observed.candidate_relation() != relation
                {
                    return Err(invalid());
                }
                Some(*observed.path_hash())
            }
            _ => return Err(invalid()),
        };
        let dependency = self
            .source
            .dependency_candidate(
                *request.request_digest(),
                &self.session,
                request.target_dependency().clone(),
                tenant_path_hash,
                self.source.observed_at,
            )
            .map_err(|_| invalid())?;
        if dependency.coverage != CaptureCoverage::Unknown {
            return Err(invalid());
        }
        let evidence = crate::unified_snapshot::evidence_from_source(
            &self.source,
            dependency.snapshot,
            self.publication_heads.clone(),
            authority_digest,
            self.source.observed_at,
            self.capture_started_at,
        )?;
        if !self.is_current() {
            return Err(invalid());
        }
        Ok(evidence)
    }
    pub fn is_current(&self) -> bool {
        match &self.tenant_scope {
            Some(tenant) => self.mirror.scoped_contents_are_current(&[
                &self.scopes[0],
                &self.scopes[1],
                &self.scopes[2],
                &self.scopes[3],
                &self.scopes[4],
                tenant,
            ]),
            None => self.mirror.scoped_contents_are_current(&[
                &self.scopes[0],
                &self.scopes[1],
                &self.scopes[2],
                &self.scopes[3],
                &self.scopes[4],
            ]),
        }
    }
}
impl policy_engine::UnifiedSnapshotGuard for LocalPolicySourceObservation {
    fn is_current(&self) -> bool {
        LocalPolicySourceObservation::is_current(self)
    }
}

impl ContentMirror {
    /// Decode all represented source families from one local root and recheck
    /// the resulting scopes together. The caller must bind and retain its
    /// request-lifetime fence, verify publication and provide a trusted clock.
    /// Missing/changed data never yields a usable observation.
    pub fn observe_policy_source(
        self: &Arc<Self>,
        input: LocalPolicySourceInput,
    ) -> Result<LocalPolicySourceObservation, Error> {
        let started = Instant::now();
        if started >= input.deadline || input.observed_at <= 0 {
            return Err(Error::Invalid);
        }
        let original = self.observe();
        let (identity, identity_scope) =
            self.observe_identity_scope(original.clone(), input.identity, input.deadline)?;
        let (session, session_scope) = self.observe_session_scope(
            original.clone(),
            input.identity,
            input.token,
            input.observed_at,
            input.deadline,
        )?;
        let (registry, registry_scope) = self.observe_registry_scope(
            original.clone(),
            input.registry_generation,
            input.registry_hash,
            true,
            input.deadline,
        )?;
        let (rules, rules_scope) = self.observe_rules_scope(
            original.clone(),
            input.identity.tenant_id,
            input.identity.user_card_id,
            input.observed_at,
            input.rules,
            input.deadline,
        )?;
        let mut publication_scopes = Vec::with_capacity(rules.rules.rule_sets.len() + 1);
        publication_scopes.push(PublicationScope {
            tenant_id: input.identity.tenant_id,
            aggregate_id: input.identity.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        });
        publication_scopes.extend(rules.rules.rule_sets.keys().copied().map(|aggregate_id| {
            PublicationScope {
                tenant_id: input.identity.tenant_id,
                aggregate_id,
                kind: PublicationScopeKind::SharedRuleSet,
            }
        }));
        let (publication_heads, publication_scope) =
            self.observe_publication_scopes(original.clone(), &publication_scopes, input.deadline)?;
        if publication_heads
            .first()
            .is_none_or(|head| head.source_generation != identity.binding_set_generation)
            || publication_heads.iter().skip(1).any(|head| {
                rules
                    .rules
                    .rule_sets
                    .get(&head.scope.aggregate_id)
                    .and_then(|set| set.generation)
                    != Some(head.source_generation)
            })
        {
            return Err(Error::Changed);
        }
        let (tenant_relation, tenant_scope) = match input.target_tenant {
            Some(target) => {
                let (relation, scope) = self.observe_tenant_relation_scope(
                    original,
                    input.identity.tenant_id,
                    target,
                    input.deadline,
                )?;
                if Some(relation.tree_generation()) != registry.tenant_tree_generation {
                    return Err(Error::Changed);
                }
                (Some(relation), Some(scope))
            }
            None => (None, None),
        };
        let source = CardCandidateCapture {
            observed_at: input.observed_at,
            requested: input.identity,
            user: Some(identity.user),
            identity_card: Some(identity.identity_card),
            user_card: Some(identity.user_card),
            tenant: Some(identity.tenant),
            bindings: rules.bindings,
            rules: rules.rules,
            registry: Some(registry.registry.as_ref().clone()),
            generations: CandidateSourceGenerations {
                identity: Some(identity.identity_generation),
                binding_set: Some(identity.binding_set_generation),
                registry: Some(input.registry_generation),
                tenant_tree: registry.tenant_tree_generation,
            },
            coverage: CaptureCoverage::Unknown,
        };
        let observation = LocalPolicySourceObservation {
            mirror: Arc::clone(self),
            source,
            session,
            tenant_relation,
            publication_heads,
            scopes: [
                identity_scope,
                session_scope,
                registry_scope,
                rules_scope,
                publication_scope,
            ],
            tenant_scope,
            capture_started_at: started,
        };
        if !observation.is_current() {
            return Err(Error::Changed);
        }
        Ok(observation)
    }
}
