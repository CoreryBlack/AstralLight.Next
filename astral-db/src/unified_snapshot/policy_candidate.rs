//! Candidate-only adapter for the unified PolicyEngine path.
//!
//! This reader cannot mint an authority proof. Its injected time is explicitly
//! untrusted and is suitable only for isolated/candidate observations. Every
//! successful capture still yields Unknown coverage and therefore PENDING.

use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_types::unified_authorization::{PublicationBootstrapAnchor, PublicationBoundary};
use policy_engine::{
    unified_rules::CandidateDependencySnapshot, UnifiedCaptureNonce, UnifiedDenyAuditIntent,
    UnifiedDenyAuditReceipt, UnifiedLoadedBinding, UnifiedLoadedRow, UnifiedPolicyEvidence,
    UnifiedPolicyEvidenceInput, UnifiedPolicyRepository, UnifiedPolicyRepositoryError,
    UnifiedPolicyRequest,
};
use sqlx::MySqlPool;
use std::time::Instant;

use crate::unified_candidate::CapturedRules;

use super::{
    capture_bound_unified_snapshot_candidate, PublicationReadAuthority, UnifiedSnapshotCandidate,
    UnifiedSnapshotLimits,
};

/// Connect a bound request to the existing coherent MySQL candidate reader.
/// This does not authenticate the Gateway sender, clock, target owner,
/// publication bootstrap, source writers or confirmation authority.
pub struct UnifiedCandidatePolicyRepository<'a> {
    pool: &'a MySqlPool,
    authority: &'a PublicationReadAuthority,
    request: &'a BoundUnifiedRequest,
    anchors: &'a [PublicationBootstrapAnchor],
    observed_at: i64,
    limits: UnifiedSnapshotLimits,
}

impl<'a> UnifiedCandidatePolicyRepository<'a> {
    pub fn new(
        pool: &'a MySqlPool,
        authority: &'a PublicationReadAuthority,
        request: &'a BoundUnifiedRequest,
        anchors: &'a [PublicationBootstrapAnchor],
        observed_at: i64,
        limits: UnifiedSnapshotLimits,
    ) -> Result<Self, UnifiedPolicyRepositoryError> {
        if observed_at <= 0 || anchors.is_empty() || limits.validate().is_err() {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(Self {
            pool,
            authority,
            request,
            anchors,
            observed_at,
            limits,
        })
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for UnifiedCandidatePolicyRepository<'_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        _nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        if request.rule_version_read() != astral_types::unified_authorization::RuleVersionRead::Full
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let candidate = self
            .request
            .candidate_request(self.observed_at)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        if request.identity() != self.request.identity()
            || request.request_digest() != self.request.digest()
            || request.resource() != candidate.resource
            || request.action() != candidate.action
            || request.kind() != self.request.kind()
            || request.target() != candidate.target
            || request.target_dependency() != &self.request.target_dependency()
            || request.target_valid_until() != self.request.target_valid_until()
            || request.requires_fresh_target_observation()
                != self.request.requires_fresh_target_observation()
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let snapshot = capture_bound_unified_snapshot_candidate(
            self.pool,
            self.authority,
            self.request,
            self.anchors,
            self.observed_at,
            self.limits,
        )
        .await
        .map_err(|_| UnifiedPolicyRepositoryError)?;
        snapshot.unverified_policy_evidence(self.request, request, [0; 32])
    }

    async fn persist_deny(
        &self,
        _: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        // No complete authority proof exists; this adapter must never make a
        // durable audit claim or be used to turn a candidate into a 403.
        Err(UnifiedPolicyRepositoryError)
    }
}

impl UnifiedSnapshotCandidate {
    /// Convert one coherent snapshot to immutable engine input. The result is
    /// always unverified; callers must independently establish authority and
    /// sign the engine's capture challenge before it can be used formally.
    pub fn unverified_policy_evidence(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        authority_digest: [u8; 32],
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        validate_bound_policy_request(bound, request, self.observed_at)?;
        use astral_types::unified_authorization::RuleVersionRead;
        if self
            .source
            .rules
            .rule_sets
            .values()
            .any(|set| match request.rule_version_read() {
                RuleVersionRead::Full => set.current_version.is_some() == set.metadata.is_some(),
                RuleVersionRead::Metadata => {
                    set.current_version.is_some() || set.metadata.is_none()
                }
            })
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let inputs = self
            .bound_inputs(bound, self.observed_at)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        evidence_from_source(
            &inputs.rules,
            inputs.dependencies.snapshot,
            self.publications
                .iter()
                .map(|chain| chain.head().clone())
                .collect(),
            authority_digest,
            self.observed_at,
            self.capture_started_at,
        )
    }
}

pub fn validate_bound_policy_request(
    bound: &BoundUnifiedRequest,
    request: &UnifiedPolicyRequest,
    observed_at: i64,
) -> Result<(), UnifiedPolicyRepositoryError> {
    let candidate = bound
        .candidate_request(observed_at)
        .map_err(|_| UnifiedPolicyRepositoryError)?;
    if request.identity() != bound.identity()
        || request.request_digest() != bound.digest()
        || request.resource() != candidate.resource
        || request.action() != candidate.action
        || request.kind() != bound.kind()
        || request.target() != candidate.target
        || request.target_dependency() != &bound.target_dependency()
        || request.target_valid_until() != bound.target_valid_until()
        || request.requires_fresh_target_observation() != bound.requires_fresh_target_observation()
    {
        return Err(UnifiedPolicyRepositoryError);
    }
    Ok(())
}

/// Shared source-to-engine conversion. This produces only Unknown coverage;
/// all authority, publication and request-lifetime gates remain external.
fn evidence_from_source(
    captured: &CapturedRules<'_>,
    dependencies: CandidateDependencySnapshot,
    publication_heads: Vec<PublicationBoundary>,
    authority_digest: [u8; 32],
    observed_at: i64,
    capture_started_at: Instant,
) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
    let source = captured.source();
    let mut bindings = Vec::with_capacity(source.bindings.len());
    for binding in &source.bindings {
        let rules = source.rules.rule_sets.get(&binding.rule_set_id);
        let version = rules.and_then(|rules| rules.current_version.as_ref());
        let metadata = rules.and_then(|rules| rules.metadata.clone());
        let checked = version
            .and_then(|_| captured.version(&binding.rule_set_id))
            .cloned();
        bindings.push(UnifiedLoadedRow::Loaded(Box::new(UnifiedLoadedBinding {
            binding: binding.clone(),
            rule_set: rules.and_then(|rules| rules.rule_set.clone()),
            version_rule_set_id: version
                .map(|version| version.rule_set_id)
                .or_else(|| metadata.as_ref().map(|header| header.rule_set_id)),
            metadata,
            version: checked,
            binding_confirmations: source
                .rules
                .binding_confirmations
                .get(&binding.binding_id)
                .cloned(),
            change_confirmations: rules
                .filter(|rules| rules.rule_set.is_some())
                .map(|rules| rules.change_confirmations.clone()),
        })));
    }
    Ok(UnifiedPolicyEvidence::unverified(
        UnifiedPolicyEvidenceInput {
            user: source.user.clone().ok_or(UnifiedPolicyRepositoryError)?,
            identity_card: source
                .identity_card
                .clone()
                .ok_or(UnifiedPolicyRepositoryError)?,
            user_card: source
                .user_card
                .clone()
                .ok_or(UnifiedPolicyRepositoryError)?,
            tenant: source.tenant.clone().ok_or(UnifiedPolicyRepositoryError)?,
            registry: source
                .registry
                .clone()
                .ok_or(UnifiedPolicyRepositoryError)?,
            bindings,
            dependencies,
            publication_heads,
            authority_digest,
            observed_at,
            capture_started_at,
        },
    ))
}

impl crate::unified_rollback_request_guard::replica::PublishedReplica {
    /// Convert one immutable published root and a separately fenced local
    /// session. This function cannot mint authority or perform I/O.
    pub fn unverified_read_evidence(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        session: &crate::unified_session_candidate::SessionDependencyCandidate,
        authority_digest: [u8; 32],
        now: i64,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let context = bound.gateway().context();
        let ordinary = context.method == "GET" && context.operation_id.is_none();
        if !ordinary && !bound.is_whole_edit_receipt_read() {
            return Err(UnifiedPolicyRepositoryError);
        }
        let source = self
            .root
            .card_source(bound.identity(), now)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        self.replica_evidence(
            bound,
            request,
            session,
            authority_digest,
            (now, Instant::now()),
            &source,
        )
    }

    /// Nomination only. The root supplies the actor, target revision and
    /// source. No database row or caller-supplied target can confer a grant.
    pub fn nomination_evidence(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        session: &crate::unified_session_candidate::SessionDependencyCandidate,
        authority_digest: [u8; 32],
        now: i64,
        max_scopes: usize,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let context = bound.gateway().context();
        if context.method != "POST"
            || context.operation_id.is_none()
            || request.requires_fresh_target_observation()
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let source = self
            .root
            .card_source(bound.identity(), now)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        if source.rules.rule_sets.len() >= max_scopes {
            return Err(UnifiedPolicyRepositoryError);
        }
        self.replica_evidence(
            bound,
            request,
            session,
            authority_digest,
            (now, Instant::now()),
            &source,
        )
    }

    pub fn sdk_evidence(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        session: &crate::unified_session_candidate::SessionDependencyCandidate,
        authority: [u8; 32],
        now: i64,
        max: usize,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let source = self
            .root
            .card_source(bound.identity(), now)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        if source.rules.rule_sets.len() >= max {
            return Err(UnifiedPolicyRepositoryError);
        }
        self.replica_evidence(
            bound,
            request,
            session,
            authority,
            (now, Instant::now()),
            &source,
        )
    }
    pub(crate) fn replica_evidence(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        session: &crate::unified_session_candidate::SessionDependencyCandidate,
        authority_digest: [u8; 32],
        (now, started): (i64, Instant),
        source: &crate::unified_candidate::CardCandidateCapture,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        use policy_engine::unified_rules::{CandidateTarget, TenantRelation};
        use UnifiedPolicyRepositoryError as Error;
        validate_bound_policy_request(bound, request, now)?;
        let id = bound.identity();
        if id != session.identity
            || bound.token() != session.dependency.token
            || source.requested != id
        {
            return Err(Error);
        }
        let path = match bound.candidate_request(now).map_err(|_| Error)?.target {
            CandidateTarget::TypeOnly => None,
            CandidateTarget::Object {
                tenant: Some(t),
                relation: TenantRelation::Unknown,
                ..
            }
            | CandidateTarget::TenantObject {
                tenant: Some(t),
                relation: TenantRelation::Unknown,
            } if t == id.tenant_id => Some(*self.tenant_paths.get(&t).ok_or(Error)?),
            CandidateTarget::Object {
                tenant: Some(t),
                relation,
                ..
            }
            | CandidateTarget::TenantObject {
                tenant: Some(t),
                relation,
            } => {
                let observed = self
                    .root
                    .tenant_relation(id.tenant_id, t)
                    .map_err(|_| Error)?;
                if observed.candidate_relation() != relation {
                    return Err(Error);
                }
                Some(*observed.path_hash())
            }
            _ => return Err(Error),
        };
        let card = self
            .cards
            .get(&(id.tenant_id, id.user_card_id))
            .ok_or(Error)?;
        if source.generations.binding_set != Some(card.source_generation) {
            return Err(Error);
        }
        // Both the relationship commitment and the rule-set commitments were
        // checked against this exact immutable root at publication. Reuse
        // them with the parsed versions rather than hashing the same data on
        // every request.
        let source_hash = *self
            .source_hashes
            .get(&(id.tenant_id, id.user_card_id))
            .ok_or(Error)?;
        let rules = source.captured_rules_with_versions(&self.versions);
        let deps = rules
            .dependency_candidate_with_hash(
                *bound.digest(),
                session,
                bound.target_dependency(),
                path,
                now,
                Some(source_hash),
            )
            .map_err(|_| Error)?;
        let mut heads = vec![card.clone()];
        for (id, set) in &source.rules.rule_sets {
            let head = self
                .sets
                .get(&(bound.identity().tenant_id, *id))
                .ok_or(Error)?;
            if Some(head.source_generation) != set.generation {
                return Err(Error);
            }
            heads.push(head.clone());
        }
        evidence_from_source(&rules, deps.snapshot, heads, authority_digest, now, started)
    }
}
