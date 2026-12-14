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

pub(crate) fn validate_bound_policy_request(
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
pub(crate) fn evidence_from_source(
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
