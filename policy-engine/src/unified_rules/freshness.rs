//! Comparisons for candidate dependencies, not durable publication proof.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use sha2::{Digest, Sha256};

/// Object ownership is supplied by the business owner, not by the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetDependency {
    TypeOnly,
    Object {
        /// Digest of the exact target identity and trusted owner/tenant fields.
        identity_digest: [u8; 32],
        revision: NonZeroU64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetDependency {
    pub version: Vec<u8>,
    pub content_hash: [u8; 32],
    pub generation: NonZeroU64,
}

/// Candidate session/token identity and the two independently advancing fences.
/// Their values still require a read from the authoritative session owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateSessionBinding {
    pub session_id: AuthorizationId,
    pub token_id: AuthorizationId,
    pub family_id: AuthorizationId,
    pub generation: NonZeroU64,
    pub epoch: NonZeroU64,
}

/// Token facts from the signed transport; these do not prove session state.
#[derive(Clone, Copy)]
pub struct CandidateTokenSession {
    pub binding: CandidateSessionBinding,
    pub token_expires_at: i64,
    /// Sensitive verifier of the exact signed token, not a bearer credential.
    pub token_digest: [u8; 32],
}

fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

impl PartialEq for CandidateTokenSession {
    fn eq(&self, other: &Self) -> bool {
        self.binding == other.binding
            && self.token_expires_at == other.token_expires_at
            && constant_time_eq_32(&self.token_digest, &other.token_digest)
    }
}

impl Eq for CandidateTokenSession {}

impl std::fmt::Debug for CandidateTokenSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CandidateTokenSession")
            .field("binding", &self.binding)
            .field("token_expires_at", &self.token_expires_at)
            .field("token_digest", &"[REDACTED]")
            .finish()
    }
}

/// Session-owner observation with all token/session/family expiry boundaries.
#[derive(Clone, Copy)]
pub struct CandidateSessionDependency {
    pub token: CandidateTokenSession,
    pub source_facts_hash: [u8; 32],
    pub valid_until: i64,
}

impl PartialEq for CandidateSessionDependency {
    fn eq(&self, other: &Self) -> bool {
        self.token == other.token
            && self.valid_until == other.valid_until
            && constant_time_eq_32(&self.source_facts_hash, &other.source_facts_hash)
    }
}

impl Eq for CandidateSessionDependency {}

impl std::fmt::Debug for CandidateSessionDependency {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CandidateSessionDependency")
            .field("token", &self.token)
            .field("source_facts_hash", &"[REDACTED]")
            .field("valid_until", &self.valid_until)
            .finish()
    }
}

/// Values captured from a single explicitly scoped repository observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateDependencyInput {
    pub identity: CandidateIdentity,
    /// Digest of resource, action, target, operation and trusted request fields.
    pub request_digest: [u8; 32],
    pub identity_generation: NonZeroU64,
    /// Session lifecycle and credential revocation are independent of card identity.
    pub session: CandidateSessionDependency,
    /// Includes additions/removals and confirmation changes for the selected card.
    pub binding_set_generation: NonZeroU64,
    /// Digest of the observed card, bindings and confirmations in that set.
    /// This detects content drift even if a broken writer failed to advance a
    /// generation; it is still not proof that the observation is complete.
    pub source_facts_hash: [u8; 32],
    pub registry_generation: NonZeroU64,
    pub registry_hash: [u8; 32],
    pub tenant_tree_generation: NonZeroU64,
    /// Hash of the complete observed actor/target tenant paths. Object targets
    /// require it; type-only requests have no target tenant path.
    pub tenant_path_hash: Option<[u8; 32]>,
    pub target: TargetDependency,
}

/// A deterministic set of observed dependencies, not proof of complete coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateDependencySnapshot {
    input: CandidateDependencyInput,
    // Entries are immutable after validation. Per-capture request binding
    // must not copy every dependency and version in the installed image.
    rule_sets: Arc<BTreeMap<AuthorizationId, RuleSetDependency>>,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum CandidateDependencyError {
    #[error("dependency generation is exhausted")]
    ExhaustedGeneration,
    #[error("duplicate rule-set dependency")]
    DuplicateRuleSet,
    #[error("rule-set version is empty")]
    EmptyVersion,
    #[error("session or token identifier is zero")]
    InvalidSessionId,
    #[error("token expiration is invalid")]
    InvalidTokenExpiry,
    #[error("tenant path commitment is missing or inconsistent with target kind")]
    InvalidTenantPath,
}

impl CandidateDependencySnapshot {
    pub fn new(
        input: CandidateDependencyInput,
        rule_sets: impl IntoIterator<Item = (AuthorizationId, RuleSetDependency)>,
    ) -> Result<Self, CandidateDependencyError> {
        let target_exhausted = match &input.target {
            TargetDependency::TypeOnly => false,
            TargetDependency::Object { revision, .. } => revision.get() == u64::MAX,
        };
        match (&input.target, input.tenant_path_hash) {
            (TargetDependency::TypeOnly, None) => {}
            (TargetDependency::Object { .. }, Some(hash)) if hash != [0; 32] => {}
            _ => return Err(CandidateDependencyError::InvalidTenantPath),
        }
        if input.session.token.binding.session_id.as_bytes() == &[0; 16]
            || input.session.token.binding.token_id.as_bytes() == &[0; 16]
            || input.session.token.binding.family_id.as_bytes() == &[0; 16]
        {
            return Err(CandidateDependencyError::InvalidSessionId);
        }
        if input.session.token.token_expires_at <= 0
            || input.session.valid_until <= 0
            || input.session.valid_until > input.session.token.token_expires_at
        {
            return Err(CandidateDependencyError::InvalidTokenExpiry);
        }
        if target_exhausted
            || [
                input.identity_generation,
                input.session.token.binding.generation,
                input.session.token.binding.epoch,
                input.binding_set_generation,
                input.registry_generation,
                input.tenant_tree_generation,
            ]
            .into_iter()
            .any(|generation| generation.get() == u64::MAX)
        {
            return Err(CandidateDependencyError::ExhaustedGeneration);
        }
        let mut unique = BTreeMap::new();
        for (id, dependency) in rule_sets {
            if dependency.generation.get() == u64::MAX {
                return Err(CandidateDependencyError::ExhaustedGeneration);
            }
            if dependency.version.is_empty() {
                return Err(CandidateDependencyError::EmptyVersion);
            }
            if unique.insert(id, dependency).is_some() {
                return Err(CandidateDependencyError::DuplicateRuleSet);
            }
        }
        Ok(Self {
            input,
            rule_sets: Arc::new(unique),
        })
    }

    /// Common dependencies of different actions within one request.
    /// Each action must still validate its own target, path and request digest.
    /// Bind a new target to the same immutable actor and validated rule-set map.
    pub(crate) fn for_action(
        &self,
        digest: [u8; 32],
        target: TargetDependency,
        path: Option<[u8; 32]>,
    ) -> Result<Self, CandidateDependencyError> {
        match (&target, path) {
            (TargetDependency::TypeOnly, None) => {}
            (TargetDependency::Object { revision, .. }, Some(hash))
                if hash != [0; 32] && revision.get() != u64::MAX => {}
            _ => return Err(CandidateDependencyError::InvalidTenantPath),
        }
        let mut result = self.clone();
        result.input.request_digest = digest;
        result.input.target = target;
        result.input.tenant_path_hash = path;
        Ok(result)
    }

    pub(crate) fn same_actor_view(&self, other: &Self) -> bool {
        let a = &self.input;
        let b = &other.input;
        a.identity == b.identity
            && a.identity_generation == b.identity_generation
            && a.session == b.session
            && a.binding_set_generation == b.binding_set_generation
            && a.source_facts_hash == b.source_facts_hash
            && a.registry_generation == b.registry_generation
            && a.registry_hash == b.registry_hash
            && a.tenant_tree_generation == b.tenant_tree_generation
            && self.rule_sets == other.rule_sets
    }

    pub fn identity(&self) -> CandidateIdentity {
        self.input.identity
    }

    pub fn request_digest(&self) -> &[u8; 32] {
        &self.input.request_digest
    }

    pub(crate) fn input(&self) -> &CandidateDependencyInput {
        &self.input
    }

    pub(crate) fn rule_sets(&self) -> &BTreeMap<AuthorizationId, RuleSetDependency> {
        &self.rule_sets
    }

    /// Stable correlation for every dependency in this observation. This
    /// protects the association with an audit/decision; it does not establish
    /// provenance, completeness, freshness, or an authorization decision.
    pub fn commitment_hash(&self) -> [u8; 32] {
        self.action_commitment(self.actor_commitment())
    }

    /// The verified actor, session and rule versions are common to every target.
    pub(crate) fn actor_commitment(&self) -> Sha256 {
        fn field(hash: &mut Sha256, value: &[u8]) {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/dependencies/3\0");
        let input = &self.input;
        for id in [
            input.identity.user_id,
            input.identity.identity_card_id,
            input.identity.user_card_id,
            input.identity.tenant_id,
            input.session.token.binding.session_id,
            input.session.token.binding.token_id,
            input.session.token.binding.family_id,
        ] {
            field(&mut hash, id.as_bytes());
        }
        for generation in [
            input.identity_generation,
            input.session.token.binding.generation,
            input.session.token.binding.epoch,
            input.binding_set_generation,
            input.registry_generation,
            input.tenant_tree_generation,
        ] {
            field(&mut hash, &generation.get().to_be_bytes());
        }
        field(
            &mut hash,
            &input.session.token.token_expires_at.to_be_bytes(),
        );
        field(&mut hash, &input.session.token.token_digest);
        field(&mut hash, &input.session.source_facts_hash);
        field(&mut hash, &input.session.valid_until.to_be_bytes());
        field(&mut hash, &input.source_facts_hash);
        field(&mut hash, &input.registry_hash);
        field(&mut hash, &(self.rule_sets.len() as u64).to_be_bytes());
        for (id, dependency) in self.rule_sets.iter() {
            field(&mut hash, id.as_bytes());
            field(&mut hash, &dependency.version);
            field(&mut hash, &dependency.content_hash);
            field(&mut hash, &dependency.generation.get().to_be_bytes());
        }
        hash
    }
    pub(crate) fn action_commitment(&self, mut hash: Sha256) -> [u8; 32] {
        fn field(hash: &mut Sha256, value: &[u8]) {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value);
        }
        let input = &self.input;
        field(&mut hash, self.request_digest());
        match input.tenant_path_hash {
            None => field(&mut hash, &[0]),
            Some(path_hash) => {
                field(&mut hash, &[1]);
                field(&mut hash, &path_hash);
            }
        }
        match &input.target {
            TargetDependency::TypeOnly => field(&mut hash, &[0]),
            TargetDependency::Object {
                identity_digest,
                revision,
            } => {
                field(&mut hash, &[1]);
                field(&mut hash, identity_digest);
                field(&mut hash, &revision.get().to_be_bytes());
            }
        }
        hash.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateFreshness {
    Unchanged,
    Changed,
    ClockMovedBackward,
    InvalidBoundary,
    TimeBoundaryCrossed,
}

/// Compare two observations without turning them into an authorization proof.
///
/// The repository must independently prove that both observations are complete,
/// durable and authoritative, and that every relevant write advances its
/// corresponding generation. Calling this on arbitrary or stale data is not
/// sufficient to authorize. `next_transition` must include future DENY starts,
/// session expiry and every other applicable validity boundary.
pub fn compare_candidate_dependencies(
    initial: &CandidateDependencySnapshot,
    current: &CandidateDependencySnapshot,
    observed_at: i64,
    rechecked_at: i64,
    next_transition: Option<i64>,
) -> CandidateFreshness {
    if rechecked_at < observed_at {
        return CandidateFreshness::ClockMovedBackward;
    }
    if initial.input.session.valid_until <= observed_at {
        return CandidateFreshness::InvalidBoundary;
    }
    if rechecked_at >= initial.input.session.valid_until {
        return CandidateFreshness::TimeBoundaryCrossed;
    }
    if let Some(boundary) = next_transition {
        if boundary <= observed_at {
            return CandidateFreshness::InvalidBoundary;
        }
        if rechecked_at >= boundary {
            return CandidateFreshness::TimeBoundaryCrossed;
        }
    }
    if initial != current {
        return CandidateFreshness::Changed;
    }
    CandidateFreshness::Unchanged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([byte; 16])
    }

    fn generation(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    fn input() -> CandidateDependencyInput {
        CandidateDependencyInput {
            identity: CandidateIdentity {
                user_id: id(1),
                identity_card_id: id(2),
                user_card_id: id(3),
                tenant_id: id(4),
            },
            request_digest: [5; 32],
            identity_generation: generation(1),
            session: CandidateSessionDependency {
                token: CandidateTokenSession {
                    binding: CandidateSessionBinding {
                        session_id: id(7),
                        token_id: id(8),
                        family_id: id(6),
                        generation: generation(1),
                        epoch: generation(1),
                    },
                    token_expires_at: 1_000,
                    token_digest: [12; 32],
                },
                source_facts_hash: [11; 32],
                valid_until: 1_000,
            },
            binding_set_generation: generation(2),
            source_facts_hash: [8; 32],
            registry_generation: generation(3),
            registry_hash: [9; 32],
            tenant_tree_generation: generation(4),
            tenant_path_hash: Some([13; 32]),
            target: TargetDependency::Object {
                identity_digest: [6; 32],
                revision: generation(1),
            },
        }
    }

    fn rule() -> RuleSetDependency {
        RuleSetDependency {
            version: b"1".to_vec(),
            content_hash: [7; 32],
            generation: generation(1),
        }
    }

    #[test]
    fn object_dependencies_require_a_nonzero_tenant_path_commitment() {
        let mut missing = input();
        missing.tenant_path_hash = None;
        assert!(matches!(
            CandidateDependencySnapshot::new(missing, []),
            Err(CandidateDependencyError::InvalidTenantPath)
        ));
        let mut zero = input();
        zero.tenant_path_hash = Some([0; 32]);
        assert!(matches!(
            CandidateDependencySnapshot::new(zero, []),
            Err(CandidateDependencyError::InvalidTenantPath)
        ));
        let mut type_only = input();
        type_only.target = TargetDependency::TypeOnly;
        assert!(matches!(
            CandidateDependencySnapshot::new(type_only, []),
            Err(CandidateDependencyError::InvalidTenantPath)
        ));
    }

    #[test]
    fn dependency_commitment_binds_identity_session_scope_registry_and_rules() {
        let original = CandidateDependencySnapshot::new(input(), [(id(9), rule())]).unwrap();
        let expected = original.commitment_hash();
        assert_eq!(original.identity(), input().identity);
        assert_eq!(original.request_digest(), &input().request_digest);
        let mut variants = Vec::new();
        macro_rules! variant {
            ($change:expr) => {{
                let mut value = input();
                ($change)(&mut value);
                variants.push(value);
            }};
        }
        variant!(|v: &mut CandidateDependencyInput| v.identity.user_id = id(99));
        variant!(|v: &mut CandidateDependencyInput| v.identity.identity_card_id = id(99));
        variant!(|v: &mut CandidateDependencyInput| v.identity.user_card_id = id(99));
        variant!(|v: &mut CandidateDependencyInput| v.identity.tenant_id = id(99));
        variant!(|v: &mut CandidateDependencyInput| v.request_digest = [99; 32]);
        variant!(|v: &mut CandidateDependencyInput| v.identity_generation = generation(8));
        variant!(|v: &mut CandidateDependencyInput| v.session.token.binding.session_id = id(99));
        variant!(|v: &mut CandidateDependencyInput| v.session.token.binding.token_id = id(99));
        variant!(|v: &mut CandidateDependencyInput| v.session.token.binding.family_id = id(99));
        variant!(
            |v: &mut CandidateDependencyInput| v.session.token.binding.generation = generation(8)
        );
        variant!(|v: &mut CandidateDependencyInput| v.session.token.binding.epoch = generation(8));
        variant!(|v: &mut CandidateDependencyInput| v.session.token.token_expires_at = 1_001);
        variant!(|v: &mut CandidateDependencyInput| v.session.token.token_digest = [99; 32]);
        variant!(|v: &mut CandidateDependencyInput| v.session.source_facts_hash = [99; 32]);
        variant!(|v: &mut CandidateDependencyInput| v.session.valid_until = 999);
        variant!(|v: &mut CandidateDependencyInput| v.binding_set_generation = generation(8));
        variant!(|v: &mut CandidateDependencyInput| v.source_facts_hash = [99; 32]);
        variant!(|v: &mut CandidateDependencyInput| v.registry_generation = generation(8));
        variant!(|v: &mut CandidateDependencyInput| v.registry_hash = [99; 32]);
        variant!(|v: &mut CandidateDependencyInput| v.tenant_tree_generation = generation(8));
        variant!(|v: &mut CandidateDependencyInput| v.tenant_path_hash = Some([99; 32]));
        variant!(|v: &mut CandidateDependencyInput| {
            v.target = TargetDependency::TypeOnly;
            v.tenant_path_hash = None;
        });
        variant!(
            |v: &mut CandidateDependencyInput| v.target = TargetDependency::Object {
                identity_digest: [99; 32],
                revision: generation(1),
            }
        );
        variant!(
            |v: &mut CandidateDependencyInput| v.target = TargetDependency::Object {
                identity_digest: [6; 32],
                revision: generation(2),
            }
        );
        for changed in variants {
            assert_ne!(
                CandidateDependencySnapshot::new(changed, [(id(9), rule())])
                    .unwrap()
                    .commitment_hash(),
                expected
            );
        }
        let mut changed_rule = rule();
        changed_rule.version = b"2".to_vec();
        assert_ne!(
            CandidateDependencySnapshot::new(input(), [(id(9), changed_rule)])
                .unwrap()
                .commitment_hash(),
            expected
        );
        let mut changed_rule = rule();
        changed_rule.content_hash = [99; 32];
        assert_ne!(
            CandidateDependencySnapshot::new(input(), [(id(9), changed_rule)])
                .unwrap()
                .commitment_hash(),
            expected
        );
        let mut changed_rule = rule();
        changed_rule.generation = generation(2);
        assert_ne!(
            CandidateDependencySnapshot::new(input(), [(id(9), changed_rule)])
                .unwrap()
                .commitment_hash(),
            expected
        );
        assert_ne!(
            CandidateDependencySnapshot::new(input(), [(id(10), rule())])
                .unwrap()
                .commitment_hash(),
            expected
        );
        let ordered =
            CandidateDependencySnapshot::new(input(), [(id(9), rule()), (id(10), rule())]).unwrap();
        let reversed =
            CandidateDependencySnapshot::new(input(), [(id(10), rule()), (id(9), rule())]).unwrap();
        assert_eq!(ordered.commitment_hash(), reversed.commitment_hash());
    }

    #[test]
    fn new_binding_or_modified_rule_invalidates_a_previous_observation() {
        let before = CandidateDependencySnapshot::new(input(), [(id(9), rule())]).unwrap();
        let mut changed_input = input();
        changed_input.binding_set_generation = generation(3);
        let new_binding =
            CandidateDependencySnapshot::new(changed_input, [(id(9), rule())]).unwrap();
        assert_eq!(
            compare_candidate_dependencies(&before, &new_binding, 10, 11, None),
            CandidateFreshness::Changed
        );
        let mut changed_rule = rule();
        changed_rule.generation = generation(2);
        let replaced = CandidateDependencySnapshot::new(input(), [(id(9), changed_rule)]).unwrap();
        assert_eq!(
            compare_candidate_dependencies(&before, &replaced, 10, 11, None),
            CandidateFreshness::Changed
        );
    }

    #[test]
    fn missing_dependency_and_different_request_do_not_compare_equal() {
        let before = CandidateDependencySnapshot::new(input(), [(id(9), rule())]).unwrap();
        let missing = CandidateDependencySnapshot::new(input(), []).unwrap();
        assert_eq!(
            compare_candidate_dependencies(&before, &missing, 10, 11, None),
            CandidateFreshness::Changed
        );
        let mut other = input();
        other.request_digest = [8; 32];
        let changed_request = CandidateDependencySnapshot::new(other, [(id(9), rule())]).unwrap();
        assert_eq!(
            compare_candidate_dependencies(&before, &changed_request, 10, 11, None),
            CandidateFreshness::Changed
        );
        let mut revoked_session = input();
        revoked_session.session.token.binding.generation = generation(2);
        let changed_session =
            CandidateDependencySnapshot::new(revoked_session, [(id(9), rule())]).unwrap();
        assert_eq!(
            compare_candidate_dependencies(&before, &changed_session, 10, 11, None),
            CandidateFreshness::Changed
        );
        let mut revoked_epoch = input();
        revoked_epoch.session.token.binding.epoch = generation(2);
        let changed_epoch =
            CandidateDependencySnapshot::new(revoked_epoch, [(id(9), rule())]).unwrap();
        assert_eq!(
            compare_candidate_dependencies(&before, &changed_epoch, 10, 11, None),
            CandidateFreshness::Changed
        );
        let mut changed_registry = input();
        changed_registry.registry_hash = [10; 32];
        let changed_registry =
            CandidateDependencySnapshot::new(changed_registry, [(id(9), rule())]).unwrap();
        assert_eq!(
            compare_candidate_dependencies(&before, &changed_registry, 10, 11, None),
            CandidateFreshness::Changed
        );
        assert_eq!(
            CandidateDependencySnapshot::new(input(), [(id(9), rule()), (id(9), rule())]),
            Err(CandidateDependencyError::DuplicateRuleSet)
        );
    }

    #[test]
    fn future_deny_boundary_and_backward_time_require_reevaluation() {
        let snapshot = CandidateDependencySnapshot::new(input(), [(id(9), rule())]).unwrap();
        assert_eq!(
            compare_candidate_dependencies(&snapshot, &snapshot, 999, 1_000, None),
            CandidateFreshness::TimeBoundaryCrossed
        );
        assert_eq!(
            compare_candidate_dependencies(&snapshot, &snapshot, 1_000, 1_000, None),
            CandidateFreshness::InvalidBoundary
        );
        assert_eq!(
            compare_candidate_dependencies(&snapshot, &snapshot, 10, 19, Some(20)),
            CandidateFreshness::Unchanged
        );
        assert_eq!(
            compare_candidate_dependencies(&snapshot, &snapshot, 10, 20, Some(20)),
            CandidateFreshness::TimeBoundaryCrossed
        );
        assert_eq!(
            compare_candidate_dependencies(&snapshot, &snapshot, 10, 9, None),
            CandidateFreshness::ClockMovedBackward
        );
        assert_eq!(
            compare_candidate_dependencies(&snapshot, &snapshot, 10, 10, Some(10)),
            CandidateFreshness::InvalidBoundary
        );
    }

    #[test]
    fn exhausted_generations_cannot_be_used_as_freshness_candidates() {
        let mut exhausted = input();
        exhausted.binding_set_generation = generation(u64::MAX);
        assert_eq!(
            CandidateDependencySnapshot::new(exhausted, []),
            Err(CandidateDependencyError::ExhaustedGeneration)
        );
        let mut exhausted_rule = rule();
        exhausted_rule.generation = generation(u64::MAX);
        assert_eq!(
            CandidateDependencySnapshot::new(input(), [(id(9), exhausted_rule)]),
            Err(CandidateDependencyError::ExhaustedGeneration)
        );
    }
}
