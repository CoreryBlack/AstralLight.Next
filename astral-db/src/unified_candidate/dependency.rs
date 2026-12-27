//! Construct untrusted dependency candidates from one captured source view.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    classify_binding_confirmations, classify_rule_set_change_confirmations,
    confirmation_timeline_valid_at, validate_card_binding_rows, validate_card_references,
    AuthorizationId, BindingConfirmationState, IdentityCardRecord, LifecycleState,
    RegistrySnapshot, RuleSetChangeConfirmationState, RuleSetState, TenantRecord, UserCardRecord,
    UserRecord,
};
use policy_engine::unified_rules::{
    CandidateDependencyError, CandidateDependencyInput, CandidateDependencySnapshot,
    RuleSetDependency, TargetDependency,
};

use super::{CaptureCoverage, CardCandidateCapture};
use crate::unified_session_candidate::SessionDependencyCandidate;

/// A dependency candidate retains the capture's unproven coverage status.
#[derive(Debug)]
pub struct CapturedDependencyCandidate {
    pub snapshot: CandidateDependencySnapshot,
    pub coverage: CaptureCoverage,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CandidateDependencyBuildError {
    #[error("candidate fact or generation is missing")]
    Missing,
    #[error("candidate fact is invalid or inconsistent")]
    Invalid,
    #[error("registry generation does not match the captured source")]
    RegistryMismatch,
    #[error("candidate dependency set is invalid")]
    Dependency(#[from] CandidateDependencyError),
}

pub(super) struct ValidatedSources<'a> {
    pub user: &'a UserRecord,
    pub identity: &'a IdentityCardRecord,
    pub card: &'a UserCardRecord,
    pub tenant: &'a TenantRecord,
    pub registry: &'a RegistrySnapshot,
    pub identity_generation: NonZeroU64,
    pub binding_set_generation: NonZeroU64,
    pub registry_generation: NonZeroU64,
    pub tenant_tree_generation: NonZeroU64,
    pub dependencies: Vec<(AuthorizationId, RuleSetDependency)>,
}

impl CardCandidateCapture {
    /// Compute the immutable source commitment when installing a replica.
    pub(crate) fn source_facts_hash(&self) -> Result<[u8; 32], CandidateDependencyBuildError> {
        let (Some(user), Some(identity), Some(card), Some(tenant)) = (
            self.user.as_ref(),
            self.identity_card.as_ref(),
            self.user_card.as_ref(),
            self.tenant.as_ref(),
        ) else {
            return Err(CandidateDependencyBuildError::Missing);
        };
        Ok(super::dependency_digest::source_facts_hash(
            self, user, identity, card, tenant,
        ))
    }

    /// Build a comparable candidate, without proving source or session authority.
    ///
    /// The caller supplies the exact request digest, session revisions, trusted
    /// target revision and time. This method does not authenticate them or prove
    /// that source writers atomically advance generations. A matching comparison
    /// still cannot authorize a request while coverage is Unknown.
    pub fn dependency_candidate(
        &self,
        request_digest: [u8; 32],
        session: &SessionDependencyCandidate,
        target: TargetDependency,
        tenant_path_hash: Option<[u8; 32]>,
        observed_at: i64,
    ) -> Result<CapturedDependencyCandidate, CandidateDependencyBuildError> {
        self.captured_rules().dependency_candidate(
            request_digest,
            session,
            target,
            tenant_path_hash,
            observed_at,
        )
    }
}

impl<'a> super::CapturedRules<'a> {
    pub(super) fn validate_sources(
        &self,
        observed_at: i64,
    ) -> Result<ValidatedSources<'a>, CandidateDependencyBuildError> {
        let capture = self.source();
        if capture.observed_at <= 0 || capture.observed_at != observed_at {
            return Err(CandidateDependencyBuildError::Invalid);
        }
        let (Some(user), Some(identity), Some(card), Some(tenant)) = (
            &capture.user,
            &capture.identity_card,
            &capture.user_card,
            &capture.tenant,
        ) else {
            return Err(CandidateDependencyBuildError::Missing);
        };
        if user.user_id != capture.requested.user_id
            || user.state != LifecycleState::Active
            || tenant.tenant_id != capture.requested.tenant_id
            || tenant.state != LifecycleState::Active
            || validate_card_references(capture.requested, identity, card, observed_at).is_err()
            || validate_card_binding_rows(capture.requested.user_card_id, &capture.bindings)
                .is_err()
            || capture.bindings.iter().any(|binding| {
                binding
                    .removal
                    .is_some_and(|removal| !removal.is_effective_at(observed_at))
            })
        {
            return Err(CandidateDependencyBuildError::Invalid);
        }
        let (
            Some(identity_generation),
            Some(binding_set_generation),
            Some(registry_generation),
            Some(tenant_tree_generation),
        ) = (
            capture.generations.identity,
            capture.generations.binding_set,
            capture.generations.registry,
            capture.generations.tenant_tree,
        )
        else {
            return Err(CandidateDependencyBuildError::Missing);
        };
        let registry = capture
            .registry
            .as_ref()
            .ok_or(CandidateDependencyBuildError::Missing)?;
        if registry.generation() != registry_generation {
            return Err(CandidateDependencyBuildError::RegistryMismatch);
        }

        let mut dependencies = Vec::new();
        for binding in capture
            .bindings
            .iter()
            .filter(|binding| binding.removal.is_none())
        {
            let confirmations = capture
                .rules
                .binding_confirmations
                .get(&binding.binding_id)
                .ok_or(CandidateDependencyBuildError::Missing)?;
            if confirmations.iter().any(|confirmation| {
                !confirmation_timeline_valid_at(
                    &confirmation.confirmed_at,
                    confirmation.revocation,
                    observed_at,
                )
            }) {
                return Err(CandidateDependencyBuildError::Invalid);
            }
            let binding_state = classify_binding_confirmations(
                confirmations,
                binding.binding_id,
                binding.rule_set_id,
                capture.requested.user_id,
            );
            if binding_state == BindingConfirmationState::Invalid {
                return Err(CandidateDependencyBuildError::Invalid);
            }

            let source = capture
                .rules
                .rule_sets
                .get(&binding.rule_set_id)
                .ok_or(CandidateDependencyBuildError::Missing)?;
            let (Some(rule_set), Some(generation)) = (&source.rule_set, source.generation) else {
                return Err(CandidateDependencyBuildError::Missing);
            };
            if source.change_confirmations.iter().any(|confirmation| {
                !confirmation_timeline_valid_at(
                    &confirmation.confirmed_at,
                    confirmation.revocation,
                    observed_at,
                )
            }) {
                return Err(CandidateDependencyBuildError::Invalid);
            }
            if rule_set.rule_set_id != binding.rule_set_id
                || rule_set.owner_tenant_id != capture.requested.tenant_id
                || rule_set.state != RuleSetState::Active
            {
                return Err(CandidateDependencyBuildError::Invalid);
            }
            // A header is usable only to rebuild the signed dependency
            // commitment. It never creates an IntegrityCheckedRuleSetVersion.
            let (version, content_hash) = match (&source.current_version, &source.metadata) {
                (Some(_), None) => {
                    let checked = self
                        .version(&binding.rule_set_id)
                        .ok_or(CandidateDependencyBuildError::Invalid)?;
                    if !checked.rules().registered_in(registry) {
                        return Err(CandidateDependencyBuildError::Invalid);
                    }
                    (checked.version(), *checked.hash())
                }
                (None, Some(header))
                    if header.rule_set_id == binding.rule_set_id
                        && !header.version.is_empty()
                        && !header.timestamp.is_empty() =>
                {
                    (header.version.as_slice(), header.hash)
                }
                (None, None) => return Err(CandidateDependencyBuildError::Missing),
                _ => return Err(CandidateDependencyBuildError::Invalid),
            };
            if rule_set.current_version != version {
                return Err(CandidateDependencyBuildError::Invalid);
            }
            if binding_state == BindingConfirmationState::Active
                && classify_rule_set_change_confirmations(
                    &source.change_confirmations,
                    binding.rule_set_id,
                    &rule_set.current_version,
                ) != RuleSetChangeConfirmationState::Active
            {
                return Err(CandidateDependencyBuildError::Invalid);
            }
            dependencies.push((
                binding.rule_set_id,
                RuleSetDependency {
                    version: version.to_vec(),
                    content_hash,
                    generation,
                },
            ));
        }
        Ok(ValidatedSources {
            user,
            identity,
            card,
            tenant,
            registry,
            identity_generation,
            binding_set_generation,
            registry_generation,
            tenant_tree_generation,
            dependencies,
        })
    }

    pub(crate) fn dependency_candidate(
        &self,
        request_digest: [u8; 32],
        session: &SessionDependencyCandidate,
        target: TargetDependency,
        tenant_path_hash: Option<[u8; 32]>,
        observed_at: i64,
    ) -> Result<CapturedDependencyCandidate, CandidateDependencyBuildError> {
        self.dependency_candidate_with_hash(
            request_digest,
            session,
            target,
            tenant_path_hash,
            observed_at,
            None,
        )
    }

    /// `source_hash` is only provided by the immutable published replica
    /// that computed it from the same root during installation.
    pub(crate) fn dependency_candidate_with_hash(
        &self,
        request_digest: [u8; 32],
        session: &SessionDependencyCandidate,
        target: TargetDependency,
        tenant_path_hash: Option<[u8; 32]>,
        observed_at: i64,
        source_hash: Option<[u8; 32]>,
    ) -> Result<CapturedDependencyCandidate, CandidateDependencyBuildError> {
        if session.identity != self.source().requested
            || observed_at >= session.dependency.valid_until
        {
            return Err(CandidateDependencyBuildError::Invalid);
        }
        let coverage = match (self.source().coverage, session.coverage) {
            (CaptureCoverage::Unknown, CaptureCoverage::Unknown) => CaptureCoverage::Unknown,
        };
        let source = self.validate_sources(observed_at)?;
        let snapshot = CandidateDependencySnapshot::new(
            CandidateDependencyInput {
                identity: self.source().requested,
                request_digest,
                identity_generation: source.identity_generation,
                session: session.dependency,
                binding_set_generation: source.binding_set_generation,
                source_facts_hash: source_hash.unwrap_or_else(|| {
                    super::dependency_digest::source_facts_hash(
                        self.source(),
                        source.user,
                        source.identity,
                        source.card,
                        source.tenant,
                    )
                }),
                registry_generation: source.registry_generation,
                registry_hash: *source.registry.content_hash(),
                tenant_tree_generation: source.tenant_tree_generation,
                tenant_path_hash,
                target,
            },
            source.dependencies,
        )?;
        Ok(CapturedDependencyCandidate { snapshot, coverage })
    }
}
