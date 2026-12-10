//! Construct untrusted dependency candidates from one captured source view.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    classify_binding_confirmations, classify_rule_set_change_confirmations,
    confirmation_timeline_valid_at, validate_card_binding_rows, validate_card_references,
    AuthorizationId, BindingConfirmationState, IdentityCardRecord, IntegrityCheckedRuleSetVersion,
    LifecycleState, RegistryLookup, RegistrySnapshot, RuleSetChangeConfirmationState, RuleSetState,
    TenantRecord, UserCardRecord, UserRecord,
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
    pub(super) fn validate_sources(
        &self,
        observed_at: i64,
    ) -> Result<ValidatedSources<'_>, CandidateDependencyBuildError> {
        if self.observed_at <= 0 || self.observed_at != observed_at {
            return Err(CandidateDependencyBuildError::Invalid);
        }
        let (Some(user), Some(identity), Some(card), Some(tenant)) = (
            &self.user,
            &self.identity_card,
            &self.user_card,
            &self.tenant,
        ) else {
            return Err(CandidateDependencyBuildError::Missing);
        };
        if user.user_id != self.requested.user_id
            || user.state != LifecycleState::Active
            || tenant.tenant_id != self.requested.tenant_id
            || tenant.state != LifecycleState::Active
            || validate_card_references(self.requested, identity, card, observed_at).is_err()
            || validate_card_binding_rows(self.requested.user_card_id, &self.bindings).is_err()
            || self.bindings.iter().any(|binding| {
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
            self.generations.identity,
            self.generations.binding_set,
            self.generations.registry,
            self.generations.tenant_tree,
        )
        else {
            return Err(CandidateDependencyBuildError::Missing);
        };
        let registry = self
            .registry
            .as_ref()
            .ok_or(CandidateDependencyBuildError::Missing)?;
        if registry.generation() != registry_generation {
            return Err(CandidateDependencyBuildError::RegistryMismatch);
        }

        let mut dependencies = Vec::new();
        for binding in self
            .bindings
            .iter()
            .filter(|binding| binding.removal.is_none())
        {
            let confirmations = self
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
                self.requested.user_id,
            );
            if binding_state == BindingConfirmationState::Invalid {
                return Err(CandidateDependencyBuildError::Invalid);
            }

            let source = self
                .rules
                .rule_sets
                .get(&binding.rule_set_id)
                .ok_or(CandidateDependencyBuildError::Missing)?;
            let (Some(rule_set), Some(version), Some(generation)) =
                (&source.rule_set, &source.current_version, source.generation)
            else {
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
                || version.rule_set_id != binding.rule_set_id
                || rule_set.owner_tenant_id != self.requested.tenant_id
                || rule_set.state != RuleSetState::Active
                || rule_set.current_version != version.version
            {
                return Err(CandidateDependencyBuildError::Invalid);
            }
            let checked = IntegrityCheckedRuleSetVersion::verify(
                &version.version,
                &version.content,
                &version.timestamp,
                &version.hash_input,
                &version.hash,
            )
            .map_err(|_| CandidateDependencyBuildError::Invalid)?;
            if checked
                .rules()
                .rules()
                .iter()
                .any(|rule| registry.lookup(&rule.resource, &rule.action) != RegistryLookup::Active)
            {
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
                    version: checked.version().to_vec(),
                    content_hash: *checked.hash(),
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
        if session.identity != self.requested || observed_at >= session.dependency.valid_until {
            return Err(CandidateDependencyBuildError::Invalid);
        }
        let coverage = match (self.coverage, session.coverage) {
            (CaptureCoverage::Unknown, CaptureCoverage::Unknown) => CaptureCoverage::Unknown,
        };
        let source = self.validate_sources(observed_at)?;
        let snapshot = CandidateDependencySnapshot::new(
            CandidateDependencyInput {
                identity: self.requested,
                request_digest,
                identity_generation: source.identity_generation,
                session: session.dependency,
                binding_set_generation: source.binding_set_generation,
                source_facts_hash: super::dependency_digest::source_facts_hash(
                    self,
                    source.user,
                    source.identity,
                    source.card,
                    source.tenant,
                ),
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
