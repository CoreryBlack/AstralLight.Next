//! Plan shared-rule references without copying rule bodies into every card.

use std::num::NonZeroU64;

use astral_types::unified_authorization::AuthorizationId;
use policy_engine::unified_rules::RuleSetDependency;

use super::{CandidateDependencyBuildError, CaptureCoverage, CardCandidateCapture};

/// Structurally checked projection input, not publication or coverage proof.
///
/// The relationship hash covers this card, its bindings and their confirmation
/// rows, but intentionally does not include shared rule-set content/version.
/// Those references must be read and checked independently on each admission.
/// A publisher must prove source completeness, governance, durable commitment,
/// ordering, freshness and all other dependencies before this can be used.
#[derive(Debug)]
pub struct CardProjectionCandidate {
    pub user_card_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub binding_set_generation: NonZeroU64,
    pub relation_hash: [u8; 32],
    pub shared_rule_sets: Vec<SharedRuleSetReferenceCandidate>,
    pub coverage: CaptureCoverage,
}

/// Shared reference carries no copied rule body and is not a published proof.
#[derive(Debug, PartialEq, Eq)]
pub struct SharedRuleSetReferenceCandidate {
    pub rule_set_id: AuthorizationId,
    pub version: RuleSetDependency,
    /// Includes the current-version confirmation facts, not just its body hash.
    pub facts_hash: [u8; 32],
}

impl CardCandidateCapture {
    /// Plan reference sharing from the captured rows, without publishing them.
    pub fn projection_candidate(
        &self,
        observed_at: i64,
    ) -> Result<CardProjectionCandidate, CandidateDependencyBuildError> {
        let mut source = self.captured_rules().validate_sources(observed_at)?;
        source.dependencies.sort_unstable_by_key(|(id, _)| *id);
        let mut shared_rule_sets = Vec::with_capacity(source.dependencies.len());
        for (rule_set_id, version) in source.dependencies {
            let rule_set = self
                .rules
                .rule_sets
                .get(&rule_set_id)
                .ok_or(CandidateDependencyBuildError::Missing)?;
            shared_rule_sets.push(SharedRuleSetReferenceCandidate {
                rule_set_id,
                version,
                facts_hash: super::dependency_digest::shared_rule_set_hash(rule_set_id, rule_set),
            });
        }
        Ok(CardProjectionCandidate {
            user_card_id: source.card.user_card_id,
            tenant_id: source.card.tenant_id,
            binding_set_generation: source.binding_set_generation,
            relation_hash: super::dependency_digest::card_relation_hash(self, source.card),
            shared_rule_sets,
            coverage: self.coverage,
        })
    }
}
