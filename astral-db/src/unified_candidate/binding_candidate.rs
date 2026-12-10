//! Adapt a bounded source capture to governance binding-sequence planning.

use astral_types::unified_authorization::validate_card_binding_rows;
use policy_engine::unified_governance::BindingSetCandidate;

use super::{CandidateDependencyBuildError, CaptureCoverage, CardCandidateCapture};

/// Database-derived candidate only. Unknown coverage cannot establish that a
/// conditional governance check may be skipped or a mutation may commit.
pub struct CapturedBindingSetCandidate {
    pub candidate: BindingSetCandidate,
    /// Untrusted time used to select this binding set.
    pub observed_at: i64,
    pub coverage: CaptureCoverage,
}

impl CardCandidateCapture {
    pub fn binding_set_candidate(
        &self,
    ) -> Result<CapturedBindingSetCandidate, CandidateDependencyBuildError> {
        let card = self
            .user_card
            .as_ref()
            .ok_or(CandidateDependencyBuildError::Missing)?;
        let generation = self
            .generations
            .binding_set
            .ok_or(CandidateDependencyBuildError::Missing)?;
        if self.observed_at <= 0
            || card.user_card_id != self.requested.user_card_id
            || card.user_id != self.requested.user_id
            || card.tenant_id != self.requested.tenant_id
            || validate_card_binding_rows(card.user_card_id, &self.bindings).is_err()
        {
            return Err(CandidateDependencyBuildError::Invalid);
        }
        Ok(CapturedBindingSetCandidate {
            candidate: BindingSetCandidate {
                user_card_id: card.user_card_id,
                owner_user_id: card.user_id,
                tenant_id: card.tenant_id,
                generation,
                bindings: self.bindings.clone(),
            },
            observed_at: self.observed_at,
            coverage: self.coverage,
        })
    }
}
