//! Apply the candidate batch scope comparison to captured actor facts.
//!
//! This connects actual source observations to the same rule interpreter used
//! by candidate policy evaluation. It still proves no Gateway identity,
//! authoritative coverage, target ancestry, trusted clock or commit admission.

use astral_types::unified_authorization::GovernanceBatch;
use policy_engine::{
    unified_governance::{
        assess_loaded_batch_delegation_candidates, BatchDelegationCoverageRequest,
        DelegationCoverageCandidate, GovernanceImpactStepCandidate, GovernanceRuleImpactPlan,
    },
    unified_rules::TenantRelation,
};

use super::{CaptureCoverage, CardCandidateCapture};

pub struct GovernanceDelegationCaptureRequest<'a> {
    pub batch: &'a GovernanceBatch,
    pub steps: &'a [GovernanceImpactStepCandidate],
    pub plan: &'a GovernanceRuleImpactPlan,
    pub target_relation: TenantRelation,
    pub observed_at: i64,
}

/// Neither result nor source coverage is an authorization or denial receipt.
pub struct CapturedGovernanceDelegationCandidate {
    pub outcome: DelegationCoverageCandidate,
    pub coverage: CaptureCoverage,
}

impl CardCandidateCapture {
    /// Compare a correlated batch against the exact captured actor card. The
    /// capture and hierarchy observation must be independently authenticated,
    /// rechecked and admitted by PolicyEngine before any durable change.
    pub fn assess_untrusted_governance_delegation(
        &self,
        request: &GovernanceDelegationCaptureRequest<'_>,
    ) -> CapturedGovernanceDelegationCandidate {
        self.captured_rules().assess_delegation(request)
    }
}

impl super::CapturedRules<'_> {
    pub(super) fn assess_delegation(
        &self,
        request: &GovernanceDelegationCaptureRequest<'_>,
    ) -> CapturedGovernanceDelegationCandidate {
        let incomplete = || CapturedGovernanceDelegationCandidate {
            outcome: DelegationCoverageCandidate::Incomplete,
            coverage: self.source().coverage,
        };
        if self.source().requested != request.batch.actor() {
            return incomplete();
        }
        let Ok(source) = self.validate_sources(request.observed_at) else {
            return incomplete();
        };
        let outcome = self.with_loaded_bindings(|rows| {
            assess_loaded_batch_delegation_candidates(
                &BatchDelegationCoverageRequest {
                    batch: request.batch,
                    steps: request.steps,
                    plan: request.plan,
                    target_relation: request.target_relation,
                    observed_at: request.observed_at,
                    actor_card_validity: source.card.validity,
                },
                source.registry,
                rows,
            )
        });
        CapturedGovernanceDelegationCandidate {
            outcome,
            coverage: self.source().coverage,
        }
    }

    /// The scope digest binds the locked batch, impact plan, actor, session,
    /// observation time and tenant path. Every source input is checked again.
    pub(super) fn delegation_digest(
        &self,
        scope: [u8; 32],
    ) -> Result<[u8; 32], super::CandidateDependencyBuildError> {
        use sha2::{Digest, Sha256};
        let capture = self.source();
        let source = self.validate_sources(capture.observed_at)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance/delegation-observation/1\0");
        hash.update(scope);
        hash.update(super::dependency_digest::source_facts_hash(
            capture,
            source.user,
            source.identity,
            source.card,
            source.tenant,
        ));
        for generation in [
            source.identity_generation,
            source.binding_set_generation,
            source.registry_generation,
            source.tenant_tree_generation,
        ] {
            hash.update(generation.get().to_be_bytes());
        }
        hash.update(source.registry.content_hash());
        Ok(hash.finalize().into())
    }
}
