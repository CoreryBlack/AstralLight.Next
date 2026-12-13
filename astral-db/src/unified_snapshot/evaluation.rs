//! Compare request-bound candidates without turning them into admission proofs.

use std::{collections::BTreeMap, time::Instant};

use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_types::unified_authorization::PublicationBoundary;
use policy_engine::unified_rules::{
    compare_candidate_dependencies, CandidateAnalysis, CandidateDependencySnapshot,
    CandidateFreshness, CandidateTarget,
};

use super::{
    scope_key, CaptureCoverage, PublicationReadAuthority, ScopeKey, UnifiedSnapshotCandidate,
};

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum BoundCandidateError {
    #[error("request identity or token does not match the snapshot")]
    RequestMismatch,
    #[error("request or target time is invalid or expired")]
    InvalidTime,
    #[error("candidate dependencies are incomplete or inconsistent")]
    Incomplete,
}

/// A request-bound rule analysis and dependency observation. Neither this type
/// nor an Unchanged comparison proves policy admission or complete coverage.
pub struct BoundCandidateEvaluation {
    analysis: CandidateAnalysis,
    dependencies: CandidateDependencySnapshot,
    publication_heads: BTreeMap<ScopeKey, PublicationBoundary>,
    observed_at: i64,
    coverage: CaptureCoverage,
    authority: PublicationReadAuthority,
    capture_started_at: Instant,
    evaluated_at: Instant,
}

impl BoundCandidateEvaluation {
    pub fn analysis(&self) -> &CandidateAnalysis {
        &self.analysis
    }
    pub fn coverage(&self) -> CaptureCoverage {
        self.coverage
    }
}

pub(super) struct BoundInputs<'a> {
    pub(super) rules: crate::unified_candidate::CapturedRules<'a>,
    pub(super) dependencies: crate::unified_candidate::CapturedDependencyCandidate,
    pub(super) publication_heads: BTreeMap<ScopeKey, PublicationBoundary>,
}

impl UnifiedSnapshotCandidate {
    /// Bind candidate matching and all dependencies to the exact signed
    /// request, target observation, session and published scope identities.
    /// Callers must still establish the route/target/time authorities, complete
    /// source-writer coverage and all final PolicyEngine admission gates.
    pub fn evaluate_bound_candidate(
        &self,
        request: &BoundUnifiedRequest,
        observed_at: i64,
    ) -> Result<BoundCandidateEvaluation, BoundCandidateError> {
        let BoundInputs {
            rules,
            dependencies,
            publication_heads,
        } = self.bound_inputs(request, observed_at)?;
        let candidate_request = request
            .candidate_request(observed_at)
            .map_err(|_| BoundCandidateError::InvalidTime)?;
        let mut analysis = rules.analyze(&candidate_request).analysis;
        if let Some(until) = request.target_valid_until() {
            analysis.next_transition = Some(
                analysis
                    .next_transition
                    .map_or(until, |current| current.min(until)),
            );
        }
        Ok(BoundCandidateEvaluation {
            analysis,
            dependencies: dependencies.snapshot,
            publication_heads,
            observed_at,
            coverage: dependencies.coverage,
            authority: self.authority.clone(),
            capture_started_at: self.capture_started_at,
            evaluated_at: Instant::now(),
        })
    }

    pub(super) fn bound_inputs(
        &self,
        request: &BoundUnifiedRequest,
        observed_at: i64,
    ) -> Result<BoundInputs<'_>, BoundCandidateError> {
        if observed_at != self.observed_at {
            return Err(BoundCandidateError::InvalidTime);
        }
        if request.identity() != self.source.requested
            || request.identity() != self.session.identity
            || request.token() != self.session.dependency.token
        {
            return Err(BoundCandidateError::RequestMismatch);
        }
        let candidate_request = request
            .candidate_request(observed_at)
            .map_err(|_| BoundCandidateError::InvalidTime)?;
        if self
            .tenant_relation
            .as_ref()
            .is_some_and(|bound| bound.request_digest != *request.digest())
        {
            return Err(BoundCandidateError::RequestMismatch);
        }
        let tenant_path_hash = match candidate_request.target {
            CandidateTarget::TypeOnly => None,
            CandidateTarget::Object { .. } | CandidateTarget::TenantObject { .. } => Some(
                *self
                    .tenant_relation
                    .as_ref()
                    .ok_or(BoundCandidateError::Incomplete)?
                    .observed
                    .path_hash(),
            ),
        };
        let rules = self.source.captured_rules();
        let dependencies = rules
            .dependency_candidate(
                *request.digest(),
                &self.session,
                request.target_dependency(),
                tenant_path_hash,
                observed_at,
            )
            .map_err(|_| BoundCandidateError::Incomplete)?;
        let mut publication_heads = BTreeMap::new();
        for chain in &self.publications {
            if publication_heads
                .insert(scope_key(chain.head().scope), chain.head().clone())
                .is_some()
            {
                return Err(BoundCandidateError::Incomplete);
            }
        }
        Ok(BoundInputs {
            rules,
            dependencies,
            publication_heads,
        })
    }
}

/// Check the same exact request and all captured dependencies at a later
/// candidate observation. The current capture and time must be authoritative;
/// Unknown coverage still blocks any real ALLOW or durable DENY.
pub fn compare_bound_candidate_evaluations(
    initial: &BoundCandidateEvaluation,
    current: &BoundCandidateEvaluation,
) -> CandidateFreshness {
    let freshness = compare_candidate_dependencies(
        &initial.dependencies,
        &current.dependencies,
        initial.observed_at,
        current.observed_at,
        initial.analysis.next_transition,
    );
    if freshness != CandidateFreshness::Unchanged {
        return freshness;
    }
    // A reused or concurrently started snapshot cannot be a later re-read.
    // This detects local ordering only; it does not prove a trusted clock,
    // authoritative topology or that the re-read is still fresh at admission.
    if current.capture_started_at <= initial.evaluated_at {
        return CandidateFreshness::InvalidBoundary;
    }
    if initial.authority != current.authority
        || initial.publication_heads != current.publication_heads
        || initial.analysis != current.analysis
    {
        return CandidateFreshness::Changed;
    }
    CandidateFreshness::Unchanged
}

#[cfg(test)]
mod tests;
