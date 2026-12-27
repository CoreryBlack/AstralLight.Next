//! One rule analysis per decision. The parent verifies the fresh signed
//! observation before calling this module and retains the request fence.

use super::{UnifiedLoadedRow, UnifiedPendingReason, UnifiedPolicyEvidence, UnifiedPolicyRequest};
use crate::unified_rules::{
    analyze_candidates, candidate_bindings_from_loaded, BindingInput, CandidateAnalysis,
    CandidateOutcome, CandidateRequest, LoadedBinding, LoadedBindingRow,
};

/// Private, request-local proof. Its digest binds verified version triples and
/// all non-rule inputs. A fresh authority challenge is still mandatory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecisionProof {
    pub(super) authority_key: [u8; 32],
    pub(super) state_digest: [u8; 32],
    pub(super) observed_at: i64,
    pub(super) analysis: CandidateAnalysis,
}

impl DecisionProof {
    pub(super) fn verify_or_analyze(
        request: &UnifiedPolicyRequest,
        evidence: &UnifiedPolicyEvidence,
        authority_key: [u8; 32],
        state_digest: [u8; 32],
        prior: Option<&Self>,
    ) -> Result<Self, UnifiedPendingReason> {
        let analysis = match prior {
            None => analyze_once(request, evidence)?,
            Some(proof) => {
                if authority_key != proof.authority_key
                    || state_digest != proof.state_digest
                    || evidence.observed_at < proof.observed_at
                    || evidence.observed_at >= evidence.dependencies.input().session.valid_until
                    || proof
                        .analysis
                        .next_transition
                        .is_some_and(|until| evidence.observed_at >= until)
                {
                    return Err(UnifiedPendingReason::Changed);
                }
                proof.analysis
            }
        };
        Ok(Self {
            authority_key,
            state_digest,
            observed_at: evidence.observed_at,
            analysis,
        })
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static MATCH_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn analyze_once(
    request: &UnifiedPolicyRequest,
    evidence: &UnifiedPolicyEvidence,
) -> Result<CandidateAnalysis, UnifiedPendingReason> {
    let bindings = prepare_bindings(evidence)?;
    analyze_prepared(request, evidence, &bindings)
}

pub(super) fn prepare_bindings(
    evidence: &UnifiedPolicyEvidence,
) -> Result<Vec<BindingInput<'_>>, UnifiedPendingReason> {
    let mut rows = Vec::with_capacity(evidence.bindings.len());
    for row in &evidence.bindings {
        let UnifiedLoadedRow::Loaded(loaded) = row else {
            return Err(UnifiedPendingReason::Incomplete);
        };
        rows.push(LoadedBindingRow::Loaded(LoadedBinding {
            binding: &loaded.binding,
            rule_set: loaded.rule_set.as_ref(),
            version_rule_set_id: loaded.version_rule_set_id,
            version: loaded.version.as_ref(),
            binding_confirmations: loaded.binding_confirmations.as_deref(),
            change_confirmations: loaded.change_confirmations.as_deref(),
        }));
    }
    Ok(candidate_bindings_from_loaded(
        evidence.dependencies.input().identity,
        evidence.observed_at,
        &rows,
    ))
}

pub(super) fn analyze_prepared(
    request: &UnifiedPolicyRequest,
    evidence: &UnifiedPolicyEvidence,
    bindings: &[BindingInput<'_>],
) -> Result<CandidateAnalysis, UnifiedPendingReason> {
    #[cfg(test)]
    MATCH_CALLS.set(MATCH_CALLS.get() + 1);
    let candidate = CandidateRequest {
        user_id: request.identity.user_id,
        card_tenant_id: request.identity.tenant_id,
        resource: &request.resource,
        action: &request.action,
        observed_at: evidence.observed_at,
        target: request.target,
    };
    let mut analysis = analyze_candidates(&candidate, &evidence.registry, bindings);
    // Conflicting holdings span all valid bindings, even if the conflicting
    // permission is personal or would target a different object.
    if analysis.outcome == CandidateOutcome::PossibleAllow {
        for (resource, action) in &request.exclusions {
            let partner = CandidateRequest {
                resource,
                action,
                target: crate::unified_rules::CandidateTarget::TypeOnly,
                ..candidate
            };
            let held = analyze_candidates(&partner, &evidence.registry, bindings);
            if let Some(until) = held.next_transition {
                analysis.next_transition =
                    Some(analysis.next_transition.map_or(until, |v| v.min(until)));
            }
            match held.outcome {
                CandidateOutcome::PossibleAllow => {
                    analysis.outcome = CandidateOutcome::ScopeDenied;
                    analysis.owner_scope = None;
                    analysis.tenant_scope = None;
                    break;
                }
                CandidateOutcome::Incomplete | CandidateOutcome::Unregistered => {
                    return Err(UnifiedPendingReason::Incomplete)
                }
                CandidateOutcome::MatchingDeny
                | CandidateOutcome::NoMatch
                | CandidateOutcome::ScopeDenied => {}
            }
        }
    }
    for until in [
        evidence.user_card.validity.and_then(|window| window.until),
        request.target_valid_until,
    ]
    .into_iter()
    .flatten()
    .filter(|until| *until > evidence.observed_at)
    {
        analysis.next_transition = Some(
            analysis
                .next_transition
                .map_or(until, |current| current.min(until)),
        );
    }
    if matches!(
        analysis.outcome,
        CandidateOutcome::Incomplete | CandidateOutcome::Unregistered
    ) {
        return Err(UnifiedPendingReason::Incomplete);
    }
    Ok(analysis)
}
