use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, PublicationScope, PublicationScopeKind,
};
use policy_engine::unified_rules::{
    CandidateDependencyInput, CandidateOutcome, CandidateSessionBinding,
    CandidateSessionDependency, CandidateTokenSession, TargetDependency,
};

use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}
fn evaluation(
    now: i64,
    request_digest: [u8; 32],
    head_hash: [u8; 32],
    boundary: Option<i64>,
) -> BoundCandidateEvaluation {
    let one = NonZeroU64::MIN;
    let identity = CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    };
    let session = CandidateSessionDependency {
        token: CandidateTokenSession {
            binding: CandidateSessionBinding {
                session_id: id(5),
                token_id: id(6),
                family_id: id(7),
                generation: one,
                epoch: one,
            },
            token_expires_at: 200,
            token_digest: [8; 32],
        },
        source_facts_hash: [9; 32],
        valid_until: 180,
    };
    let dependencies = CandidateDependencySnapshot::new(
        CandidateDependencyInput {
            identity,
            request_digest,
            identity_generation: one,
            session,
            binding_set_generation: one,
            source_facts_hash: [10; 32],
            registry_generation: one,
            registry_hash: [11; 32],
            tenant_tree_generation: one,
            tenant_path_hash: None,
            target: TargetDependency::TypeOnly,
        },
        [],
    )
    .unwrap();
    let scope = PublicationScope {
        tenant_id: identity.tenant_id,
        aggregate_id: identity.user_card_id,
        kind: PublicationScopeKind::CardBindings,
    };
    let head = PublicationBoundary {
        scope,
        publication_revision: one,
        source_generation: one,
        artifact_hash: [12; 32],
        commitment_hash: head_hash,
    };
    let capture_started_at = Instant::now();
    BoundCandidateEvaluation {
        analysis: CandidateAnalysis {
            outcome: CandidateOutcome::PossibleAllow,
            next_transition: boundary,
            owner_scope: None,
            tenant_scope: None,
        },
        dependencies,
        publication_heads: [(scope_key(scope), head)].into_iter().collect(),
        observed_at: now,
        coverage: CaptureCoverage::Unknown,
        authority: PublicationReadAuthority::new(id(20), "isolated_test".into()).unwrap(),
        capture_started_at,
        evaluated_at: Instant::now(),
    }
}

#[test]
fn candidate_recheck_covers_request_and_publication_identity() {
    let first = evaluation(100, [1; 32], [2; 32], Some(150));
    assert_eq!(first.coverage(), CaptureCoverage::Unknown);
    assert_eq!(
        compare_bound_candidate_evaluations(&first, &evaluation(120, [1; 32], [2; 32], Some(150))),
        CandidateFreshness::Unchanged
    );
    assert_eq!(
        compare_bound_candidate_evaluations(&first, &evaluation(120, [3; 32], [2; 32], Some(150))),
        CandidateFreshness::Changed
    );
    assert_eq!(
        compare_bound_candidate_evaluations(&first, &evaluation(120, [1; 32], [4; 32], Some(150))),
        CandidateFreshness::Changed
    );
    let mut missing = evaluation(120, [1; 32], [2; 32], Some(150));
    missing.publication_heads.clear();
    assert_eq!(
        compare_bound_candidate_evaluations(&first, &missing),
        CandidateFreshness::Changed
    );
    let mut wrong_authority = evaluation(120, [1; 32], [2; 32], Some(150));
    wrong_authority.authority =
        PublicationReadAuthority::new(id(21), "isolated_test".into()).unwrap();
    assert_eq!(
        compare_bound_candidate_evaluations(&first, &wrong_authority),
        CandidateFreshness::Changed
    );
    let mut reused = evaluation(120, [1; 32], [2; 32], Some(150));
    reused.capture_started_at = first.capture_started_at;
    assert_eq!(
        compare_bound_candidate_evaluations(&first, &reused),
        CandidateFreshness::InvalidBoundary
    );
}

#[test]
fn candidate_recheck_rejects_clock_and_validity_boundary_changes() {
    let first = evaluation(100, [1; 32], [2; 32], Some(150));
    assert_eq!(
        compare_bound_candidate_evaluations(&first, &evaluation(99, [1; 32], [2; 32], Some(150))),
        CandidateFreshness::ClockMovedBackward
    );
    assert_eq!(
        compare_bound_candidate_evaluations(&first, &evaluation(150, [1; 32], [2; 32], Some(150))),
        CandidateFreshness::TimeBoundaryCrossed
    );
    let no_rule_boundary = evaluation(100, [1; 32], [2; 32], None);
    assert_eq!(
        compare_bound_candidate_evaluations(
            &no_rule_boundary,
            &evaluation(180, [1; 32], [2; 32], None)
        ),
        CandidateFreshness::TimeBoundaryCrossed
    );
}
