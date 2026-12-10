use super::*;

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

fn revision(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn boundary(kind: PublicationScopeKind) -> PublicationBoundary {
    PublicationBoundary {
        scope: PublicationScope {
            tenant_id: id(1),
            aggregate_id: id(2),
            kind,
        },
        publication_revision: revision(7),
        source_generation: revision(10),
        artifact_hash: [3; 32],
        commitment_hash: [4; 32],
    }
}

fn event(previous: u64, kind: GovernanceEventKind) -> GovernanceEvent {
    GovernanceEvent {
        schema_version: 1,
        operation_id: id(previous as u8),
        message_id: id(previous as u8 + 30),
        tenant_id: id(1),
        kind,
        aggregate_id: id(2),
        previous_generation: revision(previous),
        next_generation: revision(previous + 1),
        change_digest: [previous as u8; 32],
    }
}

#[test]
fn bootstrap_commitment_binds_scope_artifact_and_external_approval() {
    let scope = boundary(PublicationScopeKind::CardBindings).scope;
    let build = |scope, bootstrap, artifact, approval, evidence: &[u8], time| {
        PublicationBootstrapAnchor::prepare(
            scope,
            bootstrap,
            artifact,
            approval,
            evidence.to_vec(),
            time,
        )
        .unwrap()
    };
    let original = build(scope, id(10), [11; 32], [12; 32], b"approval-1", 100);
    assert_eq!(original.boundary().publication_revision, NonZeroU64::MIN);
    assert_eq!(original.boundary().source_generation, NonZeroU64::MIN);
    let again = build(scope, id(10), [11; 32], [12; 32], b"approval-1", 100);
    assert_eq!(original, again);
    let mut other_scope = scope;
    other_scope.kind = PublicationScopeKind::SharedRuleSet;
    let changed = [
        build(other_scope, id(10), [11; 32], [12; 32], b"approval-1", 100),
        build(scope, id(9), [11; 32], [12; 32], b"approval-1", 100),
        build(scope, id(10), [13; 32], [12; 32], b"approval-1", 100),
        build(scope, id(10), [11; 32], [13; 32], b"approval-1", 100),
        build(scope, id(10), [11; 32], [12; 32], b"approval-2", 100),
        build(scope, id(10), [11; 32], [12; 32], b"approval-1", 101),
    ];
    for variant in changed {
        assert_ne!(
            original.boundary().commitment_hash,
            variant.boundary().commitment_hash
        );
    }
}

#[test]
fn bootstrap_rejects_missing_or_unbounded_anchor_facts() {
    let scope = boundary(PublicationScopeKind::CardBindings).scope;
    assert!(matches!(
        PublicationBootstrapAnchor::prepare(scope, id(0), [1; 32], [2; 32], vec![3], 1),
        Err(PublicationBootstrapError::Invalid)
    ));
    assert!(matches!(
        PublicationBootstrapAnchor::prepare(scope, id(1), [1; 32], [0; 32], vec![3], 1),
        Err(PublicationBootstrapError::Invalid)
    ));
    assert!(matches!(
        PublicationBootstrapAnchor::prepare(scope, id(1), [1; 32], [2; 32], vec![], 1),
        Err(PublicationBootstrapError::Invalid)
    ));
    assert!(matches!(
        PublicationBootstrapAnchor::prepare(scope, id(1), [1; 32], [2; 32], vec![3; 256], 1),
        Err(PublicationBootstrapError::Invalid)
    ));
    assert!(matches!(
        PublicationBootstrapAnchor::prepare(scope, id(1), [1; 32], [2; 32], vec![3], 0),
        Err(PublicationBootstrapError::Invalid)
    ));
}

#[test]
fn coalesced_publication_requires_every_generation_and_is_order_independent() {
    let previous = boundary(PublicationScopeKind::CardBindings);
    let first = event(10, GovernanceEventKind::CardBindingChanged);
    let second = event(11, GovernanceEventKind::CardBindingChanged);
    let forward = plan_publication(
        &previous,
        revision(12),
        [5; 32],
        &[first.clone(), second.clone()],
    )
    .unwrap();
    let reversed = plan_publication(&previous, revision(12), [5; 32], &[second, first]).unwrap();
    assert_eq!(forward, reversed);
    assert_eq!(forward.event_count, 2);
    assert_eq!(forward.next.publication_revision, revision(8));
    assert_eq!(forward.next.source_generation, revision(12));
    assert_eq!(forward.last_operation_id, id(11));
}

#[test]
fn missing_duplicate_or_foreign_events_never_form_coverage() {
    let previous = boundary(PublicationScopeKind::CardBindings);
    let first = event(10, GovernanceEventKind::CardBindingChanged);
    let later = event(12, GovernanceEventKind::CardBindingChanged);
    assert_eq!(
        plan_publication(&previous, revision(13), [5; 32], &[first.clone(), later]),
        Err(PublicationPlanError::IncompleteCoverage)
    );
    assert_eq!(
        plan_publication(
            &previous,
            revision(12),
            [5; 32],
            &[first.clone(), first.clone()]
        ),
        Err(PublicationPlanError::DuplicateEvent)
    );
    let mut foreign = first;
    foreign.tenant_id = id(9);
    assert_eq!(
        plan_publication(&previous, revision(11), [5; 32], &[foreign]),
        Err(PublicationPlanError::ScopeMismatch)
    );
}

#[test]
fn same_generation_with_changed_content_is_a_conflict() {
    let previous = boundary(PublicationScopeKind::SharedRuleSet);
    assert_eq!(
        plan_publication(&previous, revision(10), previous.artifact_hash, &[]),
        Err(PublicationPlanError::NoChanges)
    );
    assert_eq!(
        plan_publication(&previous, revision(10), [8; 32], &[]),
        Err(PublicationPlanError::SourceDigestConflict)
    );
    assert_eq!(
        plan_publication(&previous, revision(11), [8; 32], &[]),
        Err(PublicationPlanError::IncompleteCoverage)
    );
}

#[test]
fn commitment_binds_the_prior_head_events_and_source_artifact() {
    let previous = boundary(PublicationScopeKind::SharedRuleSet);
    let mut change = event(10, GovernanceEventKind::RuleSetVersionChanged);
    let original = plan_publication(&previous, revision(11), [5; 32], &[change.clone()]).unwrap();
    change.change_digest[0] ^= 1;
    let changed = plan_publication(&previous, revision(11), [5; 32], &[change]).unwrap();
    assert_ne!(original.events_hash, changed.events_hash);
    assert_ne!(original.next.commitment_hash, changed.next.commitment_hash);
    let other_artifact = plan_publication(
        &previous,
        revision(11),
        [6; 32],
        &[event(10, GovernanceEventKind::RuleSetVersionChanged)],
    )
    .unwrap();
    assert_ne!(
        original.next.commitment_hash,
        other_artifact.next.commitment_hash
    );
}

#[test]
fn refuses_exhausted_revisions_and_oversized_ranges() {
    let mut previous = boundary(PublicationScopeKind::CardBindings);
    previous.publication_revision = revision(u64::MAX - 1);
    let entry = event(10, GovernanceEventKind::CardBindingChanged);
    assert_eq!(
        plan_publication(
            &previous,
            revision(11),
            [5; 32],
            std::slice::from_ref(&entry)
        ),
        Err(PublicationPlanError::ExhaustedRevision)
    );
    let too_many = vec![entry; MAX_EVENTS + 1];
    assert_eq!(
        plan_publication(&previous, revision(11), [5; 32], &too_many),
        Err(PublicationPlanError::TooManyEvents)
    );
}
