use super::*;

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

fn scope(kind: PublicationScopeKind) -> PublicationScope {
    PublicationScope {
        tenant_id: id(1),
        aggregate_id: id(2),
        kind,
    }
}

#[test]
fn bootstrap_commitment_binds_scope_artifact_and_external_approval() {
    let scope = scope(PublicationScopeKind::CardBindings);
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
    assert_eq!(
        original,
        build(scope, id(10), [11; 32], [12; 32], b"approval-1", 100)
    );

    let changed = [
        build(
            PublicationScope {
                kind: PublicationScopeKind::SharedRuleSet,
                ..scope
            },
            id(10),
            [11; 32],
            [12; 32],
            b"approval-1",
            100,
        ),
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
    let scope = scope(PublicationScopeKind::CardBindings);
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
