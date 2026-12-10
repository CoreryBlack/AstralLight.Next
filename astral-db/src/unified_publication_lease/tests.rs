use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn scope() -> PublicationScope {
    PublicationScope {
        tenant_id: id(1),
        aggregate_id: id(2),
        kind: PublicationScopeKind::CardBindings,
    }
}

#[test]
fn claim_identifiers_owner_and_time_are_bounded() {
    let make = |scope, owner, token, ttl| {
        PublicationLeaseRequest::new(scope, id(4), "authority_db".into(), owner, token, ttl)
    };
    assert!(make(scope(), b"worker".to_vec(), id(3), Duration::from_secs(1)).is_ok());
    assert!(make(scope(), b"worker".to_vec(), id(3), Duration::from_secs(60)).is_ok());
    assert!(matches!(
        make(scope(), vec![], id(3), Duration::from_secs(1)),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    assert!(matches!(
        make(scope(), vec![1; 256], id(3), Duration::from_secs(1)),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    assert!(matches!(
        make(scope(), b"worker".to_vec(), id(0), Duration::from_secs(1)),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    assert!(matches!(
        make(scope(), b"worker".to_vec(), id(3), Duration::ZERO),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    assert!(matches!(
        make(
            scope(),
            b"worker".to_vec(),
            id(3),
            Duration::from_millis(1500)
        ),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    assert!(matches!(
        make(scope(), b"worker".to_vec(), id(3), Duration::from_secs(61)),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    let mut invalid = scope();
    invalid.tenant_id = id(0);
    assert!(matches!(
        make(invalid, b"worker".to_vec(), id(3), Duration::from_secs(1)),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    invalid = scope();
    invalid.aggregate_id = id(0);
    assert!(matches!(
        make(invalid, b"worker".to_vec(), id(3), Duration::from_secs(1)),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    assert!(matches!(
        PublicationLeaseRequest::new(
            scope(),
            id(0),
            "authority_db".into(),
            b"worker".to_vec(),
            id(3),
            Duration::from_secs(1)
        ),
        Err(PublicationLeaseError::InvalidRequest)
    ));
    for name in ["".to_owned(), "x".repeat(65), "bad\nname".to_owned()] {
        assert!(matches!(
            PublicationLeaseRequest::new(
                scope(),
                id(4),
                name,
                b"worker".to_vec(),
                id(3),
                Duration::from_secs(1)
            ),
            Err(PublicationLeaseError::InvalidRequest)
        ));
    }
}

#[test]
fn database_timeout_is_finite() {
    assert!(valid_timeout(Duration::from_secs(1)).is_ok());
    assert!(valid_timeout(Duration::from_secs(30)).is_ok());
    assert_eq!(
        valid_timeout(Duration::ZERO),
        Err(PublicationLeaseError::InvalidRequest)
    );
    assert_eq!(
        valid_timeout(Duration::from_secs(31)),
        Err(PublicationLeaseError::InvalidRequest)
    );
}
