use super::*;
use astral_types::unified_authorization::AuthorizationId;

#[test]
fn reader_requires_bounded_configuration() {
    let server = AuthorizationId::from_bytes([1; 16]);
    assert!(PublicationReadAuthority::new(server, "auth_test".into()).is_ok());
    assert!(PublicationReadAuthority::new(
        AuthorizationId::from_bytes([0; 16]),
        "auth_test".into()
    )
    .is_err());
    assert!(PublicationReadAuthority::new(server, "".into()).is_err());
    assert!(PublicationReadAuthority::new(server, "auth\ntest".into()).is_err());
    assert!(PublicationReadBudget::new(1, 1, 1, 1, Duration::from_secs(1)).is_ok());
    assert!(PublicationReadBudget::new(0, 1, 1, 1, Duration::from_secs(1)).is_err());
    assert!(
        PublicationReadBudget::new(MAX_REVISIONS + 1, 1, 1, 1, Duration::from_secs(1)).is_err()
    );
    assert!(PublicationReadBudget::new(1, MAX_EVENTS + 1, 1, 1, Duration::from_secs(1)).is_err());
    assert!(PublicationReadBudget::new(1, 1, MAX_BATCHES + 1, 1, Duration::from_secs(1)).is_err());
    assert!(
        PublicationReadBudget::new(1, 1, 1, MAX_BATCH_ITEMS + 1, Duration::from_secs(1)).is_err()
    );
    assert!(PublicationReadBudget::new(1, 1, 1, 1, Duration::ZERO).is_err());
    assert!(PublicationReadBudget::new(1, 1, 1, 1, MAX_TIMEOUT + Duration::from_secs(1)).is_err());
}
