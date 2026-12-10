use super::*;
use astral_common::unified_gateway::{UnifiedAccessVerifier, UnifiedRefreshVerifier};
use std::num::NonZeroU64;

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

fn profile() -> JwtTokenProfile {
    JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: "a-test-secret-with-at-least-32-bytes".into(),
        kid: "unified-access-key".into(),
        issuer: "identity".into(),
        audience: "astral-api".into(),
        expiry_seconds: 900,
        ..Default::default()
    }
}

fn identity() -> CandidateIdentity {
    CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    }
}

fn session() -> CandidateSessionBinding {
    CandidateSessionBinding {
        session_id: id(5),
        token_id: id(6),
        family_id: id(7),
        generation: NonZeroU64::new(8).unwrap(),
        epoch: NonZeroU64::new(9).unwrap(),
    }
}

#[test]
fn prepared_identity_token_round_trips_through_new_gateway_verifier() {
    let profile = profile();
    let candidate = UnifiedAccessIssuer::new(&profile)
        .unwrap()
        .prepare(identity(), session())
        .unwrap();
    let verified = UnifiedAccessVerifier::new(&profile)
        .unwrap()
        .verify(&candidate.token)
        .unwrap();
    assert_eq!(verified.claims(), candidate.claims());
    assert_eq!(verified.candidate_identity(), identity());
    assert_eq!(verified.candidate_token_session().binding, session());
    assert_eq!(
        verified.candidate_token_session().token_expires_at,
        candidate.claims().exp as i64
    );
}

#[test]
fn invalid_session_ids_and_weak_key_do_not_produce_a_candidate() {
    let issuer = UnifiedAccessIssuer::new(&profile()).unwrap();
    let mut invalid = identity();
    invalid.user_card_id = id(0);
    assert!(matches!(
        issuer.prepare(invalid, session()),
        Err(UnifiedIssueError::InvalidContext)
    ));
    let mut exhausted = session();
    exhausted.epoch = NonZeroU64::new(u64::MAX).unwrap();
    assert!(matches!(
        issuer.prepare(identity(), exhausted),
        Err(UnifiedIssueError::InvalidContext)
    ));
    let mut weak = profile();
    weak.secret = "short".into();
    assert!(matches!(
        UnifiedAccessIssuer::new(&weak),
        Err(UnifiedIssueError::InvalidProfile)
    ));
}

#[test]
fn refresh_candidate_round_trips_without_a_card_or_tenant_claim() {
    let mut refresh_profile = profile();
    refresh_profile.secret = "another-refresh-secret-at-least-32-bytes".into();
    refresh_profile.kid = "unified-refresh-key".into();
    refresh_profile.audience = "astral-session".into();
    let candidate = UnifiedRefreshIssuer::new(&refresh_profile)
        .unwrap()
        .prepare(id(1), session(), id(10))
        .unwrap();
    let verified = UnifiedRefreshVerifier::new(&refresh_profile)
        .unwrap()
        .verify(&candidate.token)
        .unwrap();
    assert_eq!(verified.claims().user_id, id(1));
    assert_eq!(verified.claims().token_id, id(10));
    assert_eq!(verified.claims().session_epoch, session().epoch);
    let wire = serde_json::to_value(candidate.claims()).unwrap();
    assert!(wire.get("identityCardId").is_none());
    assert!(wire.get("userCardId").is_none());
    assert!(wire.get("userCardTenantId").is_none());
}

#[test]
fn same_issuance_facts_recreate_exact_token_candidates() {
    let access = UnifiedAccessIssuer::new(&profile()).unwrap();
    let mut refresh_profile = profile();
    refresh_profile.secret = "another-refresh-secret-at-least-32-bytes".into();
    refresh_profile.kid = "unified-refresh-key".into();
    refresh_profile.audience = "astral-session".into();
    let refresh = UnifiedRefreshIssuer::new(&refresh_profile).unwrap();
    let issued_at = 1_700_000_000;
    let a = access.prepare_at(identity(), session(), issued_at).unwrap();
    let b = access.prepare_at(identity(), session(), issued_at).unwrap();
    assert_eq!(a.token, b.token);
    assert_eq!(a.claims.iat, issued_at);
    let a = refresh
        .prepare_at(id(1), session(), id(10), issued_at)
        .unwrap();
    let b = refresh
        .prepare_at(id(1), session(), id(10), issued_at)
        .unwrap();
    assert_eq!(a.token, b.token);
    assert!(matches!(
        access.prepare_at(identity(), session(), 0),
        Err(UnifiedIssueError::InvalidTime)
    ));
    assert!(matches!(
        refresh.prepare_at(id(1), session(), id(10), 0),
        Err(UnifiedIssueError::InvalidTime)
    ));
}
