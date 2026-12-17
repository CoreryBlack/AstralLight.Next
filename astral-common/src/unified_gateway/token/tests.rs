use super::*;
use jsonwebtoken::{encode, EncodingKey, Header};
use sha2::Digest;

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

fn claims() -> UnifiedAccessClaims {
    let now = jsonwebtoken::get_current_timestamp();
    UnifiedAccessClaims {
        claims_version: 1,
        issuer: "identity".into(),
        audience: "astral-api".into(),
        user_id: id(1),
        token_id: id(2),
        session_id: id(3),
        family_id: id(4),
        identity_card_id: id(5),
        user_card_id: id(6),
        user_card_tenant_id: id(7),
        session_version: NonZeroU64::new(8).unwrap(),
        session_epoch: NonZeroU64::new(9).unwrap(),
        token_use: "ACCESS".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now - 5,
        nbf: now - 5,
        exp: now + 60,
    }
}

fn signed<T: Serialize>(claims: &T, header: Header) -> String {
    encode(
        &header,
        claims,
        &EncodingKey::from_secret(profile().secret.as_bytes()),
    )
    .unwrap()
}

fn verify_unified_access_token(
    token: &str,
    profile: &JwtTokenProfile,
) -> Result<VerifiedUnifiedAccess, UnifiedTokenError> {
    UnifiedAccessVerifier::new(profile)?.verify(token)
}

fn header() -> Header {
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(UNIFIED_ACCESS_TYP.into());
    header.kid = Some(profile().kid);
    header
}

#[test]
fn verified_access_carries_separate_cards_and_all_session_fences() {
    let claims = claims();
    let token = signed(&claims, header());
    let verified = verify_unified_access_token(&token, &profile()).unwrap();
    assert_eq!(verified.claims(), &claims);
    assert_eq!(verified.candidate_identity().identity_card_id, id(5));
    assert_eq!(verified.candidate_identity().user_card_id, id(6));
    assert_eq!(verified.candidate_token_session().binding.session_id, id(3));
    assert_eq!(verified.candidate_token_session().binding.family_id, id(4));
    assert_eq!(verified.candidate_token_session().binding.epoch.get(), 9);
    assert_eq!(
        verified.candidate_token_session().token_expires_at,
        claims.exp as i64
    );
}

#[test]
fn rejects_legacy_refresh_and_unknown_claims() {
    let mut old_header = header();
    old_header.typ = Some("astral-access+jwt".into());
    assert!(matches!(
        verify_unified_access_token(&signed(&claims(), old_header), &profile()),
        Err(UnifiedTokenError::InvalidHeader)
    ));
    let mut refresh = claims();
    refresh.token_use = "REFRESH".into();
    assert!(matches!(
        verify_unified_access_token(&signed(&refresh, header()), &profile()),
        Err(UnifiedTokenError::InvalidClaims)
    ));
    let mut extra = serde_json::to_value(claims()).unwrap();
    extra["roles"] = serde_json::json!(["admin"]);
    assert!(matches!(
        verify_unified_access_token(&signed(&extra, header()), &profile()),
        Err(UnifiedTokenError::InvalidToken)
    ));
}

#[test]
fn rejects_wrong_keys_issuer_purpose_and_untrusted_header_extensions() {
    let token = signed(&claims(), header());
    let mut wrong_key = profile();
    wrong_key.secret = "another-test-secret-at-least-32-bytes".into();
    assert!(matches!(
        verify_unified_access_token(&token, &wrong_key),
        Err(UnifiedTokenError::InvalidToken)
    ));
    let mut wrong_issuer = claims();
    wrong_issuer.issuer = "other".into();
    assert!(matches!(
        verify_unified_access_token(&signed(&wrong_issuer, header()), &profile()),
        Err(UnifiedTokenError::InvalidToken)
    ));
    let mut extension = header();
    extension.crit = Some(vec!["unknown".into()]);
    assert!(matches!(
        verify_unified_access_token(&signed(&claims(), extension), &profile()),
        Err(UnifiedTokenError::InvalidHeader)
    ));
}

#[test]
fn rejects_zero_cards_and_excessive_or_future_lifetimes() {
    let mut zero = claims();
    zero.user_card_id = id(0);
    assert!(matches!(
        verify_unified_access_token(&signed(&zero, header()), &profile()),
        Err(UnifiedTokenError::InvalidClaims)
    ));
    let mut long = claims();
    long.exp = long.iat + 901;
    assert!(matches!(
        verify_unified_access_token(&signed(&long, header()), &profile()),
        Err(UnifiedTokenError::InvalidClaims)
    ));
    let mut future = claims();
    future.iat = jsonwebtoken::get_current_timestamp() + 60;
    assert!(matches!(
        verify_unified_access_token(&signed(&future, header()), &profile()),
        Err(UnifiedTokenError::InvalidClaims)
    ));
}

#[test]
fn refresh_is_separate_from_access_and_carries_no_card_context() {
    let mut refresh_profile = profile();
    refresh_profile.secret = "another-refresh-secret-at-least-32-bytes".into();
    refresh_profile.kid = "unified-refresh-key".into();
    refresh_profile.audience = "astral-session".into();
    let now = jsonwebtoken::get_current_timestamp();
    let claims = UnifiedRefreshClaims {
        claims_version: 1,
        issuer: refresh_profile.issuer.clone(),
        audience: refresh_profile.audience.clone(),
        user_id: id(1),
        token_id: id(2),
        session_id: id(3),
        family_id: id(4),
        session_version: NonZeroU64::new(8).unwrap(),
        session_epoch: NonZeroU64::new(9).unwrap(),
        token_use: "REFRESH".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now - 5,
        nbf: now - 5,
        exp: now + 60,
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(UNIFIED_REFRESH_TYP.into());
    header.kid = Some(refresh_profile.kid.clone());
    let sign = |claims: &serde_json::Value| {
        encode(
            &header,
            claims,
            &EncodingKey::from_secret(refresh_profile.secret.as_bytes()),
        )
        .unwrap()
    };
    let wire = serde_json::to_value(&claims).unwrap();
    let token = sign(&wire);
    let verifier = UnifiedRefreshVerifier::new(&refresh_profile).unwrap();
    let verified = verifier.verify(&token).unwrap();
    assert_eq!(verified.claims().user_id, id(1));
    assert_eq!(verified.claims().session_id, id(3));
    let expected_digest: [u8; 32] = sha2::Sha256::digest(token.as_bytes()).into();
    assert_eq!(*verified.token_digest(), expected_digest);
    assert!(matches!(
        UnifiedAccessVerifier::new(&refresh_profile)
            .unwrap()
            .verify(&token),
        Err(UnifiedTokenError::InvalidHeader)
    ));
    let mut injected = wire;
    injected["userCardId"] = serde_json::json!(id(6));
    assert!(matches!(
        verifier.verify(&sign(&injected)),
        Err(UnifiedTokenError::InvalidToken)
    ));
}

#[test]
fn historical_refresh_verification_never_enables_current_access() {
    let mut refresh_profile = profile();
    refresh_profile.kid = "historical-refresh".into();
    refresh_profile.audience = "astral-session".into();
    let now = jsonwebtoken::get_current_timestamp();
    let claims = UnifiedRefreshClaims {
        claims_version: 1,
        issuer: refresh_profile.issuer.clone(),
        audience: refresh_profile.audience.clone(),
        user_id: id(1),
        token_id: id(2),
        session_id: id(3),
        family_id: id(4),
        session_version: NonZeroU64::new(8).unwrap(),
        session_epoch: NonZeroU64::new(9).unwrap(),
        token_use: "REFRESH".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now - 100,
        nbf: now - 90,
        exp: now - 10,
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(UNIFIED_REFRESH_TYP.into());
    header.kid = Some(refresh_profile.kid.clone());
    let token = encode(
        &header,
        &claims,
        &EncodingKey::from_secret(refresh_profile.secret.as_bytes()),
    )
    .unwrap();
    let verifier = UnifiedRefreshVerifier::new(&refresh_profile).unwrap();
    assert!(verifier.verify(&token).is_err());
    let historical = verifier.verify_historical(&token, claims.nbf).unwrap();
    // The historical check may never alter the verifier's current-time policy.
    assert!(verifier.verify(&token).is_err());
    assert_eq!(historical.claims().token_id, claims.token_id);
    assert_eq!(
        *historical.token_digest(),
        <[u8; 32]>::from(sha2::Sha256::digest(token.as_bytes()))
    );
    assert!(verifier.verify_historical(&token, claims.nbf - 1).is_err());
    assert!(verifier.verify_historical(&token, claims.exp).is_err());
    assert!(verifier.verify_historical(&token, now + 60).is_err());
    let forged = encode(
        &header,
        &claims,
        &EncodingKey::from_secret(b"a-different-secret-with-32-bytes!!"),
    )
    .unwrap();
    assert!(verifier.verify_historical(&forged, claims.nbf).is_err());
    assert!(verifier.verify(&token).is_err());
}
