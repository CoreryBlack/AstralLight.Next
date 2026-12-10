use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn generation(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn capture() -> RefreshSessionCapture {
    let identity = CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    };
    RefreshSessionCapture {
        expected: ExpectedRefresh {
            user_id: id(1),
            session_id: id(5),
            family_id: id(7),
            token_id: id(8),
            session_version: generation(9),
            session_epoch: generation(10),
            expires_at: 50,
            token_digest: [11; 32],
        },
        session: Some(SessionCandidateRow {
            session_id: id(5),
            identity,
            family_id: id(7),
            credential_id: id(13),
            credential_generation: generation(1),
            version: generation(9),
            epoch: generation(10),
            state: CandidateLifecycle::Active,
            expires_at: 40,
        }),
        credential: Some(CredentialCandidateRow {
            credential_id: id(13),
            user_id: id(1),
            generation: generation(1),
        }),
        family: Some(FamilyCandidateRow {
            family_id: id(7),
            user_id: id(1),
            generation: generation(1),
            state: CandidateLifecycle::Active,
            expires_at: 30,
        }),
        refresh: Some(RefreshRow {
            token_id: id(8),
            session_id: id(5),
            family_id: id(7),
            generation: generation(1),
            state: CandidateLifecycle::Active,
            expires_at: 50,
            token_digest: [11; 32],
        }),
        coverage: CaptureCoverage::Unknown,
    }
}

#[test]
fn refresh_uses_database_card_selection_and_earliest_expiry() {
    let candidate = capture().candidate(10).unwrap();
    assert_eq!(candidate.identity.user_card_id, id(3));
    assert_eq!(candidate.identity.tenant_id, id(4));
    assert_eq!(candidate.refresh_token_id, id(8));
    assert_eq!(candidate.valid_until, 30);
    assert_eq!(candidate.coverage, CaptureCoverage::Unknown);
    assert!(matches!(
        capture().candidate(30),
        Err(SessionCandidateError::Inactive)
    ));
}

#[test]
fn refresh_requires_the_original_active_credential_generation() {
    let mut missing = capture();
    missing.credential = None;
    assert!(matches!(
        missing.candidate(10),
        Err(SessionCandidateError::Missing)
    ));
    let mut changed = capture();
    changed.credential.as_mut().unwrap().generation = generation(2);
    assert!(matches!(
        changed.candidate(10),
        Err(SessionCandidateError::Invalid)
    ));
}

#[test]
fn refresh_digest_revocation_and_session_epoch_are_checked() {
    let mut tampered = capture();
    tampered.refresh.as_mut().unwrap().token_digest[0] ^= 1;
    assert!(matches!(
        tampered.candidate(10),
        Err(SessionCandidateError::Invalid)
    ));
    let mut revoked = capture();
    revoked.refresh.as_mut().unwrap().state = CandidateLifecycle::Revoked;
    assert!(matches!(
        revoked.candidate(10),
        Err(SessionCandidateError::Inactive)
    ));
    let mut switched = capture();
    switched.session.as_mut().unwrap().epoch = generation(11);
    assert!(matches!(
        switched.candidate(10),
        Err(SessionCandidateError::Invalid)
    ));
}

#[test]
fn refresh_candidate_can_plan_a_switch_without_an_active_access_token() {
    let source = capture().candidate(10).unwrap();
    let target = super::super::tests::target_card();
    let switch = source
        .prepare_switch_candidate(&target, id(30), id(31), id(32), 10)
        .unwrap();
    assert_eq!(switch.previous_refresh_token_id, id(8));
    assert_eq!(switch.target_identity.user_card_id, id(20));
    assert_eq!(switch.next_session.generation, generation(10));
    assert_eq!(switch.next_session.epoch, generation(11));
    assert_eq!(switch.coverage, CaptureCoverage::Unknown);
}
