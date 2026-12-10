use super::*;
use policy_engine::unified_rules::CandidateSessionBinding;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn generation(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn capture() -> SessionCandidateCapture {
    let identity = CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    };
    let token = CandidateTokenSession {
        binding: CandidateSessionBinding {
            session_id: id(5),
            token_id: id(6),
            family_id: id(7),
            generation: generation(8),
            epoch: generation(9),
        },
        token_expires_at: 50,
        token_digest: [12; 32],
    };
    SessionCandidateCapture {
        identity,
        token,
        session: Some(SessionCandidateRow {
            session_id: id(5),
            identity,
            family_id: id(7),
            credential_id: id(13),
            credential_generation: generation(1),
            version: generation(8),
            epoch: generation(9),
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
        token_row: Some(TokenCandidateRow {
            token_id: id(6),
            session_id: id(5),
            family_id: id(7),
            generation: generation(1),
            state: CandidateLifecycle::Active,
            expires_at: 50,
            token_digest: [12; 32],
        }),
        coverage: CaptureCoverage::Unknown,
    }
}

#[test]
fn session_candidate_includes_earliest_expiry_and_never_proves_coverage() {
    let candidate = capture().dependency_candidate(10).unwrap();
    assert_eq!(candidate.coverage, CaptureCoverage::Unknown);
    assert_eq!(candidate.dependency.valid_until, 30);
    assert_eq!(candidate.dependency.token.token_expires_at, 50);
    assert!(matches!(
        capture().dependency_candidate(30),
        Err(SessionCandidateError::Inactive)
    ));
}

#[test]
fn wrong_card_token_expiry_or_session_epoch_is_rejected() {
    let mut wrong_card = capture();
    wrong_card.session.as_mut().unwrap().identity.user_card_id = id(99);
    assert!(matches!(
        wrong_card.dependency_candidate(10),
        Err(SessionCandidateError::Invalid)
    ));
    let mut wrong_expiry = capture();
    wrong_expiry.token_row.as_mut().unwrap().expires_at = 51;
    assert!(matches!(
        wrong_expiry.dependency_candidate(10),
        Err(SessionCandidateError::Invalid)
    ));
    let mut wrong_epoch = capture();
    wrong_epoch.session.as_mut().unwrap().epoch = generation(10);
    assert!(matches!(
        wrong_epoch.dependency_candidate(10),
        Err(SessionCandidateError::Invalid)
    ));
    let mut wrong_digest = capture();
    wrong_digest.token_row.as_mut().unwrap().token_digest[0] ^= 1;
    assert!(matches!(
        wrong_digest.dependency_candidate(10),
        Err(SessionCandidateError::Invalid)
    ));
}

#[test]
fn credential_must_match_the_session_generation() {
    let mut missing = capture();
    missing.credential = None;
    assert!(matches!(
        missing.dependency_candidate(10),
        Err(SessionCandidateError::Missing)
    ));
    let mut changed = capture();
    changed.credential.as_mut().unwrap().generation = generation(2);
    assert!(matches!(
        changed.dependency_candidate(10),
        Err(SessionCandidateError::Invalid)
    ));
}

#[test]
fn missing_or_revoked_family_cannot_form_a_dependency() {
    let mut missing = capture();
    missing.family = None;
    assert!(matches!(
        missing.dependency_candidate(10),
        Err(SessionCandidateError::Missing)
    ));
    let mut revoked = capture();
    revoked.family.as_mut().unwrap().state = CandidateLifecycle::Revoked;
    assert!(matches!(
        revoked.dependency_candidate(10),
        Err(SessionCandidateError::Inactive)
    ));
}

#[test]
fn source_hash_changes_even_if_session_version_does_not() {
    let mut candidate = capture();
    let before = candidate.dependency_candidate(10).unwrap().dependency;
    candidate.family.as_mut().unwrap().generation = generation(2);
    let changed = candidate.dependency_candidate(10).unwrap().dependency;
    assert_eq!(before.token, changed.token);
    assert_ne!(before.source_facts_hash, changed.source_facts_hash);
}

pub(super) fn target_card() -> crate::unified_candidate::CardCandidateCapture {
    use crate::unified_candidate::{
        CandidateSourceGenerations, CardCandidateCapture, SourceRulesCapture,
    };
    use astral_types::unified_authorization::{
        IdentityCardRecord, TenantRecord, UserCardRecord, UserCardState, UserRecord,
    };
    use std::collections::BTreeMap;

    let requested = CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(20),
        tenant_id: id(21),
    };
    CardCandidateCapture {
        observed_at: 10,
        requested,
        user: Some(UserRecord {
            user_id: id(1),
            state: astral_types::unified_authorization::LifecycleState::Active,
        }),
        identity_card: Some(IdentityCardRecord {
            identity_card_id: id(2),
            user_id: id(1),
            state: astral_types::unified_authorization::LifecycleState::Active,
            validity: None,
        }),
        user_card: Some(UserCardRecord {
            user_card_id: id(20),
            user_id: id(1),
            tenant_id: id(21),
            state: UserCardState::Active,
            validity: None,
        }),
        tenant: Some(TenantRecord {
            tenant_id: id(21),
            parent_tenant_id: None,
            state: astral_types::unified_authorization::LifecycleState::Active,
        }),
        bindings: vec![],
        rules: SourceRulesCapture {
            binding_confirmations: BTreeMap::new(),
            rule_sets: BTreeMap::new(),
        },
        registry: None,
        generations: CandidateSourceGenerations {
            identity: Some(generation(1)),
            binding_set: Some(generation(1)),
            registry: None,
            tenant_tree: None,
        },
        coverage: CaptureCoverage::Unknown,
    }
}

#[test]
fn switching_cards_preserves_user_and_advances_both_session_fences() {
    let source = refresh_switch_source();
    let target = target_card();
    let mut plan = source
        .prepare_switch_candidate(&target, id(30), id(31), id(32), 10)
        .unwrap();
    assert_eq!(plan.source_identity.user_id, plan.target_identity.user_id);
    assert_eq!(
        plan.source_identity.identity_card_id,
        plan.target_identity.identity_card_id
    );
    assert_eq!(plan.target_identity.user_card_id, id(20));
    assert_eq!(plan.next_session.generation, generation(9));
    assert_eq!(plan.next_session.epoch, generation(10));
    assert_eq!(plan.next_session.token_id, id(31));
    assert_eq!(plan.new_refresh_token_id, id(32));
    assert_eq!(plan.coverage, CaptureCoverage::Unknown);

    let mut changed = target_card();
    changed.generations.binding_set = Some(generation(2));
    let changed = source
        .prepare_switch_candidate(&changed, id(30), id(31), id(32), 10)
        .unwrap();
    assert_ne!(plan.switch_digest, changed.switch_digest);
    let mut changed_identity = target_card();
    changed_identity.generations.identity = Some(generation(2));
    let changed_identity = source
        .prepare_switch_candidate(&changed_identity, id(30), id(31), id(32), 10)
        .unwrap();
    assert_ne!(plan.switch_digest, changed_identity.switch_digest);
    plan.target_card_generation = generation(2);
    assert!(!plan.has_valid_integrity());
}

#[test]
fn switch_digest_uses_one_representation_for_unbounded_target_validity() {
    use astral_types::unified_authorization::ValidityWindow;

    let source = refresh_switch_source();
    let absent = target_card();
    let mut empty = target_card();
    empty.user_card.as_mut().unwrap().validity = Some(ValidityWindow {
        from: None,
        until: None,
    });
    let absent = source
        .prepare_switch_candidate(&absent, id(30), id(31), id(32), 10)
        .unwrap();
    let empty = source
        .prepare_switch_candidate(&empty, id(30), id(31), id(32), 10)
        .unwrap();
    assert_eq!(absent.target_card_validity, None);
    assert_eq!(empty.target_card_validity, None);
    assert_eq!(absent.switch_digest, empty.switch_digest);
}

#[test]
fn switch_digest_binds_source_expiry_and_target_identity_window() {
    use astral_types::unified_authorization::ValidityWindow;

    let source = refresh_switch_source();
    let target = target_card();
    let original = source
        .prepare_switch_candidate(&target, id(30), id(31), id(32), 10)
        .unwrap();
    let mut earlier_source = refresh_switch_source();
    earlier_source.valid_until -= 1;
    let earlier_source = earlier_source
        .prepare_switch_candidate(&target, id(30), id(31), id(32), 10)
        .unwrap();
    let mut expiring_identity = target_card();
    expiring_identity.identity_card.as_mut().unwrap().validity = Some(ValidityWindow {
        from: None,
        until: Some(20),
    });
    let expiring_identity = source
        .prepare_switch_candidate(&expiring_identity, id(30), id(31), id(32), 10)
        .unwrap();
    assert_ne!(original.switch_digest, earlier_source.switch_digest);
    assert_ne!(original.switch_digest, expiring_identity.switch_digest);
    let mut tampered = original;
    tampered.source_valid_until += 1;
    assert!(!tampered.has_valid_integrity());
}

#[test]
fn switching_rejects_other_users_reused_token_and_disabled_target() {
    let source = refresh_switch_source();
    let mut other_user = target_card();
    other_user.requested.user_id = id(90);
    assert!(matches!(
        source.prepare_switch_candidate(&other_user, id(30), id(31), id(32), 10),
        Err(SessionSwitchError::InvalidTarget)
    ));
    assert!(matches!(
        source.prepare_switch_candidate(
            &target_card(),
            id(30),
            id(31),
            source.refresh_token_id,
            10
        ),
        Err(SessionSwitchError::InvalidOperation)
    ));
    let mut disabled = target_card();
    disabled.user_card.as_mut().unwrap().state =
        astral_types::unified_authorization::UserCardState::Disabled;
    assert!(matches!(
        source.prepare_switch_candidate(&disabled, id(30), id(31), id(32), 10),
        Err(SessionSwitchError::InvalidTarget)
    ));
}

fn refresh_switch_source() -> RefreshSessionCandidate {
    RefreshSessionCandidate {
        identity: capture().identity,
        session_id: id(5),
        family_id: id(7),
        refresh_token_id: id(15),
        session_version: generation(8),
        session_epoch: generation(9),
        refresh_generation: generation(1),
        valid_until: 30,
        source_facts_hash: [3; 32],
        coverage: CaptureCoverage::Unknown,
    }
}
