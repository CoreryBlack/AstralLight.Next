use super::*;
use astral_db::unified_session_candidate::lock_credential_family_inventory;
use astral_types::unified_authorization::{SessionFenceKind as PlanKind, SessionFenceMaterial};
use std::num::NonZeroU64;

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn credential_plan_must_match_all_locked_source_families() {
    let f = fixture().await;
    let first = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let second = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let verifier = UnifiedAccessVerifier::new(&f.access_profile).unwrap();
    let first = verifier
        .verify(first.access_token())
        .unwrap()
        .candidate_token_session()
        .binding;
    let second = verifier
        .verify(second.access_token())
        .unwrap()
        .candidate_token_session()
        .binding;
    let authority = test_authority();
    let one = NonZeroU64::new(1).unwrap();
    let two = NonZeroU64::new(2).unwrap();
    let mut tx = f.pool.begin().await.unwrap();
    let inventory = lock_credential_family_inventory(
        &mut tx,
        &authority,
        f.identity.user_id,
        f.credential,
        one,
    )
    .await
    .unwrap();
    let mut expected = vec![first.family_id, second.family_id];
    expected.sort_unstable();
    assert_eq!(inventory.families(), expected);
    let make_plan = |families| {
        SessionFenceMaterial::prepare(
            id(),
            authority.fingerprint(),
            PlanKind::CredentialRevoke,
            f.identity.user_id,
            f.identity.identity_card_id,
            first.session_id,
            first.family_id,
            f.identity.user_card_id,
            f.identity.tenant_id,
            f.identity.user_card_id,
            f.identity.tenant_id,
            first.generation,
            first.generation,
            first.epoch,
            first.epoch,
            Some(f.credential),
            Some(one),
            Some(two),
            families,
        )
        .unwrap()
    };
    assert!(inventory.matches_plan(&make_plan(expected)));
    assert!(!inventory.matches_plan(&make_plan(vec![first.family_id])));
    tx.rollback().await.unwrap();
}
