//! Isolated writer checks for the four identity content families.
use super::*;
use astral_db::unified_content_mirror::{
    capture_identity_content_in_transaction, ContentFamily, ContentMirrorLimits,
    IdentityContentCaptureError,
};

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL schema"]
async fn captures_exact_card_content_and_rejects_a_truncated_capture() {
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 32 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let first = capture_identity_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(first.families().len(), 4);
    assert_eq!(first.writer_fingerprint(), &owner.fingerprint());
    let before = first
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::UserCards)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.identity.user_card_id.as_bytes())
        .unwrap()
        .value
        .clone();
    sqlx::query("UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let second = capture_identity_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let after = &second
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::UserCards)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.identity.user_card_id.as_bytes())
        .unwrap()
        .value;
    assert_ne!(&before, after);
    let tiny = ContentMirrorLimits::new(1, 1024, Duration::from_secs(60)).unwrap();
    assert!(matches!(
        capture_identity_content_in_transaction(&mut tx, &owner, tiny, CAPTURE_DEADLINE).await,
        Err(IdentityContentCaptureError::Capacity)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires run-owned schema with SDK mapping and SDK history migrations"]
async fn sdk_mapping_capture_covers_sources_signed_changes_and_history() {
    use astral_db::unified_content_mirror::{
        capture_sdk_mapping_content_in_transaction, SdkMappingContentCaptureError,
    };
    use sha2::{Digest, Sha256};

    let pool = isolated_pool().await;
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 32 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let app = format!("test-{}", uuid::Uuid::new_v4().simple());
    let operation = id();
    let subject_operation = id();
    let tenant_operation = id();
    let tenant = id();
    let user = id();
    let identity = id();
    let record = b"sdk-mapping-fixture";
    let record_digest: [u8; 32] = Sha256::digest(record).into();
    let history_key: [u8; 32] = Sha256::digest(operation.as_bytes()).into();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_application (app_id,registration_digest,generation,mapping_state,valid_until,operation_id) VALUES (?,?,1,'ACTIVE',200,?)")
        .bind(app.as_bytes()).bind([1u8; 32].as_slice()).bind(operation.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_subject (app_id,scope_tenant_id,issuer,subject,user_id,identity_card_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,?,?,?,1,'ACTIVE',200,?)")
        .bind(app.as_bytes()).bind(tenant.as_bytes().as_slice()).bind(b"issuer".as_slice()).bind(b"subject".as_slice())
        .bind(user.as_bytes().as_slice()).bind(identity.as_bytes().as_slice()).bind(subject_operation.as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_tenant (app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id) VALUES (?,?,?,1,'ACTIVE',200,?)")
        .bind(app.as_bytes()).bind(b"external".as_slice()).bind(tenant.as_bytes().as_slice())
        .bind(tenant_operation.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_change (operation_id,app_id,kind,record_bytes,record_digest,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,scope_id,database_fingerprint,scope_digest,request_digest,decisions_digest,issued_at,valid_until,recorded_at,signature) VALUES (?,?,'APPLICATION',?,?,?,?,?,?,?,?,?,?,?,?,100,200,150,?)")
        .bind(operation.as_bytes().as_slice()).bind(app.as_bytes()).bind(record.as_slice()).bind(record_digest.as_slice())
        .bind(user.as_bytes().as_slice()).bind(identity.as_bytes().as_slice()).bind(id().as_bytes().as_slice())
        .bind(tenant.as_bytes().as_slice()).bind(tenant.as_bytes().as_slice()).bind(id().as_bytes().as_slice())
        .bind(owner.fingerprint().as_slice()).bind([2u8; 32].as_slice()).bind([3u8; 32].as_slice())
        .bind([4u8; 32].as_slice()).bind([5u8; 64].as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_mapping_history (key_digest,generation,operation_id,record_digest,scope_bytes) VALUES (?,1,?,?,?)")
        .bind(history_key.as_slice()).bind(operation.as_bytes().as_slice()).bind(record_digest.as_slice())
        .bind(b"fixture-scope".as_slice()).execute(&mut *tx).await.unwrap();
    let first =
        capture_sdk_mapping_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
            .await
            .unwrap();
    for family in [
        ContentFamily::SdkMappingApplications,
        ContentFamily::SdkMappingSubjects,
        ContentFamily::SdkMappingTenants,
        ContentFamily::SdkMappingChanges,
        ContentFamily::SdkMappingHistory,
    ] {
        assert!(!first
            .families()
            .iter()
            .find(|(candidate, _)| *candidate == family)
            .unwrap()
            .1
            .is_empty());
    }
    let before = first
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::SdkMappingTenants)
        .unwrap()
        .1
        .iter()
        .map(|row| (row.key.clone(), row.value.clone()))
        .collect::<Vec<_>>();
    sqlx::query(
        "UPDATE unified_auth_sdk_mapping_tenant SET mapping_state='REVOKED' WHERE app_id=?",
    )
    .bind(app.as_bytes())
    .execute(&mut *tx)
    .await
    .unwrap();
    let second =
        capture_sdk_mapping_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let after = second
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::SdkMappingTenants)
        .unwrap()
        .1
        .iter()
        .map(|row| (row.key.clone(), row.value.clone()))
        .collect::<Vec<_>>();
    assert_ne!(before, after);
    let tiny = ContentMirrorLimits::new(1, 1024, Duration::from_secs(60)).unwrap();
    assert!(matches!(
        capture_sdk_mapping_content_in_transaction(&mut tx, &owner, tiny, CAPTURE_DEADLINE).await,
        Err(SdkMappingContentCaptureError::Capacity)
    ));
    sqlx::query("UPDATE unified_auth_sdk_mapping_change SET record_digest=? WHERE operation_id=?")
        .bind([9u8; 32].as_slice())
        .bind(operation.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(matches!(
        capture_sdk_mapping_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE).await,
        Err(SdkMappingContentCaptureError::Unknown)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL schema"]
async fn captures_rule_version_content_and_rejects_hash_tampering() {
    use astral_db::unified_content_mirror::{
        capture_rule_content_in_transaction, RuleContentCaptureError,
    };
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 128 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let before = capture_rule_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(before.families().len(), 2);
    assert_eq!(before.writer_fingerprint(), &owner.fingerprint());
    let first = before
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::RuleSets)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.rule_set.as_bytes())
        .unwrap()
        .value
        .clone();
    let version = before
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::RuleSetVersions)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.starts_with(f.rule_set.as_bytes()))
        .expect("version row");
    assert!(!version.value.is_empty());
    sqlx::query("UPDATE unified_auth_rule_set SET generation=generation+1 WHERE rule_set_id=?")
        .bind(f.rule_set.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let after = capture_rule_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let changed = &after
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::RuleSets)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.rule_set.as_bytes())
        .unwrap()
        .value;
    assert_ne!(&first, changed);
    sqlx::query("UPDATE unified_auth_rule_set_version SET hash_bytes=? WHERE rule_set_id=?")
        .bind([77_u8; 32].as_slice())
        .bind(f.rule_set.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(matches!(
        capture_rule_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE).await,
        Err(RuleContentCaptureError::Unknown)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL schema"]
async fn captures_binding_and_confirmation_revocation_history() {
    use astral_db::unified_content_mirror::{
        capture_binding_content_in_transaction, BindingContentCaptureError,
    };
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let confirmation: Vec<u8> = sqlx::query_scalar(
        "SELECT confirmation_id FROM unified_auth_binding_confirmation WHERE binding_id=?",
    )
    .bind(f.binding.as_bytes().as_slice())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let before = capture_binding_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(before.families().len(), 3);
    let old_binding = before
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::Bindings)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.binding.as_bytes())
        .unwrap()
        .value
        .clone();
    let old_confirmation = before
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::BindingConfirmations)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key == confirmation)
        .unwrap()
        .value
        .clone();
    sqlx::query("UPDATE unified_auth_card_rule_set_binding SET removed_at=200,removed_by=? WHERE binding_id=?")
        .bind(f.confirmer.as_bytes().as_slice()).bind(f.binding.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE unified_auth_binding_confirmation SET revoked_at=200,revoked_by=? WHERE confirmation_id=?")
        .bind(f.confirmer.as_bytes().as_slice()).bind(&confirmation).execute(&mut *tx).await.unwrap();
    let after = capture_binding_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let new_binding = &after
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::Bindings)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.binding.as_bytes())
        .unwrap()
        .value;
    let new_confirmation = &after
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::BindingConfirmations)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key == confirmation)
        .unwrap()
        .value;
    assert_ne!(&old_binding, new_binding);
    assert_ne!(&old_confirmation, new_confirmation);
    sqlx::query(
        "UPDATE unified_auth_binding_confirmation SET confirmed_at_bytes=? WHERE confirmation_id=?",
    )
    .bind(b"01".as_slice())
    .bind(&confirmation)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(matches!(
        capture_binding_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE).await,
        Err(BindingContentCaptureError::Unknown)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL schema"]
async fn captures_registry_head_and_refuses_resource_without_actions() {
    use astral_db::unified_content_mirror::{
        capture_registry_content_in_transaction, RegistryContentCaptureError,
    };
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let first = capture_registry_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(first.families().len(), 4);
    let before_head = first
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::RegistryHead)
        .unwrap()
        .1[0]
        .value
        .clone();
    let before_resource = first
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::Resources)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.resource.as_bytes())
        .unwrap()
        .value
        .clone();
    sqlx::query(
        "UPDATE unified_auth_registry_head SET generation=generation+1 WHERE singleton_id=1",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_resource SET registration_state='RETIRE_REQUESTED' WHERE resource_type=?")
        .bind(&f.resource).execute(&mut *tx).await.unwrap();
    let second = capture_registry_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let after_head = &second
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::RegistryHead)
        .unwrap()
        .1[0]
        .value;
    let after_resource = &second
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::Resources)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.resource.as_bytes())
        .unwrap()
        .value;
    assert_ne!(&before_head, after_head);
    assert_ne!(&before_resource, after_resource);
    sqlx::query("DELETE FROM unified_auth_resource_action WHERE resource_type=?")
        .bind(&f.resource)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(matches!(
        capture_registry_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE).await,
        Err(RegistryContentCaptureError::Unknown)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL schema"]
async fn captures_session_lifecycle_without_retaining_token_digest() {
    use astral_db::unified_content_mirror::capture_session_content_in_transaction;
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let first = capture_session_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(first.families().len(), 5);
    let session_id = f.gateway.context().session_id;
    let before = first
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::Sessions)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == session_id.as_bytes())
        .unwrap()
        .value
        .clone();
    let token_before = first
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::AccessTokenStates)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.token_id.as_bytes())
        .unwrap()
        .value
        .clone();
    sqlx::query(
        "UPDATE unified_auth_session SET session_version=session_version+1 WHERE session_id=?",
    )
    .bind(session_id.as_bytes().as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_access_token SET token_digest=? WHERE token_id=?")
        .bind([77_u8; 32].as_slice())
        .bind(f.token_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let second = capture_session_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let after = &second
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::Sessions)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == session_id.as_bytes())
        .unwrap()
        .value;
    let token_after = &second
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::AccessTokenStates)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == f.token_id.as_bytes())
        .unwrap()
        .value;
    assert_ne!(&before, after);
    assert_ne!(&token_before, token_after);
    assert!(!token_after.windows(32).any(|window| window == [77_u8; 32]));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL schema"]
async fn captures_publication_genesis_and_rejects_invalid_anchor_material() {
    use astral_db::unified_content_mirror::{
        capture_publication_content_in_transaction, PublicationContentCaptureError,
    };
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let anchor = f.anchors.first().unwrap();
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let before =
        capture_publication_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert_eq!(before.families().len(), 4);
    let original = before
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::PublicationAnchors)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == anchor.bootstrap_id().as_bytes())
        .unwrap()
        .value
        .clone();
    sqlx::query(
        "UPDATE unified_auth_publication_bootstrap SET evidence_reference=? WHERE bootstrap_id=?",
    )
    .bind(b"changed-test-reference".as_slice())
    .bind(anchor.bootstrap_id().as_bytes().as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    let after =
        capture_publication_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let changed = &after
        .families()
        .iter()
        .find(|(family, _)| *family == ContentFamily::PublicationAnchors)
        .unwrap()
        .1
        .iter()
        .find(|row| row.key.as_slice() == anchor.bootstrap_id().as_bytes())
        .unwrap()
        .value;
    assert_ne!(&original, changed);
    sqlx::query(
        "UPDATE unified_auth_publication_bootstrap SET approval_digest=? WHERE bootstrap_id=?",
    )
    .bind([0_u8; 32].as_slice())
    .bind(anchor.bootstrap_id().as_bytes().as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(matches!(
        capture_publication_content_in_transaction(&mut tx, &owner, limits, CAPTURE_DEADLINE).await,
        Err(PublicationContentCaptureError::Unknown)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL schema"]
async fn composes_same_writer_families_in_one_read_only_snapshot() {
    use astral_db::unified_content_mirror::{
        capture_content_snapshot, ContentMirror, FullContentCaptureError,
    };
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let first = capture_content_snapshot(&pool, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(first.writer_fingerprint(), &owner.fingerprint());
    assert!(first.observed_at() > 0);
    assert!(first
        .image()
        .unwrap()
        .get(ContentFamily::UserCards, f.identity.user_card_id.as_bytes())
        .is_some());
    assert!(first
        .image()
        .unwrap()
        .get(ContentFamily::RuleSets, f.rule_set.as_bytes())
        .is_some());
    let mirror = ContentMirror::new();
    let local = mirror
        .publish(&mirror.observe(), first.into_image().unwrap())
        .unwrap();
    let second = capture_content_snapshot(&pool, &owner, limits, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(local
        .image()
        .unwrap()
        .exactly_matches(second.image().unwrap()));
    let tiny = ContentMirrorLimits::new(1, 1024, Duration::from_secs(60)).unwrap();
    assert!(matches!(
        capture_content_snapshot(&pool, &owner, tiny, CAPTURE_DEADLINE).await,
        Err(FullContentCaptureError::Capacity)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, fresh run-owned MySQL schema"]
async fn complete_content_snapshot_checks_each_independently_pinned_publication() {
    use astral_db::{
        unified_content_mirror::{
            capture_content_snapshot_with_publications, ContentPublicationBudget,
            FullContentCaptureError,
        },
        unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    };
    use ed25519_dalek::SigningKey;
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let owner = authority();
    let limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let verifier = UnifiedGovernanceAdmissionVerifier::new(
        owner.clone(),
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let budget = ContentPublicationBudget::new(8, 32, 32, 16, 64, 1024 * 1024).unwrap();
    let observed = capture_content_snapshot_with_publications(
        &pool,
        &owner,
        limits,
        CAPTURE_DEADLINE,
        &f.anchors,
        &verifier,
        budget,
    )
    .await
    .unwrap();
    assert_eq!(observed.checked_scopes(), f.anchors.len());
    assert_eq!(observed.governance_key(), &verifier.pinned_key());
    assert!(observed
        .snapshot()
        .image()
        .unwrap()
        .get(ContentFamily::UserCards, f.identity.user_card_id.as_bytes())
        .is_some());
    assert!(matches!(
        capture_content_snapshot_with_publications(
            &pool,
            &owner,
            limits,
            CAPTURE_DEADLINE,
            &[],
            &verifier,
            budget
        )
        .await,
        Err(FullContentCaptureError::Unknown)
    ));
    let anchor = &f.anchors[0];
    let mut altered = f.anchors.clone();
    altered[0] = PublicationBootstrapAnchor::prepare(
        anchor.scope(),
        anchor.bootstrap_id(),
        anchor.boundary().artifact_hash,
        [88; 32],
        anchor.evidence_reference().to_vec(),
        anchor.created_at(),
    )
    .unwrap();
    assert!(matches!(
        capture_content_snapshot_with_publications(
            &pool,
            &owner,
            limits,
            CAPTURE_DEADLINE,
            &altered,
            &verifier,
            budget
        )
        .await,
        Err(FullContentCaptureError::Unknown)
    ));
    // A valid old publication chain must not cover a changed current source,
    // even if an unauthorized writer forgot to advance its generation.
    sqlx::query("UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        capture_content_snapshot_with_publications(
            &pool,
            &owner,
            limits,
            CAPTURE_DEADLINE,
            &f.anchors,
            &verifier,
            budget
        )
        .await,
        Err(FullContentCaptureError::Unknown)
    ));
    sqlx::query("UPDATE unified_auth_user_card SET card_state='ACTIVE' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    // A newly created card without its own publication head is not covered by
    // an otherwise complete set of independently pinned historical heads.
    let extra_card = id();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(extra_card.as_bytes().as_slice()).bind(f.identity.user_id.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
    assert!(matches!(
        capture_content_snapshot_with_publications(
            &pool,
            &owner,
            limits,
            CAPTURE_DEADLINE,
            &f.anchors,
            &verifier,
            budget
        )
        .await,
        Err(FullContentCaptureError::Unknown)
    ));
    sqlx::query("DELETE FROM unified_auth_user_card WHERE user_card_id=?")
        .bind(extra_card.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
}
