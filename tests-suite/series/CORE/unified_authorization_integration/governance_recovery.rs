//! Recovery observation checks in an explicitly migrated disposable schema.

use std::sync::Arc;

use super::*;
use astral_db::{
    unified_content_mirror::{
        capture_content_snapshot_with_publications, ContentMirror, ContentMirrorLimits,
        ContentPublicationBudget,
    },
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{
        lock_active_fence_snapshot, lock_preparing_fence_snapshot, GovernanceFenceVerifier,
    },
};
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
};
use astral_trustgraph::service::unified_governance_fence_node::{
    GovernanceFenceNode, GovernanceFenceNodeConfig,
};
use astral_types::unified_authorization::{FenceMember, FenceMembership};
use ed25519_dalek::SigningKey;
use policy_engine::unified_request_fence::{LocalFenceError, LocalFenceScope, LocalRequestFence};

#[tokio::test]
#[ignore = "requires fresh run-owned MySQL schema with governance fence migration"]
async fn recovery_content_match_stays_isolated_and_detects_changed_boundaries() {
    let pool = isolated_pool().await;
    let f = fixture_with_rule(&pool, false, "ALLOW", "binding".into(), "create").await;
    let owner = authority();
    let member = FenceMember::new(
        id(),
        SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let incarnation = id();
    let membership =
        FenceMembership::prepare(id(), owner.fingerprint(), NonZeroU64::MIN, [member]).unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(owner.fingerprint().as_slice())
        .bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,1,1,'RECOVERING',NULL)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
        .bind(member.verification_key().as_slice()).bind(incarnation.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let registry = capture_card_candidates(
        &pool,
        f.identity,
        100,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = registry.registry.as_ref().unwrap();
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(32, 32).unwrap());
    let verifier =
        Arc::new(GovernanceFenceVerifier::new(owner.fingerprint(), membership.clone()).unwrap());
    let service = UnifiedBootstrapSelfAuthority::new(
        pool.clone(),
        UnifiedBootstrapAuthorityConfig {
            database: owner.clone(),
            gateway_secret: vec![42; 32],
            signing_seed: [43; 32],
            route: UnifiedBootstrapSelfRoute::new(
                "trustgraph".into(),
                "/main/api/v1/test".into(),
                "binding".into(),
                "create".into(),
            )
            .unwrap(),
            registry_generation: registry.generation(),
            registry_hash: *registry.content_hash(),
            anchors: f.anchors.clone(),
            limits: limits(),
            max_gateway_skew_ms: 60_000,
        },
    )
    .unwrap()
    .with_local_request_fence(Arc::clone(&fence))
    .with_governance_fence_verifier(Arc::clone(&verifier))
    .unwrap();
    let governance = UnifiedGovernanceAdmissionVerifier::new(
        owner.clone(),
        SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let content_limits =
        ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
    let publication_budget = ContentPublicationBudget::new(8, 32, 32, 16, 64, 1024 * 1024).unwrap();
    let seed = capture_content_snapshot_with_publications(
        &pool,
        &owner,
        content_limits,
        CAPTURE_DEADLINE,
        &f.anchors,
        &governance,
        publication_budget,
    )
    .await
    .unwrap();
    let mirror = Arc::new(ContentMirror::new());
    mirror
        .publish(
            &mirror.observe(),
            seed.into_snapshot().into_image().unwrap(),
        )
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let first = lock_preparing_fence_snapshot(
        &mut tx,
        &owner,
        &membership,
        &verifier,
        &governance,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    // A recovery boundary must never refer to a detached or absent mirror.
    assert!(service
        .begin_fenced_content_recovery(&first, member.node_id(), incarnation, CAPTURE_DEADLINE)
        .is_err());
    let service = service
        .with_candidate_content_mirror(Arc::clone(&mirror))
        .unwrap();
    assert!(service
        .begin_fenced_content_recovery(&first, member.node_id(), id(), CAPTURE_DEADLINE)
        .is_err());
    let boundary = service
        .begin_fenced_content_recovery(&first, member.node_id(), incarnation, CAPTURE_DEADLINE)
        .unwrap();
    drop(first);
    tx.rollback().await.unwrap();
    let comparison = service
        .compare_fenced_recovery_content(boundary, &mirror, content_limits, publication_budget)
        .await
        .unwrap();
    let detached = ContentMirror::new();
    let mut tx = pool.begin().await.unwrap();
    assert!(service
        .lock_unchanged_fenced_recovery(&mut tx, &detached, &comparison)
        .await
        .is_err());
    tx.rollback().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    let locked = service
        .lock_unchanged_fenced_recovery(&mut tx, &mirror, &comparison)
        .await
        .unwrap();
    assert!(locked.is_current());
    assert!(locked
        .install_candidate_service_lease(Duration::ZERO)
        .is_err());
    locked
        .install_candidate_service_lease(Duration::from_secs(5))
        .unwrap();
    // Candidate lease installation must not itself grant service admission.
    assert!(fence.is_isolated().unwrap());
    assert!(matches!(
        fence.observe(&[LocalFenceScope::Tenant {
            tenant: f.identity.tenant_id
        }]),
        Err(LocalFenceError::Blocked)
    ));
    drop(locked);
    tx.rollback().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE unified_auth_gf_cluster SET revision=revision+1 WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(service
        .lock_unchanged_fenced_recovery(&mut tx, &mirror, &comparison)
        .await
        .is_err());
    tx.rollback().await.unwrap();
    fence.isolate().unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(service
        .lock_unchanged_fenced_recovery(&mut tx, &mirror, &comparison)
        .await
        .is_err());
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    let active = lock_active_fence_snapshot(
        &mut tx,
        &owner,
        &membership,
        &verifier,
        &governance,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    // An isolated node must not sign an empty durable recovery set while it
    // still holds an unrelated local operation whose outcome is unverified.
    let extra_fence = Arc::new(LocalRequestFence::new_with_required_service_lease(32, 32).unwrap());
    let extra_batch = astral_types::unified_authorization::GovernanceBatch::prepare(
        id(),
        vec![crate::synthetic_governance_change(f.identity, id(), 1)],
    )
    .unwrap();
    let extra_plan =
        policy_engine::unified_request_fence::LocalGovernanceFencePlan::from_batch(&extra_batch)
            .unwrap();
    extra_fence
        .restore_plans_while_isolated(&[extra_plan])
        .unwrap();
    let extra_node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database: owner.clone(),
        membership: membership.clone(),
        node: member.node_id(),
        incarnation,
        generation: NonZeroU64::MIN,
        signing_seed: [11; 32],
        governance_key: governance.pinned_key(),
        fence: extra_fence,
    })
    .unwrap();
    assert!(extra_node
        .observe_recovered_fences(&active, id(), CAPTURE_DEADLINE)
        .is_err());
    let boundary = service
        .begin_active_fenced_content_recovery(
            &active,
            member.node_id(),
            incarnation,
            CAPTURE_DEADLINE,
        )
        .unwrap();
    let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database: owner.clone(),
        membership: membership.clone(),
        node: member.node_id(),
        incarnation,
        generation: NonZeroU64::MIN,
        signing_seed: [11; 32],
        governance_key: governance.pinned_key(),
        fence: Arc::clone(&fence),
    })
    .unwrap();
    let operation = id();
    let observed = node
        .observe_recovered_fences(&active, operation, CAPTURE_DEADLINE)
        .unwrap();
    assert_eq!(observed.signed_set().material.claim_count, 0);
    drop(active);
    tx.rollback().await.unwrap();
    assert!(node
        .reconcile_recovered_fences(&observed, CAPTURE_DEADLINE)
        .await
        .is_err());
    node.persist_recovered_fences(&observed, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(service
        .load_active_recovery_content(&boundary, &detached, content_limits, publication_budget)
        .await
        .is_err());
    let loaded = service
        .load_active_recovery_content(&boundary, &mirror, content_limits, publication_budget)
        .await
        .unwrap();
    assert!(loaded.image().is_some());
    let mut candidate = capture_card_candidates(
        &pool,
        f.identity,
        100,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let image = loaded.image().unwrap();
    astral_db::unified_content_mirror::compare_policy_identity(image, &candidate).unwrap();
    let original_state = candidate.user_card.as_ref().unwrap().state;
    candidate.user_card.as_mut().unwrap().state =
        astral_types::unified_authorization::UserCardState::Revoked;
    assert!(astral_db::unified_content_mirror::compare_policy_identity(image, &candidate).is_err());
    candidate.user_card.as_mut().unwrap().state = original_state;
    candidate.generations.identity =
        NonZeroU64::new(candidate.generations.identity.unwrap().get() + 1);
    assert!(astral_db::unified_content_mirror::compare_policy_identity(image, &candidate).is_err());
    let mut policy = capture_card_candidates(
        &pool,
        f.identity,
        100,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let deadline = std::time::Instant::now() + CAPTURE_DEADLINE;
    astral_db::unified_content_mirror::compare_policy_registry(
        image,
        &policy,
        &f.resource,
        "create",
    )
    .unwrap();
    let tree_generation = policy.generations.tenant_tree;
    policy.generations.tenant_tree = NonZeroU64::new(tree_generation.unwrap().get() + 1);
    assert!(astral_db::unified_content_mirror::compare_policy_registry(
        image,
        &policy,
        &f.resource,
        "create"
    )
    .is_err());
    policy.generations.tenant_tree = tree_generation;
    astral_db::unified_content_mirror::compare_policy_rules(image, &policy, deadline).unwrap();
    policy.bindings.clear();
    assert!(
        astral_db::unified_content_mirror::compare_policy_rules(image, &policy, deadline).is_err()
    );
    let mut policy = capture_card_candidates(
        &pool,
        f.identity,
        100,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let rule = policy.rules.rule_sets.values_mut().next().unwrap();
    rule.current_version.as_mut().unwrap().content.push(b' ');
    assert!(
        astral_db::unified_content_mirror::compare_policy_rules(image, &policy, deadline).is_err()
    );
    let checked = service
        .compare_fenced_recovery_content(boundary, &mirror, content_limits, publication_budget)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE unified_auth_gf_recovery_set SET signature=? WHERE operation_id=?")
        .bind([44u8; 64].as_slice())
        .bind(operation.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut corrupted = service
        .lock_unchanged_fenced_recovery(&mut tx, &mirror, &checked)
        .await
        .unwrap();
    assert!(corrupted
        .verify_candidate_node_recovery(&node, &observed, CAPTURE_DEADLINE)
        .await
        .is_err());
    drop(corrupted);
    tx.rollback().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    let mut locked = service
        .lock_unchanged_fenced_recovery(&mut tx, &mirror, &checked)
        .await
        .unwrap();
    assert!(locked.is_current());
    assert!(fence.is_isolated().unwrap());
    let foreign_fence =
        Arc::new(LocalRequestFence::new_with_required_service_lease(32, 32).unwrap());
    let foreign_node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database: owner.clone(),
        membership: membership.clone(),
        node: member.node_id(),
        incarnation,
        generation: NonZeroU64::MIN,
        signing_seed: [11; 32],
        governance_key: governance.pinned_key(),
        fence: foreign_fence,
    })
    .unwrap();
    assert!(locked
        .verify_candidate_node_recovery(&foreign_node, &observed, CAPTURE_DEADLINE)
        .await
        .is_err());
    let verified = locked
        .verify_candidate_node_recovery(&node, &observed, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(verified.operation_id(), operation);
    assert_eq!(verified.preparing_ack_count(), 0);
    assert_eq!(verified.advanced_count(), 0);
    assert_ne!(verified.content_commitment(), &[0; 32]);
    assert!(verified.is_current());
    verified
        .install_candidate_service_lease(Duration::from_secs(5))
        .unwrap();
    fence.isolate().unwrap();
    assert!(!verified.is_current());
    assert!(verified
        .install_candidate_service_lease(Duration::from_secs(5))
        .is_err());
    drop(locked);
    tx.rollback().await.unwrap();

    // Synthetic PREPARING fixture: the candidate comparison may succeed,
    // but it must not issue a joint recovery observation until the exact
    // recovering incarnation's PREPARING acknowledgement is durable.
    use astral_types::unified_authorization::{
        fence_plan_admission_message, FencePlan, GovernanceAdmissionMaterial, GovernanceBatch,
        SignedGovernanceAdmission,
    };
    use ed25519_dalek::Signer;
    let batch = GovernanceBatch::prepare(
        id(),
        vec![super::super::synthetic_governance_change(
            f.identity,
            f.identity.user_card_id,
            1,
        )],
    )
    .unwrap();
    let plan = FencePlan::prepare(&batch, membership.clone()).unwrap();
    let admission_material = GovernanceAdmissionMaterial {
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        actor: f.identity,
        target_tenant_id: f.identity.tenant_id,
        scope_id: id(),
        database_fingerprint: owner.fingerprint(),
        scope_digest: [21; 32],
        decisions_digest: [22; 32],
        observed_at: 100,
        issued_at: 101,
        valid_until: 200,
    };
    let signer = SigningKey::from_bytes(&[43; 32]);
    let admission = SignedGovernanceAdmission {
        signature: signer
            .sign(&admission_material.signature_message().unwrap())
            .to_bytes(),
        material: admission_material,
    };
    let request_digest = [25; 32];
    let plan_signature = signer
        .sign(&fence_plan_admission_message(&plan, &admission, &request_digest).unwrap())
        .to_bytes();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "UPDATE unified_auth_gf_cluster SET barrier_count=1,revision=revision+1 WHERE cluster_id=?",
    )
    .bind(membership.cluster_id().as_bytes().as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    let m = &admission.material;
    sqlx::query("INSERT INTO unified_auth_gf_barrier (batch_id,cluster_id,batch_digest,plan_digest,membership_generation,membership_digest,expected_nodes,scope_count,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,request_digest,admission_scope_id,admission_scope_digest,admission_decisions_digest,admission_observed_at,admission_issued_at,admission_valid_until,admission_signature,plan_signature,barrier_state,transition_generation,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(batch.batch_id().as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
        .bind(batch.digest().as_slice()).bind(plan.digest().as_slice()).bind(1u64).bind(membership.digest().as_slice())
        .bind(1u16).bind(1u16).bind(f.identity.user_id.as_bytes().as_slice()).bind(f.identity.identity_card_id.as_bytes().as_slice())
        .bind(f.identity.user_card_id.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice())
        .bind(m.target_tenant_id.as_bytes().as_slice()).bind(request_digest.as_slice()).bind(m.scope_id.as_bytes().as_slice())
        .bind(m.scope_digest.as_slice()).bind(m.decisions_digest.as_slice()).bind(m.observed_at).bind(m.issued_at)
        .bind(m.valid_until).bind(admission.signature.as_slice()).bind(plan_signature.as_slice())
        .bind("PREPARING").bind(1u64).bind(102i64).bind(102i64).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_scope (batch_id,scope_ordinal,scope_kind,tenant_id,aggregate_id) VALUES (?,0,'CARD',?,?)")
        .bind(batch.batch_id().as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice())
        .bind(f.identity.user_card_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_participant (cluster_id,batch_id,node_id,participant_state,row_generation,updated_at) VALUES (?,?,?,'WAITING',1,102)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(batch.batch_id().as_bytes().as_slice())
        .bind(member.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    let active = lock_active_fence_snapshot(
        &mut tx,
        &owner,
        &membership,
        &verifier,
        &governance,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let boundary = service
        .begin_active_fenced_content_recovery(
            &active,
            member.node_id(),
            incarnation,
            CAPTURE_DEADLINE,
        )
        .unwrap();
    let preparing_observed = node
        .observe_recovered_fences(&active, id(), CAPTURE_DEADLINE)
        .unwrap();
    assert_eq!(preparing_observed.preparing_acknowledgements().count(), 1);
    drop(active);
    tx.rollback().await.unwrap();
    node.persist_recovered_fences(&preparing_observed, CAPTURE_DEADLINE)
        .await
        .unwrap();
    service
        .load_active_recovery_content(&boundary, &mirror, content_limits, publication_budget)
        .await
        .unwrap();
    let comparison = service
        .compare_fenced_recovery_content(boundary, &mirror, content_limits, publication_budget)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let mut locked = service
        .lock_unchanged_fenced_recovery(&mut tx, &mirror, &comparison)
        .await
        .unwrap();
    assert!(locked
        .verify_candidate_node_recovery(&node, &preparing_observed, CAPTURE_DEADLINE)
        .await
        .is_err());
    drop(locked);
    tx.rollback().await.unwrap();
    node.persist_recovered_preparing_acks(&preparing_observed, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let mut locked = service
        .lock_unchanged_fenced_recovery(&mut tx, &mirror, &comparison)
        .await
        .unwrap();
    let verified = locked
        .verify_candidate_node_recovery(&node, &preparing_observed, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(verified.preparing_ack_count(), 1);
    assert_eq!(verified.advanced_count(), 0);
    assert!(verified.is_current());
    assert!(fence.is_isolated().unwrap());
    drop(locked);
    tx.rollback().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND ack_phase='FENCED'")
        .bind([99u8; 64].as_slice()).bind(plan.batch_id().as_bytes().as_slice())
        .bind(member.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    let mut locked = service
        .lock_unchanged_fenced_recovery(&mut tx, &mirror, &comparison)
        .await
        .unwrap();
    assert!(locked
        .verify_candidate_node_recovery(&node, &preparing_observed, CAPTURE_DEADLINE)
        .await
        .is_err());
    drop(locked);
    tx.rollback().await.unwrap();

    // A phase label is not a signed ledger or a publication. Both synthetic
    // transitions intentionally have no source commit, ledger or event.
    for (phase, generation) in [("COMMITTED", 2u64), ("PUBLISHED", 3u64)] {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state=?,transition_generation=?,updated_at=UNIX_TIMESTAMP() WHERE batch_id=?")
        .bind(phase).bind(generation)
        .bind(plan.batch_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_cluster SET revision=revision+1 WHERE cluster_id=?")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        let active = lock_active_fence_snapshot(
            &mut tx,
            &owner,
            &membership,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let boundary = service
            .begin_active_fenced_content_recovery(
                &active,
                member.node_id(),
                incarnation,
                CAPTURE_DEADLINE,
            )
            .unwrap();
        let advanced_observed = node
            .observe_recovered_fences(&active, id(), CAPTURE_DEADLINE)
            .unwrap();
        assert_eq!(advanced_observed.preparing_acknowledgements().count(), 0);
        drop(active);
        tx.rollback().await.unwrap();
        node.persist_recovered_fences(&advanced_observed, CAPTURE_DEADLINE)
            .await
            .unwrap();
        service
            .load_active_recovery_content(&boundary, &mirror, content_limits, publication_budget)
            .await
            .unwrap();
        let comparison = service
            .compare_fenced_recovery_content(boundary, &mirror, content_limits, publication_budget)
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let mut locked = service
            .lock_unchanged_fenced_recovery(&mut tx, &mirror, &comparison)
            .await
            .unwrap();
        assert!(locked
            .verify_candidate_node_recovery(&node, &advanced_observed, CAPTURE_DEADLINE)
            .await
            .is_err());
        drop(locked);
        tx.rollback().await.unwrap();
    }
}
