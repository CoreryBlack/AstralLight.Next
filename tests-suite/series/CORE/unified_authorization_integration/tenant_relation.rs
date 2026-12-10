//! Tenant path observations and request-bound snapshots on isolated MySQL.

use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_db::{
    unified_snapshot::capture_bound_unified_snapshot_candidate,
    unified_tenant_tree::{
        capture_unified_tenant_relation, UnifiedTenantRelationError, UnifiedTenantRelationship,
    },
    UnifiedDatabaseAuthority,
};
use policy_engine::unified_rules::TenantRelation;

use super::*;

async fn insert_tenant(pool: &MySqlPool, tenant: AuthorizationId, parent: Option<AuthorizationId>) {
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,parent_tenant_id,tenant_state) VALUES (?,?,'ACTIVE')")
        .bind(tenant.as_bytes().as_slice())
        .bind(parent.map(|id| id.as_bytes().to_vec()))
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn disabled_ancestor_makes_tenant_path_incomplete() {
    let pool = isolated_pool().await;
    sqlx::query("INSERT INTO unified_auth_tenant_tree_head (singleton_id,generation) VALUES (1,1) ON DUPLICATE KEY UPDATE generation=generation")
        .execute(&pool).await.unwrap();
    let root = id();
    let middle = id();
    let leaf = id();
    insert_tenant(&pool, root, None).await;
    insert_tenant(&pool, middle, Some(root)).await;
    insert_tenant(&pool, leaf, Some(middle)).await;
    sqlx::query("UPDATE unified_auth_tenant SET tenant_state='DISABLED' WHERE tenant_id=?")
        .bind(middle.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let authority = authority();
    assert!(matches!(
        capture_unified_tenant_relation(&pool, &authority, root, leaf, CAPTURE_DEADLINE).await,
        Err(UnifiedTenantRelationError::Incomplete)
    ));
    sqlx::query("UPDATE unified_auth_tenant SET tenant_state='ACTIVE' WHERE tenant_id=?")
        .bind(middle.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let relation = capture_unified_tenant_relation(&pool, &authority, root, leaf, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(
        relation.relationship(),
        UnifiedTenantRelationship::Descendant
    );
}

fn bound(
    f: &Fixture,
    target_tenant: AuthorizationId,
    relation: TenantRelation,
) -> BoundUnifiedRequest {
    prepare_unified_authorization_request(
        &f.gateway,
        &f.resource,
        "read",
        UnifiedTargetCandidate::Object {
            object_key: b"invoice-one".to_vec(),
            owner: f.identity.user_id,
            tenant: target_tenant,
            relation,
            revision: NonZeroU64::MIN,
            valid_until: None,
        },
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn exact_target_relation_is_bound_to_the_source_snapshot() {
    let pool = isolated_pool().await;
    let f = fixture_with_descendants(&pool, true).await;
    let owner = authority();
    let child = id();
    let alternate = id();
    let grandchild = id();
    let other_root = id();
    insert_tenant(&pool, child, Some(f.identity.tenant_id)).await;
    insert_tenant(&pool, alternate, Some(f.identity.tenant_id)).await;
    insert_tenant(&pool, grandchild, Some(child)).await;
    insert_tenant(&pool, other_root, None).await;

    let same = capture_unified_tenant_relation(
        &pool,
        &owner,
        f.identity.tenant_id,
        f.identity.tenant_id,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(same.relationship(), UnifiedTenantRelationship::Same);
    assert_eq!(same.candidate_relation(), TenantRelation::Unknown);
    let same_request = bound(&f, f.identity.tenant_id, TenantRelation::Unknown);
    assert!(capture_bound_unified_snapshot_candidate(
        &pool,
        &owner,
        &same_request,
        &f.anchors,
        200,
        limits()
    )
    .await
    .is_ok());
    let false_self = bound(&f, f.identity.tenant_id, TenantRelation::Descendant);
    assert!(matches!(
        capture_bound_unified_snapshot_candidate(
            &pool,
            &owner,
            &false_self,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Conflict)
    ));
    let descendant = capture_unified_tenant_relation(
        &pool,
        &owner,
        f.identity.tenant_id,
        grandchild,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(
        descendant.relationship(),
        UnifiedTenantRelationship::Descendant
    );
    assert_eq!(descendant.candidate_relation(), TenantRelation::Descendant);
    let unrelated = capture_unified_tenant_relation(
        &pool,
        &owner,
        grandchild,
        f.identity.tenant_id,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(
        unrelated.relationship(),
        UnifiedTenantRelationship::Unrelated
    );

    let request = bound(&f, grandchild, TenantRelation::Descendant);
    let unbound =
        capture_unified_snapshot_candidate(&pool, &owner, &f.gateway, &f.anchors, 200, limits())
            .await
            .unwrap();
    assert!(matches!(
        unbound.evaluate_bound_candidate(&request, 200),
        Err(BoundCandidateError::Incomplete)
    ));
    let first = capture_bound_unified_snapshot_candidate(
        &pool,
        &owner,
        &request,
        &f.anchors,
        200,
        limits(),
    )
    .await
    .unwrap();
    let first_evaluation = first.evaluate_bound_candidate(&request, 200).unwrap();
    assert_eq!(
        first_evaluation.analysis().outcome,
        CandidateOutcome::PossibleAllow
    );
    assert_eq!(first_evaluation.coverage(), CaptureCoverage::Unknown);
    let policy_request = request.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    let repository =
        UnifiedCandidatePolicyRepository::new(&pool, &owner, &request, &f.anchors, 200, limits())
            .unwrap();
    assert!(matches!(
        PolicyEngine::new()
            .evaluate(&policy_request, &repository)
            .await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete,
            ..
        }
    ));
    let changed_request = bound(&f, grandchild, TenantRelation::Unrelated);
    assert!(matches!(
        first.evaluate_bound_candidate(&changed_request, 200),
        Err(BoundCandidateError::RequestMismatch)
    ));
    assert!(matches!(
        capture_bound_unified_snapshot_candidate(
            &pool,
            &owner,
            &changed_request,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Conflict)
    ));
    let unknown_request = bound(&f, grandchild, TenantRelation::Unknown);
    assert!(matches!(
        capture_bound_unified_snapshot_candidate(
            &pool,
            &owner,
            &unknown_request,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Incomplete)
    ));

    // Simulate a broken writer that changes the path without advancing the
    // head. The request and descendant relation stay the same, but the path
    // commitment must still invalidate a later observation.
    sqlx::query("UPDATE unified_auth_tenant SET parent_tenant_id=? WHERE tenant_id=?")
        .bind(alternate.as_bytes().as_slice())
        .bind(grandchild.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let moved = capture_unified_tenant_relation(
        &pool,
        &owner,
        f.identity.tenant_id,
        grandchild,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(moved.tree_generation(), descendant.tree_generation());
    assert_ne!(moved.path_hash(), descendant.path_hash());
    let second = capture_bound_unified_snapshot_candidate(
        &pool,
        &owner,
        &request,
        &f.anchors,
        200,
        limits(),
    )
    .await
    .unwrap();
    let second_evaluation = second.evaluate_bound_candidate(&request, 200).unwrap();
    assert_eq!(
        second_evaluation.analysis().outcome,
        CandidateOutcome::PossibleAllow
    );
    assert_eq!(
        compare_bound_candidate_evaluations(&first_evaluation, &second_evaluation),
        CandidateFreshness::Changed
    );

    sqlx::query("UPDATE unified_auth_tenant SET parent_tenant_id=? WHERE tenant_id=?")
        .bind(other_root.as_bytes().as_slice())
        .bind(grandchild.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        capture_bound_unified_snapshot_candidate(
            &pool,
            &owner,
            &request,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Conflict)
    ));
    let new_request = bound(&f, grandchild, TenantRelation::Unrelated);
    let unrelated_snapshot = capture_bound_unified_snapshot_candidate(
        &pool,
        &owner,
        &new_request,
        &f.anchors,
        200,
        limits(),
    )
    .await
    .unwrap();
    assert_eq!(
        unrelated_snapshot
            .evaluate_bound_candidate(&new_request, 200)
            .unwrap()
            .analysis()
            .outcome,
        CandidateOutcome::NoMatch
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn missing_cycles_and_depth_limits_never_produce_a_relation() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let zero = AuthorizationId::from_bytes([0; 16]);
    assert!(matches!(
        capture_unified_tenant_relation(
            &pool,
            &owner,
            zero,
            f.identity.tenant_id,
            CAPTURE_DEADLINE
        )
        .await,
        Err(UnifiedTenantRelationError::InvalidRequest)
    ));
    assert!(matches!(
        capture_unified_tenant_relation(
            &pool,
            &owner,
            f.identity.tenant_id,
            id(),
            CAPTURE_DEADLINE
        )
        .await,
        Err(UnifiedTenantRelationError::Incomplete)
    ));
    let wrong =
        UnifiedDatabaseAuthority::new(id(), std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
            .unwrap();
    assert!(matches!(
        capture_unified_tenant_relation(
            &pool,
            &wrong,
            f.identity.tenant_id,
            f.identity.tenant_id,
            CAPTURE_DEADLINE
        )
        .await,
        Err(UnifiedTenantRelationError::Unknown)
    ));

    let original: u64 = sqlx::query_scalar(
        "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM unified_auth_tenant_tree_head WHERE singleton_id=1")
        .execute(&pool)
        .await
        .unwrap();
    let missing = capture_unified_tenant_relation(
        &pool,
        &owner,
        f.identity.tenant_id,
        f.identity.tenant_id,
        CAPTURE_DEADLINE,
    )
    .await;
    sqlx::query("INSERT INTO unified_auth_tenant_tree_head (singleton_id,generation) VALUES (1,?)")
        .bind(original)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        missing,
        Err(UnifiedTenantRelationError::Incomplete)
    ));

    let a = id();
    let b = id();
    let other = id();
    insert_tenant(&pool, a, None).await;
    insert_tenant(&pool, b, Some(a)).await;
    insert_tenant(&pool, other, None).await;
    sqlx::query("UPDATE unified_auth_tenant SET parent_tenant_id=? WHERE tenant_id=?")
        .bind(b.as_bytes().as_slice())
        .bind(a.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        capture_unified_tenant_relation(&pool, &owner, f.identity.tenant_id, a, CAPTURE_DEADLINE)
            .await,
        Err(UnifiedTenantRelationError::Conflict)
    ));
    assert!(matches!(
        capture_unified_tenant_relation(&pool, &owner, a, other, CAPTURE_DEADLINE).await,
        Err(UnifiedTenantRelationError::Conflict)
    ));

    let mut parent = f.identity.tenant_id;
    let mut at_limit = parent;
    for index in 0..128 {
        let next = id();
        insert_tenant(&pool, next, Some(parent)).await;
        parent = next;
        if index == 126 {
            at_limit = next;
        }
    }
    let maximum = capture_unified_tenant_relation(
        &pool,
        &owner,
        f.identity.tenant_id,
        at_limit,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(
        maximum.relationship(),
        UnifiedTenantRelationship::Descendant
    );
    assert!(matches!(
        capture_unified_tenant_relation(
            &pool,
            &owner,
            f.identity.tenant_id,
            parent,
            CAPTURE_DEADLINE
        )
        .await,
        Err(UnifiedTenantRelationError::BudgetExceeded)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn tree_and_authorization_are_read_in_one_snapshot_during_move() {
    let pool = isolated_pool().await;
    let f = fixture_with_descendants(&pool, true).await;
    let owner = authority();
    let child = id();
    let target = id();
    let other = id();
    insert_tenant(&pool, child, Some(f.identity.tenant_id)).await;
    insert_tenant(&pool, target, Some(child)).await;
    insert_tenant(&pool, other, None).await;
    let request = bound(&f, target, TenantRelation::Descendant);
    let original: u64 = sqlx::query_scalar(
        "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut blocker = pool.acquire().await.unwrap();
    blocker.close_on_drop();
    sqlx::raw_sql("LOCK TABLES unified_auth_publication_bootstrap WRITE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let reader_pool = pool.clone();
    let reader_request = request.clone();
    let anchors = f.anchors.clone();
    let reader = tokio::spawn(async move {
        capture_bound_unified_snapshot_candidate(
            &reader_pool,
            &authority(),
            &reader_request,
            &anchors,
            200,
            limits(),
        )
        .await
    });
    let waited = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE INFO LIKE 'SELECT initial_source_generation%' AND STATE LIKE 'Waiting%'").fetch_one(&pool).await.unwrap();
            if count > 0 { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.is_ok();
    if waited {
        let mut changed = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_tenant SET parent_tenant_id=? WHERE tenant_id=?")
            .bind(other.as_bytes().as_slice())
            .bind(target.as_bytes().as_slice())
            .execute(&mut *changed)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE unified_auth_tenant_tree_head SET generation=generation+1 WHERE singleton_id=1",
        )
        .execute(&mut *changed)
        .await
        .unwrap();
        changed.commit().await.unwrap();
    }
    sqlx::raw_sql("UNLOCK TABLES")
        .execute(&mut *blocker)
        .await
        .unwrap();
    drop(blocker);
    let captured = reader.await.unwrap();
    let after = capture_bound_unified_snapshot_candidate(
        &pool,
        &owner,
        &request,
        &f.anchors,
        200,
        limits(),
    )
    .await;
    if waited {
        sqlx::query("UPDATE unified_auth_tenant_tree_head SET generation=? WHERE singleton_id=1")
            .bind(original)
            .execute(&pool)
            .await
            .unwrap();
    }
    assert!(waited, "reader did not reach the blocked publication read");
    assert_eq!(
        captured
            .unwrap()
            .evaluate_bound_candidate(&request, 200)
            .unwrap()
            .analysis()
            .outcome,
        CandidateOutcome::PossibleAllow
    );
    assert!(matches!(after, Err(UnifiedSnapshotError::Conflict)));
}
