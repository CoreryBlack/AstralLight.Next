//! Coherent source and session capture using the checked writer's clock.

use astral_db::unified_snapshot::{
    capture_bound_unified_snapshot_at_database_time, capture_bound_unified_snapshot_in_transaction,
};
use sqlx::mysql::MySqlPoolOptions;

use super::*;

pub(super) async fn live_context(
    pool: &MySqlPool,
    f: &Fixture,
    lifetime: i64,
) -> (UnifiedGatewayContext, i64) {
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let expiry = now + lifetime;
    let original = f.gateway.context();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE unified_auth_session_family SET expires_at=? WHERE family_id=?")
        .bind(expiry)
        .bind(original.family_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_session SET expires_at=? WHERE session_id=?")
        .bind(expiry)
        .bind(original.session_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_access_token SET expires_at=? WHERE token_id=?")
        .bind(expiry)
        .bind(original.token_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut context = original.clone();
    context.token_expires_at = expiry;
    context.issued_at_ms = now * 1_000;
    (context, expiry)
}

async fn live_request(
    pool: &MySqlPool,
    f: &Fixture,
    lifetime: i64,
) -> (astral_common::unified_gateway::BoundUnifiedRequest, i64) {
    let (context, expiry) = live_context(pool, f, lifetime).await;
    let now = context.issued_at_ms / 1_000;
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: "/main/api/v1/test",
        body: b"",
        operation_id: None,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    let gateway = verify_unified_gateway_context(
        &[42; 32],
        context,
        &signature,
        &observed,
        now * 1_000,
        30_000,
        1024,
    )
    .unwrap();
    (
        prepare_unified_authorization_request(
            &gateway,
            &f.resource,
            "read",
            UnifiedTargetCandidate::TypeOnly,
        )
        .unwrap(),
        expiry,
    )
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn writer_clock_is_used_and_pool_timestamp_override_is_cleared() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let (request, expiry) = live_request(&pool, &f, 600).await;
    let single = MySqlPoolOptions::new()
        .max_connections(1)
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let mut connection = single.acquire().await.unwrap();
    sqlx::query("SET timestamp=1")
        .execute(&mut *connection)
        .await
        .unwrap();
    drop(connection);
    let snapshot = capture_bound_unified_snapshot_at_database_time(
        &single,
        &owner,
        &request,
        &f.anchors,
        astral_types::unified_authorization::RuleVersionRead::Full,
        limits(),
    )
    .await
    .unwrap();
    assert!(snapshot.observed_at() > 1_000_000_000);
    assert!(snapshot.observed_at() < expiry);
    let recheck = capture_bound_unified_snapshot_at_database_time(
        &single,
        &owner,
        &request,
        &f.anchors,
        astral_types::unified_authorization::RuleVersionRead::Metadata,
        limits(),
    )
    .await
    .unwrap();
    let set = &recheck.source().rules.rule_sets[&f.rule_set];
    assert!(set.current_version.is_none());
    assert_eq!(set.metadata.as_ref().unwrap().rule_set_id, f.rule_set);
    assert_eq!(
        snapshot.projection().shared_rule_sets,
        recheck.projection().shared_rule_sets
    );
    let evaluation = snapshot
        .evaluate_bound_candidate(&request, snapshot.observed_at())
        .unwrap();
    assert_eq!(
        evaluation.analysis().outcome,
        CandidateOutcome::PossibleAllow
    );
    assert_eq!(evaluation.coverage(), CaptureCoverage::Unknown);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn governed_snapshot_observes_the_callers_transaction_without_committing_it() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let (request, _) = live_request(&pool, &f, 600).await;
    let mut locked_tx = pool.begin().await.unwrap();
    {
        let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&pool)
            .await
            .unwrap();
        let mut session = lock_access_session_candidate(
            &mut locked_tx,
            &owner,
            request.gateway(),
            now,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut scope = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(scope.rule_sets(), &[f.rule_set]);
        let snapshot = capture_bound_unified_snapshot_in_transaction(
            scope.transaction(),
            &owner,
            &request,
            &f.anchors,
            astral_types::unified_authorization::RuleVersionRead::Full,
            limits(),
        )
        .await
        .unwrap();
        assert_eq!(snapshot.coverage(), CaptureCoverage::Unknown);
        assert_eq!(
            snapshot
                .evaluate_bound_candidate(&request, snapshot.observed_at())
                .unwrap()
                .analysis()
                .outcome,
            CandidateOutcome::PossibleAllow
        );
    }
    locked_tx.rollback().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    // Another consistent snapshot sees the last committed card, while the
    // caller-owned transaction must see its own uncommitted mutation.
    let outside = capture_bound_unified_snapshot_at_database_time(
        &pool,
        &owner,
        &request,
        &f.anchors,
        astral_types::unified_authorization::RuleVersionRead::Full,
        limits(),
    )
    .await
    .unwrap();
    assert_eq!(outside.coverage(), CaptureCoverage::Unknown);
    let inside = capture_bound_unified_snapshot_in_transaction(
        &mut tx,
        &owner,
        &request,
        &f.anchors,
        astral_types::unified_authorization::RuleVersionRead::Full,
        limits(),
    )
    .await;
    assert!(matches!(
        inside,
        Err(UnifiedSnapshotError::Incomplete | UnifiedSnapshotError::Conflict)
    ));
    let state: Vec<u8> =
        sqlx::query_scalar("SELECT card_state FROM unified_auth_user_card WHERE user_card_id=?")
            .bind(f.identity.user_card_id.as_bytes().as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(state, b"DISABLED");
    tx.rollback().await.unwrap();
    let restored: Vec<u8> =
        sqlx::query_scalar("SELECT card_state FROM unified_auth_user_card WHERE user_card_id=?")
            .bind(f.identity.user_card_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(restored, b"ACTIVE");
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn expiry_during_a_blocked_snapshot_is_rechecked_before_return() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let (request, expiry) = live_request(&pool, &f, 15).await;
    let mut blocker = pool.acquire().await.unwrap();
    blocker.close_on_drop();
    sqlx::raw_sql("LOCK TABLES unified_auth_publication_bootstrap WRITE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let reader_pool = pool.clone();
    let anchors = f.anchors.clone();
    let reader = tokio::spawn(async move {
        capture_bound_unified_snapshot_at_database_time(
            &reader_pool,
            &owner,
            &request,
            &anchors,
            astral_types::unified_authorization::RuleVersionRead::Full,
            limits(),
        )
        .await
    });
    let waiting = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.PROCESSLIST \
                 WHERE INFO LIKE 'SELECT initial_source_generation%' AND STATE LIKE 'Waiting%'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if count > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        waiting.is_ok(),
        "reader did not reach the blocked publication read"
    );
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                .fetch_one(&pool)
                .await
                .unwrap();
            if now >= expiry {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    sqlx::raw_sql("UNLOCK TABLES")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let result = reader.await.unwrap();
    assert!(matches!(result, Err(UnifiedSnapshotError::Incomplete)));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn identity_expiry_during_a_blocked_snapshot_is_rechecked() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let (request, _) = live_request(&pool, &f, 600).await;
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let expiry = now + 15;
    sqlx::query("UPDATE unified_auth_identity_card SET valid_until=? WHERE identity_card_id=?")
        .bind(expiry)
        .bind(f.identity.identity_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut blocker = pool.acquire().await.unwrap();
    blocker.close_on_drop();
    sqlx::raw_sql("LOCK TABLES unified_auth_publication_bootstrap WRITE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let reader_pool = pool.clone();
    let anchors = f.anchors.clone();
    let reader = tokio::spawn(async move {
        capture_bound_unified_snapshot_at_database_time(
            &reader_pool,
            &owner,
            &request,
            &anchors,
            astral_types::unified_authorization::RuleVersionRead::Full,
            limits(),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.PROCESSLIST \
                 WHERE INFO LIKE 'SELECT initial_source_generation%' AND STATE LIKE 'Waiting%'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if count > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("reader did not reach publication read");
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                .fetch_one(&pool)
                .await
                .unwrap();
            if now >= expiry {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    sqlx::raw_sql("UNLOCK TABLES")
        .execute(&mut *blocker)
        .await
        .unwrap();
    assert!(matches!(
        reader.await.unwrap(),
        Err(UnifiedSnapshotError::Incomplete)
    ));
}
