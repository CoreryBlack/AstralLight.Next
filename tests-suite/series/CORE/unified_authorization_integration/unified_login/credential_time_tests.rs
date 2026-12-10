//! Credential reconciliation must not return a receipt using an expired token.
use super::*;

#[tokio::test]
#[ignore = "requires a fresh guarded MySQL 8 schema with credential fence migration"]
async fn credential_reconcile_rechecks_original_refresh_after_waiting_for_writer() {
    let f = fixture().await;
    let mut profile = f.refresh_profile.clone();
    profile.expiry_seconds = 60;
    let service = UnifiedLoginService::new(
        f.pool.clone(),
        test_authority(),
        &f.access_profile,
        &profile,
        DEADLINE,
    )
    .unwrap();
    let issue = service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let refresh = issue.refresh_token().to_owned();
    let verifier = UnifiedRefreshVerifier::new(&profile).unwrap();
    let expires = verifier.verify(&refresh).unwrap().claims().exp;
    let operation = id();
    service
        .revoke_credential(operation, &refresh, &test_fence_context(operation))
        .await
        .unwrap();

    // Only this service uses this one-connection pool. Hold the connection so
    // its initial token verification completes but the first writer read waits.
    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .connect(&env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let blocked_service = Arc::new(
        UnifiedLoginService::new(
            pool.clone(),
            test_authority(),
            &f.access_profile,
            &profile,
            DEADLINE,
        )
        .unwrap(),
    );
    let held = pool.acquire().await.unwrap();
    tokio::time::timeout(Duration::from_secs(65), async {
        while jsonwebtoken::get_current_timestamp() < expires.saturating_sub(4) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert!(verifier.verify(&refresh).is_ok());
    let (started, ready) = tokio::sync::oneshot::channel();
    let task = tokio::spawn({
        let service = blocked_service.clone();
        let token = refresh.clone();
        async move {
            let _ = started.send(());
            service
                .reconcile_credential_revocation(operation, &token)
                .await
        }
    });
    ready.await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!task.is_finished());
    assert!(verifier.verify(&refresh).is_ok());
    tokio::time::timeout(Duration::from_secs(8), async {
        while jsonwebtoken::get_current_timestamp() <= expires {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    drop(held);
    let result = tokio::time::timeout(DEADLINE, task).await.unwrap().unwrap();
    assert!(matches!(result, Err(UnifiedLoginError::InvalidCredentials)));
    let (revocations, intents, events): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM unified_auth_credential_revocation WHERE operation_id=?), (SELECT COUNT(*) FROM unified_auth_credential_fence_intent WHERE operation_id=?), (SELECT COUNT(*) FROM unified_auth_credential_fence_outbox WHERE message_id=?)",
    ).bind(operation.as_bytes().as_slice()).bind(operation.as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!((revocations, intents, events), (1, 1, 1));
    pool.close().await;
}
