//! Owner-only status reconciliation of a committed mapping command.

use super::*;
use astral_common::unified_gateway::UNIFIED_SDK_MAPPING_RECONCILE_PATH;

async fn reconcile(
    pool: &MySqlPool,
    router: &Router,
    context: &UnifiedGatewayContext,
    operation: AuthorizationId,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let mut context = context.clone();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_SDK_MAPPING_RECONCILE_PATH.into();
    context.operation_id = Some(operation);
    context.body_digest = unified_gateway_body_digest(&body);
    context.issued_at_ms = now * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let mut request = Request::builder()
        .method("POST")
        .uri(UNIFIED_SDK_MAPPING_RECONCILE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    request.headers_mut().extend(headers);
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 8 * 1024)
        .await
        .unwrap();
    (status, body.to_vec())
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_reconcile_holds_fence_and_original_service_lease() {
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    let pool = isolated_pool().await;
    let fixture = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create"],
        true,
    )
    .await;
    let (mut context, expiry) = database_clock::live_context(&pool, &fixture, 600).await;
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    let observed_at = std::time::Instant::now();
    let original_deadline = observed_at + Duration::from_secs(3);
    fence
        .install_recovery_service_lease(&checkpoint, observed_at, Duration::from_secs(3))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let authority = owner_authority(&pool, &pool, &fixture, context.issued_at_ms / 1_000).await;
    let authority = Arc::new(
        Arc::try_unwrap(authority)
            .ok()
            .unwrap()
            .with_local_request_fence(Arc::clone(&fence)),
    );
    let router = Arc::new(
        UnifiedSdkMappingGovernance::new_candidate_for_test(authority, fixture.identity.tenant_id)
            .await
            .unwrap(),
    )
    .router();
    let operation = id();
    let command = tenant_command(
        operation,
        0,
        expiry - 5,
        "ACTIVE",
        fixture.identity.tenant_id,
    );
    let (status, _) = send(&pool, &router, &context, operation, command.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    let body = serde_json::to_vec(&command).unwrap();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_SDK_MAPPING_RECONCILE_PATH.into();
    context.operation_id = Some(operation);
    context.body_digest = unified_gateway_body_digest(&body);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let request = || {
        let mut request = Request::builder()
            .method("POST")
            .uri(UNIFIED_SDK_MAPPING_RECONCILE_PATH)
            .header("content-type", "application/json")
            .body(Body::from(body.clone()))
            .unwrap();
        request.headers_mut().extend(headers.clone());
        request
    };
    let scope = LocalFenceScope::Card {
        tenant: fixture.identity.tenant_id,
        card: fixture.identity.user_card_id,
    };
    let response = router.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let scopes = [
        scope,
        LocalFenceScope::Session {
            session: context.session_id,
        },
        LocalFenceScope::SessionFamily {
            family: context.family_id,
        },
        LocalFenceScope::PrincipalSessions {
            user: context.identity.user_id,
        },
    ];
    let operations: Vec<_> = scopes
        .into_iter()
        .map(|scope| {
            let operation = id();
            fence.begin(operation, [96; 32], &[scope]).unwrap();
            assert_eq!(fence.operation_drained(operation, [96; 32]), Ok(false));
            operation
        })
        .collect();
    let _ = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    for operation in operations {
        assert_eq!(fence.operation_drained(operation, [96; 32]), Ok(true));
        fence
            .finish_after_external_reconciliation(operation, [96; 32])
            .unwrap();
    }
    let response = router.oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let epoch = fence.service_lease_epoch().unwrap();
    fence
        .renew_service_lease_for_plans(
            &epoch,
            std::time::Instant::now(),
            Duration::from_secs(5),
            &[],
        )
        .unwrap();
    let fence_operation = id();
    fence.begin(fence_operation, [97; 32], &[scope]).unwrap();
    assert_eq!(
        fence.operation_drained(fence_operation, [97; 32]),
        Ok(false)
    );
    tokio::time::sleep_until((original_deadline + Duration::from_millis(100)).into()).await;
    assert_eq!(fence.operation_drained(fence_operation, [97; 32]), Ok(true));
    assert!(axum::body::to_bytes(response.into_body(), 8192)
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "requires run-owned MySQL 8 with SDK mapping and history migrations"]
async fn sdk_mapping_reconcile_requires_exact_actor_body_current_session_and_history() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create", "update"],
        true,
    )
    .await;
    let (context, expiry) = database_clock::live_context(&pool, &f, 600).await;
    let router = owner(
        &pool,
        &f,
        context.issued_at_ms / 1_000,
        f.identity.tenant_id,
    )
    .await
    .router();
    let operation = id();
    let command = tenant_command(operation, 0, expiry - 5, "ACTIVE", f.identity.tenant_id);
    let (status, body) = send(&pool, &router, &context, operation, command.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "initial mapping: {body}");
    let exact = serde_json::to_vec(&command).unwrap();
    let (status, body) = reconcile(&pool, &router, &context, operation, exact.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let receipt: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(receipt["operationId"], operation.to_string());
    assert_eq!(receipt["generation"], 1);

    // The same structured value encoded differently is not the original body.
    let pretty = serde_json::to_vec_pretty(&command).unwrap();
    assert_ne!(pretty, exact);
    assert_eq!(
        reconcile(&pool, &router, &context, operation, pretty)
            .await
            .0,
        StatusCode::CONFLICT
    );

    let other = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "sdk_tenant_mapping".into(),
        &["create"],
        true,
    )
    .await;
    let (other_context, _) = database_clock::live_context(&pool, &other, 600).await;
    assert_eq!(
        reconcile(&pool, &router, &other_context, operation, exact.clone())
            .await
            .0,
        StatusCode::CONFLICT
    );

    let unknown = id();
    let absent = tenant_command(unknown, 0, expiry - 5, "ACTIVE", f.identity.tenant_id);
    assert_eq!(
        reconcile(
            &pool,
            &router,
            &context,
            unknown,
            serde_json::to_vec(&absent).unwrap()
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    let next_operation = id();
    let next = tenant_command(
        next_operation,
        1,
        expiry - 6,
        "ACTIVE",
        f.identity.tenant_id,
    );
    let (status, body) = send(&pool, &router, &context, next_operation, next.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "later mapping: {body}");
    assert_eq!(
        reconcile(&pool, &router, &context, operation, exact)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE token_id=?")
        .bind(context.token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        reconcile(
            &pool,
            &router,
            &context,
            next_operation,
            serde_json::to_vec(&next).unwrap()
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id IN (?,?)",
    )
    .bind(operation.as_bytes().as_slice())
    .bind(next_operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 2);
}
