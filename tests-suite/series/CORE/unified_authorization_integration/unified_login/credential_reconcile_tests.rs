//! Read-only credential revocation reconciliation through Gateway and Identity.

use super::*;
use astral_common::unified_login_transport::UNIFIED_CREDENTIAL_RECONCILE_PATH;
use axum::{body::Body, http::Request};
use tower::ServiceExt;

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn credential_reconcile_http_requires_original_refresh_and_never_replays() {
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
    let operation = id();
    f.service
        .revoke_credential(
            operation,
            first.refresh_token(),
            &test_fence_context(operation),
        )
        .await
        .unwrap();
    let server = http(f.service.clone()).await;
    let client = reqwest::Client::new();
    let url = format!("{}{}", server.base, UNIFIED_CREDENTIAL_RECONCILE_PATH);
    let body = |operation, refresh: &str| serde_json::json!({"operationId": operation, "refreshToken": refresh});
    let response = client
        .post(&url)
        .json(&body(operation, first.refresh_token()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["status"],
        "RECONCILED"
    );
    let response = client
        .post(&url)
        .json(&body(operation, second.refresh_token()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let response = client
        .post(&url)
        .json(&body(id(), first.refresh_token()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

    let direct = Arc::new(
        UnifiedLoginHttp::new(f.service.clone(), vec![42; 32], "test-region".into(), None).unwrap(),
    )
    .router();
    let request = Request::builder()
        .method("POST")
        .uri(UNIFIED_CREDENTIAL_RECONCILE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&body(operation, first.refresh_token())).unwrap(),
        ))
        .unwrap();
    assert_eq!(
        direct.oneshot(request).await.unwrap().status(),
        axum::http::StatusCode::UNAUTHORIZED
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_credential_revocation WHERE credential_id=?",
    )
    .bind(f.credential.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}
