//! Explicit test-only Gateway/Identity assembly for credential revocation.

use super::*;
use astral_common::unified_login_transport::{
    sign_credential_reconcile_transport, UNIFIED_CREDENTIAL_RECONCILE_PATH,
    UNIFIED_CREDENTIAL_REVOCATION_PATH,
};
use axum::{body::Body, http::Request};
use tower::ServiceExt;

async fn candidate_http(service: Arc<UnifiedLoginService>) -> Http {
    let owner =
        Arc::new(UnifiedLoginHttp::new(service, vec![42; 32], "test-region".into(), None).unwrap());
    let identity_router = owner
        .clone()
        .router()
        .merge(owner.credential_revocation_router_for_test());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let identity = tokio::spawn(async move {
        axum::serve(listener, identity_router).await.unwrap();
    });
    let owner =
        Arc::new(UnifiedLoginGateway::new(vec![42; 32], &format!("http://{address}")).unwrap());
    let gateway_router = owner
        .clone()
        .router()
        .merge(owner.credential_revocation_router_for_test());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let gateway = tokio::spawn(async move {
        axum::serve(listener, gateway_router).await.unwrap();
    });
    Http {
        base: format!("http://{address}"),
        gateway,
        identity,
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn candidate_credential_revocation_http_is_exact_and_reconcilable() {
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
    let body = serde_json::json!({"operationId":operation,"refreshToken":first.refresh_token()});
    let encoded = serde_json::to_vec(&body).unwrap();
    let owner = Arc::new(
        UnifiedLoginHttp::new(f.service.clone(), vec![42; 32], "test-region".into(), None).unwrap(),
    );
    let default_router = owner.clone().router();
    let ordinary = Request::builder()
        .method("POST")
        .uri(UNIFIED_CREDENTIAL_REVOCATION_PATH)
        .header("content-type", "application/json")
        .body(Body::from(encoded.clone()))
        .unwrap();
    assert_eq!(
        default_router.oneshot(ordinary).await.unwrap().status(),
        axum::http::StatusCode::NOT_FOUND
    );
    let upstream = format!("http://{}:1234/", std::net::Ipv4Addr::LOCALHOST);
    let gateway = Arc::new(UnifiedLoginGateway::new(vec![42; 32], &upstream).unwrap());
    let ordinary = Request::builder()
        .method("POST")
        .uri(UNIFIED_CREDENTIAL_REVOCATION_PATH)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        gateway.router().oneshot(ordinary).await.unwrap().status(),
        axum::http::StatusCode::NOT_FOUND
    );
    let now_ms: i64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let headers = sign_credential_reconcile_transport(&[42; 32], now_ms, &encoded).unwrap();
    let mut crossed = Request::builder()
        .method("POST")
        .uri(UNIFIED_CREDENTIAL_REVOCATION_PATH)
        .header("content-type", "application/json")
        .body(Body::from(encoded))
        .unwrap();
    crossed.headers_mut().extend(headers);
    assert_eq!(
        owner
            .credential_revocation_router_for_test()
            .oneshot(crossed)
            .await
            .unwrap()
            .status(),
        axum::http::StatusCode::UNAUTHORIZED
    );

    let server = candidate_http(f.service.clone()).await;
    let client = reqwest::Client::new();
    let url = format!("{}{}", server.base, UNIFIED_CREDENTIAL_REVOCATION_PATH);
    let mut expanded = body.clone();
    expanded["userId"] = serde_json::json!(f.identity.user_id);
    assert_eq!(
        client
            .post(&url)
            .json(&expanded)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    let response = client.post(&url).json(&body).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["revoked"],
        true
    );
    assert_eq!(
        client.post(&url).json(&body).send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );
    let conflicting =
        serde_json::json!({"operationId":operation,"refreshToken":second.refresh_token()});
    assert_eq!(
        client
            .post(&url)
            .json(&conflicting)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let new_operation =
        serde_json::json!({"operationId":id(),"refreshToken":first.refresh_token()});
    assert_eq!(
        client
            .post(&url)
            .json(&new_operation)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let reconcile = format!("{}{}", server.base, UNIFIED_CREDENTIAL_RECONCILE_PATH);
    assert_eq!(
        client
            .post(&reconcile)
            .json(&body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let (audits, events, revoked): (i64,i64,i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM unified_auth_credential_revocation WHERE operation_id=?), (SELECT COUNT(*) FROM unified_auth_credential_fence_outbox WHERE message_id=?), (SELECT COUNT(*) FROM unified_auth_session WHERE credential_id=? AND session_state='REVOKED')")
        .bind(operation.as_bytes().as_slice()).bind(operation.as_bytes().as_slice()).bind(f.credential.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!((audits, events, revoked), (1, 1, 2));
}
