use std::{
    num::NonZeroU64,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::{
    verify_unified_gateway_headers, ObservedGatewayRequest, UnifiedAccessClaims, UNIFIED_ACCESS_TYP,
};
use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, Request, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use tower::ServiceExt;

use super::*;

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

struct UpstreamState {
    secret: Vec<u8>,
    include_audit: AtomicBool,
}

async fn signed_upstream(
    State(state): State<Arc<UpstreamState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path_and_query().unwrap().as_str();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: path,
        body: b"",
        operation_id: None,
    };
    let gateway =
        verify_unified_gateway_headers(&state.secret, &headers, &observed, now, 30_000, 1)
            .expect("the Gateway must sign the exact path and session");
    assert_eq!(gateway.context().identity.user_id, id(1));
    assert_eq!(gateway.context().identity.user_card_id, id(2));
    assert_eq!(parse_unified_user_card_detail_path(path), Some(id(3)));
    let mut response = (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response();
    if state.include_audit.load(Ordering::SeqCst) {
        response.headers_mut().insert(
            "x-authorization-audit-id",
            id(10).to_string().parse().unwrap(),
        );
    }
    response
}

#[tokio::test]
async fn user_card_route_binds_gateway_identity_and_exact_path() {
    let state = Arc::new(UpstreamState {
        secret: uuid::Uuid::new_v4().as_bytes().repeat(2),
        include_audit: AtomicBool::new(true),
    });
    let profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", uuid::Uuid::new_v4(), uuid::Uuid::new_v4()),
        kid: "access-test".into(),
        issuer: "identity-test".into(),
        audience: "gateway-test".into(),
        expiry_seconds: 120,
        ..Default::default()
    };
    let now = jsonwebtoken::get_current_timestamp();
    let claims = UnifiedAccessClaims {
        claims_version: 1,
        issuer: profile.issuer.clone(),
        audience: profile.audience.clone(),
        user_id: id(1),
        token_id: id(4),
        session_id: id(5),
        family_id: id(6),
        identity_card_id: id(7),
        user_card_id: id(2),
        user_card_tenant_id: id(8),
        session_version: NonZeroU64::new(1).unwrap(),
        session_epoch: NonZeroU64::new(1).unwrap(),
        token_use: "ACCESS".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now,
        nbf: now,
        exp: now + 60,
    };
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.typ = Some(UNIFIED_ACCESS_TYP.into());
    header.kid = Some(profile.kid.clone());
    let token = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(profile.secret.as_bytes()),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let context_path = astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH;
    let app = Router::new()
        .route(
            context_path,
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, [(RETRY_AFTER, "1")]) }),
        )
        .route(
            UNIFIED_RULE_SET_CREATION_PATH,
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, [(RETRY_AFTER, "1")]) }),
        )
        .route(
            UNIFIED_RULE_SET_DETAIL_ROUTE,
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, [(RETRY_AFTER, "1")]) }),
        )
        .route(UNIFIED_USER_CARD_DETAIL_ROUTE, get(signed_upstream))
        .with_state(state.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let gateway = Arc::new(
        UnifiedSelfReadGateway::new(
            &profile,
            state.secret.clone(),
            crate::GatewayTarget::loopback_fixture(&format!("http://{address}")).unwrap(),
            astral_common::unified_gateway::UNIFIED_SELF_CONTEXT_PATH.into(),
        )
        .unwrap(),
    )
    .router();
    for path in ["/api/v1/monitor/system-info", "/api/v1/monitor/metrics"] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = gateway.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "protected monitor path must require unified authentication: {path}"
        );
    }
    for path in [
        context_path.to_string(),
        format!("{UNIFIED_RULE_SET_CREATION_PATH}?after={}", id(11)),
        format!("/main/api/v1/rule-sets/{}", id(11)),
    ] {
        let cold = Request::builder()
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(RETRY_AFTER, "99")
            .body(Body::empty())
            .unwrap();
        let pending = gateway.clone().oneshot(cold).await.unwrap();
        assert_eq!(pending.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(pending.headers()[RETRY_AFTER], "1");
    }
    let path = format!("/main/api/v1/user-cards/{}", id(3));
    let request = Request::builder()
        .uri(&path)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header("x-gateway-context-user-id", id(9).to_string())
        .body(Body::empty())
        .unwrap();
    let response = gateway.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()["x-authorization-audit-id"],
        id(10).to_string()
    );
    state.include_audit.store(false, Ordering::SeqCst);
    let missing_audit = Request::builder()
        .uri(&path)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        gateway
            .clone()
            .oneshot(missing_audit)
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let invalid = Request::builder()
        .uri(format!("{path}?extra=1"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        gateway.oneshot(invalid).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    server.abort();
    let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
}
