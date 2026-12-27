use super::*;
use astral_sdk_contracts::{
    SignedUnifiedAuthorizationRequest, SignedUnifiedSdkBusinessReadRequest, MAX_REQUEST_BODY_BYTES,
    MAX_UNIFIED_SDK_READ_RESPONSE_BYTES, UNIFIED_SDK_READ_EXECUTION_PATH,
};
use axum::{body::to_bytes, extract::State, http::header::AUTHORIZATION, routing::post, Router};
use std::{sync::Arc, time::Duration};

use std::{
    num::NonZeroU64,
    sync::atomic::{AtomicU8, AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::{
    verify_unified_gateway_headers, ObservedGatewayRequest, UnifiedAccessClaims, UNIFIED_ACCESS_TYP,
};
use astral_sdk_contracts::{
    ExternalSubject, ResourceOperation, UnifiedAuthorizationRequest, UnifiedResourceFacts,
    UnifiedWriteIntent, UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
};
use axum::http::{
    header::{HeaderValue, ACCEPT_ENCODING},
    Request,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use tower::ServiceExt;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

fn profile() -> JwtTokenProfile {
    JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        ),
        kid: "unified-test-key".into(),
        issuer: "identity".into(),
        audience: "gateway".into(),
        expiry_seconds: 600,
        ..Default::default()
    }
}

fn bearer(profile: &JwtTokenProfile) -> String {
    let now = now_ms() / 1_000;
    let claims = UnifiedAccessClaims {
        claims_version: 1,
        issuer: profile.issuer.clone(),
        audience: profile.audience.clone(),
        user_id: id(1),
        token_id: id(2),
        session_id: id(3),
        family_id: id(4),
        identity_card_id: id(5),
        user_card_id: id(6),
        user_card_tenant_id: id(7),
        session_version: NonZeroU64::new(8).unwrap(),
        session_epoch: NonZeroU64::new(9).unwrap(),
        token_use: "ACCESS".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now - 5,
        nbf: now - 5,
        exp: now + 60,
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(UNIFIED_ACCESS_TYP.into());
    header.kid = Some(profile.kid.clone());
    encode(
        &header,
        &claims,
        &EncodingKey::from_secret(profile.secret.as_bytes()),
    )
    .unwrap()
}

#[test]
fn injected_business_gateway_has_explicit_authority_and_isolated_wire_fixture() {
    let profile = profile();
    let secret = uuid::Uuid::new_v4().to_string().into_bytes();
    let loopback = format!("http://{}:4321/", std::net::Ipv4Addr::LOCALHOST);
    assert!(crate::CandidateUnifiedSdkBusinessGateway::new(
        &profile,
        secret.clone(),
        Router::new(),
    )
    .is_ok());
    assert!(crate::CandidateUnifiedSdkBusinessGateway::new(
        &profile,
        secret,
        crate::GatewayTarget::loopback_fixture(&loopback).unwrap(),
    )
    .is_ok());
    assert!(crate::GatewayTarget::loopback_fixture("http://example.test/").is_err());
}

fn request() -> SignedUnifiedAuthorizationRequest {
    SignedUnifiedAuthorizationRequest {
        request: UnifiedAuthorizationRequest {
            schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
            app_id: "sample_app".into(),
            key_id: "app_key".into(),
            manifest_digest: "a".repeat(64),
            manifest_revision: "revision-1".into(),
            request_id: "request-1".into(),
            nonce: "AQEBAQEBAQEBAQEBAQEBAQ".into(),
            timestamp_ms: now_ms(),
            session_token_id: id(2).to_string(),
            subject: ExternalSubject {
                issuer: "issuer.example".into(),
                subject: "subject-1".into(),
            },
            method: "GET".into(),
            path: "/items/7".into(),
            action: "read".into(),
            operation_id: "operation-1".into(),
            facts: UnifiedResourceFacts {
                resource_type: "item".into(),
                target_id: "7".into(),
                external_tenant_id: "tenant-1".into(),
                owner: None,
                revision: 1,
                operation: ResourceOperation::Object,
            },
        },
        // Gateway only binds these bytes. App signature verification belongs
        // to the independently configured receiving authority.
        signature: "unverified-at-gateway".into(),
    }
}

fn read_request() -> SignedUnifiedSdkBusinessReadRequest {
    SignedUnifiedSdkBusinessReadRequest {
        authorization: request(),
        execution_signature: "unverified-at-gateway".into(),
    }
}

fn inbound(token: &str, body: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(UNIFIED_SDK_READ_EXECUTION_PATH)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap()
}

struct Upstream {
    secret: Vec<u8>,
    expected: Vec<u8>,
    calls: AtomicUsize,
    mode: AtomicU8,
}

async fn mock_upstream(State(state): State<Arc<Upstream>>, request: Request<Body>) -> Response {
    state.calls.fetch_add(1, Ordering::SeqCst);
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, MAX_REQUEST_BODY_BYTES).await.unwrap();
    assert_eq!(body.as_ref(), state.expected);
    assert!(parts.headers.get(AUTHORIZATION).is_none());
    assert!(parts.headers.get("x-user-id").is_none());
    assert_eq!(
        parts.headers.get(ACCEPT_ENCODING).unwrap(),
        &HeaderValue::from_static("identity")
    );
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: parts.method.as_str(),
        path_and_query: parts.uri.path_and_query().unwrap().as_str(),
        body: &body,
        operation_id: None,
    };
    let verified = verify_unified_gateway_headers(
        &state.secret,
        &parts.headers,
        &observed,
        now_ms() as i64,
        30_000,
        MAX_REQUEST_BODY_BYTES,
    )
    .unwrap();
    assert_eq!(verified.context().identity.user_id, id(1));
    assert_eq!(verified.context().identity.identity_card_id, id(5));
    assert_eq!(verified.context().identity.user_card_id, id(6));
    assert_eq!(verified.context().token_id, id(2));
    let mode = state.mode.load(Ordering::SeqCst);
    if mode == 9 {
        tokio::time::sleep(Duration::from_millis(10_500)).await;
    }
    match mode {
        1 => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_ENCODING, "gzip")
            .body(Body::from("not-a-valid-decision"))
            .unwrap(),
        2 => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(vec![
                b' ';
                MAX_UNIFIED_SDK_READ_RESPONSE_BYTES + 1
            ]))
            .unwrap(),
        3 => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "https://example.test/")
            .body(Body::empty())
            .unwrap(),
        4 => Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header("x-authorization-audit-id", id(10).to_string())
            .body(Body::empty())
            .unwrap(),
        5 => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_TYPE, "text/plain")
            .body(Body::from("{}"))
            .unwrap(),
        6 => Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Body::empty())
            .unwrap(),
        7 => Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header("x-authorization-audit-id", id(10).to_string())
            .header(CONTENT_TYPE, "application/json")
            .header(CACHE_CONTROL, "no-store")
            .body(Body::from("{}"))
            .unwrap(),
        8 => Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header("x-authorization-audit-id", id(10).to_string())
            .header("x-authorization-audit-id", id(11).to_string())
            .body(Body::empty())
            .unwrap(),
        9 | 10 => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header("x-authorization-audit-id", id(10).to_string())
            .body(Body::from("{\"candidate\":true}"))
            .unwrap(),
        _ => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from("{\"candidate\":true}"))
            .unwrap(),
    }
}

async fn setup(
    profile: &JwtTokenProfile,
    body: Vec<u8>,
) -> (Router, Arc<Upstream>, tokio::task::JoinHandle<()>) {
    let mut secret = Vec::new();
    secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    let state = Arc::new(Upstream {
        secret: secret.clone(),
        expected: body,
        calls: AtomicUsize::new(0),
        mode: AtomicU8::new(10),
    });
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = Router::new()
        .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(mock_upstream))
        .with_state(state.clone());
    let task = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    let gateway = Arc::new(
        UnifiedSdkGateway::new(
            profile,
            secret,
            crate::GatewayTarget::loopback_fixture(&format!("http://{address}/")).unwrap(),
        )
        .unwrap(),
    );
    (gateway.read_execution_router(), state, task)
}

#[tokio::test]
async fn recovery_gateway_binds_exact_lookup_and_preserves_pending_audit_id() {
    use astral_sdk_contracts::{
        UnifiedSdkBusinessRecoveryLookup, UnifiedSdkBusinessRecoveryRequest,
        UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
    };
    let profile = profile();
    let token = bearer(&profile);
    let lookup = UnifiedSdkBusinessRecoveryLookup {
        app_id: "sample_app".into(),
        operation_id: "operation-1".into(),
    };
    let query = UnifiedSdkBusinessRecoveryRequest::new(
        lookup,
        &"1".repeat(64),
        &"2".repeat(64),
        *uuid::Uuid::new_v4().as_bytes(),
    )
    .unwrap();
    let body = serde_json::to_vec(&query).unwrap();
    let mut secret = Vec::new();
    secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    let state = Arc::new(Upstream {
        secret: secret.clone(),
        expected: body.clone(),
        calls: AtomicUsize::new(0),
        mode: AtomicU8::new(0),
    });
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = Router::new()
        .route(UNIFIED_SDK_BUSINESS_RECOVERY_PATH, post(mock_upstream))
        .with_state(state.clone());
    let task = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    let gateway = Arc::new(
        UnifiedSdkGateway::new(
            &profile,
            secret,
            crate::GatewayTarget::loopback_fixture(&format!("http://{address}/")).unwrap(),
        )
        .unwrap(),
    );
    let router = gateway.recovery_router();
    let build = |value: Vec<u8>, bearer_value: &str| {
        Request::builder()
            .method("POST")
            .uri(UNIFIED_SDK_BUSINESS_RECOVERY_PATH)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {bearer_value}"))
            .body(Body::from(value))
            .unwrap()
    };
    let response = router
        .clone()
        .oneshot(build(body.clone(), &token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(state.calls.load(Ordering::SeqCst), 1);
    let bad = br#"{"appId":"../bad","operationId":"operation-1"}"#.to_vec();
    assert_eq!(
        router
            .clone()
            .oneshot(build(bad, &token))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        router
            .clone()
            .oneshot(build(body.clone(), "invalid"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(state.calls.load(Ordering::SeqCst), 1);
    state.mode.store(4, Ordering::SeqCst);
    let pending = router.oneshot(build(body, &token)).await.unwrap();
    assert_eq!(pending.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        pending.headers()["x-authorization-audit-id"],
        id(10).to_string()
    );
    task.abort();
}

#[tokio::test]
async fn business_read_gateway_requires_read_session_and_success_audit() {
    use astral_sdk_contracts::{
        SignedUnifiedSdkBusinessReadRequest, UNIFIED_SDK_READ_EXECUTION_PATH,
    };
    let profile = profile();
    let token = bearer(&profile);
    let signed = SignedUnifiedSdkBusinessReadRequest::sign(
        &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        request().request,
    )
    .unwrap();
    let body = serde_json::to_vec(&signed).unwrap();
    let mut secret = Vec::new();
    secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    let state = Arc::new(Upstream {
        secret: secret.clone(),
        expected: body.clone(),
        calls: AtomicUsize::new(0),
        mode: AtomicU8::new(0),
    });
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = Router::new()
        .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(mock_upstream))
        .with_state(state.clone());
    let task = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    let gateway = Arc::new(
        UnifiedSdkGateway::new(
            &profile,
            secret,
            crate::GatewayTarget::loopback_fixture(&format!("http://{address}/")).unwrap(),
        )
        .unwrap(),
    );
    let router = gateway.read_execution_router();
    let inbound = |value: Vec<u8>| {
        Request::builder()
            .method("POST")
            .uri(UNIFIED_SDK_READ_EXECUTION_PATH)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(value))
            .unwrap()
    };
    assert_eq!(
        router
            .clone()
            .oneshot(inbound(serde_json::to_vec(&signed.authorization).unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let mut write = signed.clone();
    write.authorization.request.method = "POST".into();
    assert_eq!(
        router
            .clone()
            .oneshot(inbound(serde_json::to_vec(&write).unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let mut wrong_session = signed;
    wrong_session.authorization.request.session_token_id = id(11).to_string();
    assert_eq!(
        router
            .clone()
            .oneshot(inbound(serde_json::to_vec(&wrong_session).unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(state.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        router
            .clone()
            .oneshot(inbound(body.clone()))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    state.mode.store(10, Ordering::SeqCst);
    let response = router.oneshot(inbound(body)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["x-authorization-audit-id"],
        id(10).to_string()
    );
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(state.calls.load(Ordering::SeqCst), 2);
    task.abort();
}

#[tokio::test]
async fn execution_gateway_binds_exact_body_and_original_session() {
    use astral_sdk_contracts::{
        SignedUnifiedWriteBundle, UnifiedSdkWriteExecution, UNIFIED_SDK_WRITE_EXECUTION_PATH,
    };
    let profile = profile();
    let token = bearer(&profile);
    let mut write = request().request;
    write.method = "POST".into();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let bundle = SignedUnifiedWriteBundle::sign(
        &signer,
        UnifiedWriteIntent::from_actual(write.clone(), b"owner-write", b"if-match:1").unwrap(),
    )
    .unwrap();
    let execution = UnifiedSdkWriteExecution::new(bundle, b"owner-write", b"if-match:1").unwrap();
    let body = serde_json::to_vec(&execution).unwrap();
    let mut secret = Vec::new();
    secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    let state = Arc::new(Upstream {
        secret: secret.clone(),
        expected: body.clone(),
        calls: AtomicUsize::new(0),
        mode: AtomicU8::new(0),
    });
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = Router::new()
        .route(UNIFIED_SDK_WRITE_EXECUTION_PATH, post(mock_upstream))
        .with_state(state.clone());
    let task = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    let gateway = Arc::new(
        UnifiedSdkGateway::new(
            &profile,
            secret,
            crate::GatewayTarget::loopback_fixture(&format!("http://{address}/")).unwrap(),
        )
        .unwrap(),
    );
    let router = gateway.execution_router();
    let inbound = |body: Vec<u8>| {
        Request::builder()
            .method("POST")
            .uri(UNIFIED_SDK_WRITE_EXECUTION_PATH)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body))
            .unwrap()
    };
    let mut mixed = execution.clone();
    mixed.bundle.write.intent.request.operation_id = "different-op".into();
    assert_eq!(
        router
            .clone()
            .oneshot(inbound(serde_json::to_vec(&mixed).unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let mut altered = serde_json::to_value(&execution).unwrap();
    altered["bodyBase64"] = "dGFtcGVy".into();
    assert_eq!(
        router
            .clone()
            .oneshot(inbound(serde_json::to_vec(&altered).unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    write.session_token_id = id(11).to_string();
    let other = SignedUnifiedWriteBundle::sign(
        &signer,
        UnifiedWriteIntent::from_actual(write, b"owner-write", b"if-match:1").unwrap(),
    )
    .unwrap();
    let other = UnifiedSdkWriteExecution::new(other, b"owner-write", b"if-match:1").unwrap();
    assert_eq!(
        router
            .clone()
            .oneshot(inbound(serde_json::to_vec(&other).unwrap()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(state.calls.load(Ordering::SeqCst), 0);
    let response = router.clone().oneshot(inbound(body.clone())).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(state.calls.load(Ordering::SeqCst), 1);
    state.mode.store(7, Ordering::SeqCst);
    let denied = router.oneshot(inbound(body)).await.unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(denied.headers()["x-sdk-operation-id"], "operation-1");
    assert_eq!(
        denied.headers()["x-authorization-audit-id"],
        id(10).to_string()
    );
    task.abort();
}

#[tokio::test]
async fn binds_verified_dual_card_session_to_exact_request_bytes() {
    let profile = profile();
    let token = bearer(&profile);
    let body = serde_json::to_vec_pretty(&read_request()).unwrap();
    let (router, state, task) = setup(&profile, body.clone()).await;
    let mut request = inbound(&token, body);
    request
        .headers_mut()
        .insert("x-user-id", "forged".parse().unwrap());
    request
        .headers_mut()
        .insert("x-gateway-context-user-id", "forged".parse().unwrap());
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(
        to_bytes(response.into_body(), 100).await.unwrap(),
        "{\"candidate\":true}"
    );
    assert_eq!(state.calls.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn forwards_a_business_response_after_a_slow_authority_read() {
    let profile = profile();
    let token = bearer(&profile);
    let body = serde_json::to_vec(&read_request()).unwrap();
    let (router, state, task) = setup(&profile, body.clone()).await;
    state.mode.store(9, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let response = router.oneshot(inbound(&token, body)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(started.elapsed() >= Duration::from_secs(10));
    assert_eq!(state.calls.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn rejects_mismatched_or_ambiguous_requests_before_forwarding() {
    let profile = profile();
    let token = bearer(&profile);
    let body = serde_json::to_vec(&read_request()).unwrap();
    let (router, state, task) = setup(&profile, body.clone()).await;
    let mut requests = Vec::new();
    requests.push((
        inbound(&token, serde_json::to_vec(&request()).unwrap()),
        StatusCode::BAD_REQUEST,
    ));
    let mut retired = inbound(&token, body.clone());
    *retired.uri_mut() = "/main/api/v1/integrations/authorization-decisions"
        .parse()
        .unwrap();
    assert_eq!(
        router.clone().oneshot(retired).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );

    let mut duplicate = inbound(&token, body.clone());
    duplicate
        .headers_mut()
        .append(AUTHORIZATION, "Bearer second".parse().unwrap());
    requests.push((duplicate, StatusCode::UNAUTHORIZED));
    requests.push((inbound("invalid", body.clone()), StatusCode::UNAUTHORIZED));
    let mut duplicate = inbound(&token, body.clone());
    duplicate
        .headers_mut()
        .append(CONTENT_TYPE, "application/json".parse().unwrap());
    requests.push((duplicate, StatusCode::BAD_REQUEST));
    let mut compressed = inbound(&token, body.clone());
    compressed
        .headers_mut()
        .insert(CONTENT_ENCODING, "gzip".parse().unwrap());
    requests.push((compressed, StatusCode::BAD_REQUEST));
    let mut query = inbound(&token, body.clone());
    *query.uri_mut() = format!("{UNIFIED_SDK_READ_EXECUTION_PATH}?extra=1")
        .parse()
        .unwrap();
    requests.push((query, StatusCode::BAD_REQUEST));
    let mut wrong_token = read_request();
    wrong_token.authorization.request.session_token_id = id(9).to_string();
    requests.push((
        inbound(&token, serde_json::to_vec(&wrong_token).unwrap()),
        StatusCode::BAD_REQUEST,
    ));
    let mut unsigned_write_body = read_request();
    unsigned_write_body.authorization.request.method = "POST".into();
    unsigned_write_body.authorization.request.action = "write".into();
    requests.push((
        inbound(&token, serde_json::to_vec(&unsigned_write_body).unwrap()),
        StatusCode::BAD_REQUEST,
    ));
    let mut stale = read_request();
    stale.authorization.request.timestamp_ms -= 60_000;
    requests.push((
        inbound(&token, serde_json::to_vec(&stale).unwrap()),
        StatusCode::BAD_REQUEST,
    ));
    let mut legacy = serde_json::to_value(read_request()).unwrap();
    legacy["authorization"]["request"]["facts"]["external_domain_id"] = "legacy".into();
    requests.push((
        inbound(&token, serde_json::to_vec(&legacy).unwrap()),
        StatusCode::BAD_REQUEST,
    ));
    requests.push((
        inbound(&token, vec![b' '; MAX_REQUEST_BODY_BYTES + 1]),
        StatusCode::BAD_REQUEST,
    ));
    requests.push((inbound(&token, b"{".to_vec()), StatusCode::BAD_REQUEST));
    for (request, expected) in requests {
        assert_eq!(
            router.clone().oneshot(request).await.unwrap().status(),
            expected
        );
    }
    assert_eq!(state.calls.load(Ordering::SeqCst), 0);
    task.abort();
}

#[tokio::test]
async fn rejects_unbounded_compressed_or_redirected_upstream_responses() {
    let profile = profile();
    let token = bearer(&profile);
    let body = serde_json::to_vec(&read_request()).unwrap();
    let (router, state, task) = setup(&profile, body.clone()).await;
    for mode in [1, 2, 3, 5, 6, 8] {
        state.mode.store(mode, Ordering::SeqCst);
        let response = router
            .clone()
            .oneshot(inbound(&token, body.clone()))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "mode={mode}"
        );
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
    state.mode.store(4, Ordering::SeqCst);
    let response = router.clone().oneshot(inbound(&token, body)).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.headers()["x-authorization-audit-id"],
        id(10).to_string()
    );
    state.mode.store(7, Ordering::SeqCst);
    let response = router
        .oneshot(inbound(&token, state.expected.clone()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()["x-authorization-audit-id"],
        id(10).to_string()
    );
    assert_eq!(state.calls.load(Ordering::SeqCst), 8);
    task.abort();
}

#[test]
fn configuration_rejects_untrusted_targets_and_reused_secret() {
    let profile = profile();
    for target in [
        "http://example.test/",
        "http://localhost/",
        "http://127.0.0.1/prefix",
        "http://127.0.0.1/?query=1",
        "https://user@example.test/",
    ] {
        assert!(crate::GatewayTarget::loopback_fixture(target).is_err());
    }
    assert!(
        UnifiedSdkGateway::new(&profile, profile.secret.as_bytes().to_vec(), Router::new())
            .is_err()
    );
}
