//! Exact authenticated Gateway forwarding for unified mutations.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_common::{
    config::JwtTokenProfile,
    unified_gateway::{
        encode_unified_gateway_headers, unified_gateway_body_digest, UnifiedAccessVerifier,
        UnifiedGatewayContext, MAX_UNIFIED_GOVERNANCE_BODY_BYTES, UNIFIED_GOVERNANCE_BATCH_PATH,
        UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
        UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
        UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY, UNIFIED_SDK_MAPPING_CHANGE_PATH,
        UNIFIED_SDK_MAPPING_RECONCILE_PATH, UNIFIED_USER_CARD_ISSUANCE_PATH,
        UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH, UNIFIED_USER_CREATION_MAX_BODY,
        UNIFIED_USER_CREATION_PATH, UNIFIED_USER_CREATION_RECONCILE_PATH,
    },
};
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE},
        Method, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use serde::Deserialize;

const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("invalid unified governance Gateway configuration")]
pub struct UnifiedGovernanceGatewayError;

pub struct UnifiedGovernanceGateway {
    verifier: UnifiedAccessVerifier,
    secret: Vec<u8>,
    upstream: reqwest::Url,
    client: reqwest::Client,
    target: MutationTarget,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MutationTarget {
    TrustGraph,
    Identity,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchIdentity {
    batch_id: AuthorizationId,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CardIssuanceIdentity {
    operation_id: AuthorizationId,
}

impl UnifiedGovernanceGateway {
    pub fn new(
        profile: &JwtTokenProfile,
        secret: Vec<u8>,
        upstream_base: &str,
    ) -> Result<Self, UnifiedGovernanceGatewayError> {
        Self::for_target(profile, secret, upstream_base, MutationTarget::TrustGraph)
    }

    /// Construct a separate exact-route forwarder to the Identity owner.
    pub fn new_identity(
        profile: &JwtTokenProfile,
        secret: Vec<u8>,
        upstream_base: &str,
    ) -> Result<Self, UnifiedGovernanceGatewayError> {
        Self::for_target(profile, secret, upstream_base, MutationTarget::Identity)
    }

    fn for_target(
        profile: &JwtTokenProfile,
        secret: Vec<u8>,
        upstream_base: &str,
        target: MutationTarget,
    ) -> Result<Self, UnifiedGovernanceGatewayError> {
        if !(32..=1024).contains(&secret.len())
            || (!profile.secret.is_empty() && profile.secret.as_bytes() == secret)
        {
            return Err(UnifiedGovernanceGatewayError);
        }
        let mut upstream =
            reqwest::Url::parse(upstream_base).map_err(|_| UnifiedGovernanceGatewayError)?;
        if !matches!(upstream.scheme(), "http" | "https")
            || upstream.host().is_none()
            || (upstream.scheme() == "http"
                && !upstream
                    .host_str()
                    .and_then(|host| host.parse::<std::net::IpAddr>().ok())
                    .is_some_and(|ip| ip.is_loopback()))
            || !upstream.username().is_empty()
            || upstream.password().is_some()
            || upstream.path() != "/"
            || upstream.query().is_some()
            || upstream.fragment().is_some()
        {
            return Err(UnifiedGovernanceGatewayError);
        }
        upstream.set_path(match target {
            MutationTarget::TrustGraph => UNIFIED_GOVERNANCE_BATCH_PATH,
            MutationTarget::Identity => UNIFIED_USER_CREATION_PATH,
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(35))
            .build()
            .map_err(|_| UnifiedGovernanceGatewayError)?;
        Ok(Self {
            verifier: UnifiedAccessVerifier::new(profile)
                .map_err(|_| UnifiedGovernanceGatewayError)?,
            secret,
            upstream,
            client,
            target,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_GOVERNANCE_BATCH_PATH, post(forward))
            .route(UNIFIED_GOVERNANCE_RECONCILE_PATH, post(forward))
            .route(UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH, post(forward))
            .route(UNIFIED_USER_CARD_ISSUANCE_PATH, post(forward))
            .route(UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH, post(forward))
            .route(UNIFIED_RULE_SET_CREATION_PATH, post(forward))
            .route(UNIFIED_RULE_SET_CREATION_RECONCILE_PATH, post(forward))
            .with_state(self)
    }

    /// Does not install the route into a running Gateway by itself.
    pub fn identity_creation_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_USER_CREATION_PATH, post(forward))
            .route(UNIFIED_USER_CREATION_RECONCILE_PATH, post(forward))
            .with_state(self)
    }

    /// Candidate adapter; deployment must explicitly install it only after
    /// the TrustGraph mapping owner and external writer fences are verified.
    pub fn sdk_mapping_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_MAPPING_CHANGE_PATH, post(forward))
            .route(UNIFIED_SDK_MAPPING_RECONCILE_PATH, post(forward))
            .with_state(self)
    }
}

async fn forward(
    State(gateway): State<Arc<UnifiedGovernanceGateway>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path_and_query().map(|value| value.as_str());
    if parts.method != Method::POST {
        return status(StatusCode::BAD_REQUEST);
    }
    let Some(
        path @ (UNIFIED_GOVERNANCE_BATCH_PATH
        | UNIFIED_GOVERNANCE_RECONCILE_PATH
        | UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH
        | UNIFIED_USER_CARD_ISSUANCE_PATH
        | UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH
        | UNIFIED_RULE_SET_CREATION_PATH
        | UNIFIED_RULE_SET_CREATION_RECONCILE_PATH
        | UNIFIED_SDK_MAPPING_CHANGE_PATH
        | UNIFIED_SDK_MAPPING_RECONCILE_PATH
        | UNIFIED_USER_CREATION_PATH
        | UNIFIED_USER_CREATION_RECONCILE_PATH),
    ) = path
    else {
        return status(StatusCode::BAD_REQUEST);
    };
    if (gateway.target == MutationTarget::Identity)
        != matches!(
            path,
            UNIFIED_USER_CREATION_PATH | UNIFIED_USER_CREATION_RECONCILE_PATH
        )
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut content_types = parts.headers.get_all(CONTENT_TYPE).iter();
    if content_types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
        || content_types.next().is_some()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut auth = parts.headers.get_all(AUTHORIZATION).iter();
    let token = auth
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty());
    if auth.next().is_some() {
        return status(StatusCode::UNAUTHORIZED);
    }
    let Some(token) = token else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let verified = match gateway.verifier.verify(token) {
        Ok(verified) => verified,
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    let body_limit = if path == UNIFIED_GOVERNANCE_BATCH_PATH
        || path == UNIFIED_GOVERNANCE_RECONCILE_PATH
        || path == UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH
    {
        MAX_UNIFIED_GOVERNANCE_BODY_BYTES
    } else if path == UNIFIED_SDK_MAPPING_CHANGE_PATH || path == UNIFIED_SDK_MAPPING_RECONCILE_PATH
    {
        UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY
    } else if matches!(
        path,
        UNIFIED_USER_CREATION_PATH | UNIFIED_USER_CREATION_RECONCILE_PATH
    ) {
        UNIFIED_USER_CREATION_MAX_BODY
    } else {
        4096
    };
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, body_limit)).await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let operation_id = if path == UNIFIED_GOVERNANCE_BATCH_PATH
        || path == UNIFIED_GOVERNANCE_RECONCILE_PATH
        || path == UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH
    {
        serde_json::from_slice::<BatchIdentity>(&body)
            .ok()
            .map(|value| value.batch_id)
    } else {
        serde_json::from_slice::<CardIssuanceIdentity>(&body)
            .ok()
            .map(|value| value.operation_id)
    };
    let Some(operation_id) = operation_id.filter(|id| id.as_bytes() != &[0; 16]) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let now_ms: i64 = match SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| value.as_millis().try_into().ok())
    {
        Some(now) => now,
        None => return unknown_with_operation(operation_id),
    };
    let claims = verified.claims();
    let token = verified.candidate_token_session();
    let context = UnifiedGatewayContext {
        identity: verified.candidate_identity(),
        session_id: claims.session_id,
        session_generation: claims.session_version,
        session_epoch: claims.session_epoch,
        token_id: claims.token_id,
        family_id: claims.family_id,
        token_expires_at: token.token_expires_at,
        token_digest: token.token_digest,
        audience: match gateway.target {
            MutationTarget::TrustGraph => "trustgraph",
            MutationTarget::Identity => "identity",
        }
        .into(),
        method: "POST".into(),
        path_and_query: path.into(),
        body_digest: unified_gateway_body_digest(&body),
        operation_id: Some(operation_id),
        issued_at_ms: now_ms,
    };
    let headers = match encode_unified_gateway_headers(&gateway.secret, &context) {
        Ok(headers) => headers,
        Err(_) => return unknown_with_operation(operation_id),
    };
    let mut upstream_url = gateway.upstream.clone();
    upstream_url.set_path(path);
    let mut upstream = match gateway
        .client
        .post(upstream_url)
        .headers(headers)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return unknown_with_operation(operation_id),
    };
    let code = upstream.status();
    if !matches!(
        code,
        StatusCode::OK
            | StatusCode::ACCEPTED
            | StatusCode::CREATED
            | StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::CONFLICT
            | StatusCode::SERVICE_UNAVAILABLE
    ) || upstream
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return unknown_with_operation(operation_id);
    }
    let mut safe_headers = Vec::new();
    for name in ["x-authorization-audit-id", "x-operation-id"] {
        if let Some(value) = upstream.headers().get(name) {
            let parsed = value
                .to_str()
                .ok()
                .and_then(|v| v.parse::<AuthorizationId>().ok());
            if parsed.is_some() && (name != "x-operation-id" || parsed == Some(operation_id)) {
                safe_headers.push((name, value.clone()));
            }
        }
    }
    let mut body = Vec::new();
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= MAX_RESPONSE_BYTES.saturating_sub(body.len()) => {
                body.extend_from_slice(&chunk)
            }
            Ok(None) => break,
            _ => return unknown_with_operation(operation_id),
        }
    }
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = code;
    response.headers_mut().insert(
        CONTENT_TYPE,
        "application/json".parse().expect("static header"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    for (name, value) in safe_headers {
        response.headers_mut().insert(name, value);
    }
    if code == StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(
            "x-operation-id",
            operation_id
                .to_string()
                .parse()
                .expect("canonical operation id"),
        );
    }
    response
}

fn unknown_with_operation(operation_id: AuthorizationId) -> Response {
    let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
    response.headers_mut().insert(
        "x-operation-id",
        operation_id
            .to_string()
            .parse()
            .expect("canonical operation id"),
    );
    response
}

fn status(code: StatusCode) -> Response {
    let mut response = code.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        num::NonZeroU64,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use astral_common::unified_gateway::{
        verify_unified_gateway_headers, ObservedGatewayRequest, UnifiedAccessClaims,
        UNIFIED_ACCESS_TYP,
    };
    use axum::http::Request;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use tower::ServiceExt;

    #[tokio::test]
    async fn mutation_routes_never_cross_service_targets() {
        let profile = JwtTokenProfile {
            algorithm: "HS256".into(),
            secret: format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            ),
            kid: "test".into(),
            issuer: "identity".into(),
            audience: "gateway".into(),
            expiry_seconds: 600,
            ..Default::default()
        };
        let identity = Arc::new(
            UnifiedGovernanceGateway::new_identity(
                &profile,
                vec![42; 32],
                &format!("http://{}:1/", std::net::Ipv4Addr::LOCALHOST),
            )
            .unwrap(),
        );
        let response = identity
            .router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(UNIFIED_GOVERNANCE_BATCH_PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let governance = Arc::new(
            UnifiedGovernanceGateway::new(
                &profile,
                vec![42; 32],
                &format!("http://{}:1/", std::net::Ipv4Addr::LOCALHOST),
            )
            .unwrap(),
        );
        let response = governance
            .identity_creation_router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(UNIFIED_USER_CREATION_PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn sdk_mapping_gateway_binds_exact_request_and_does_not_forward_client_identity() {
        struct Expected {
            operation: AuthorizationId,
            body: Vec<u8>,
            calls: AtomicUsize,
        }
        async fn upstream(
            State(expected): State<Arc<Expected>>,
            request: Request<Body>,
        ) -> Response {
            expected.calls.fetch_add(1, Ordering::SeqCst);
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY)
                .await
                .unwrap();
            assert_eq!(body.as_ref(), expected.body);
            assert!(parts.headers.get(AUTHORIZATION).is_none());
            assert!(parts.headers.get("x-user-id").is_none());
            let actual = ObservedGatewayRequest {
                audience: "trustgraph",
                method: "POST",
                path_and_query: parts.uri.path_and_query().unwrap().as_str(),
                body: &body,
                operation_id: Some(expected.operation),
            };
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            let verified = verify_unified_gateway_headers(
                &[42; 32],
                &parts.headers,
                &actual,
                now_ms,
                30_000,
                UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY,
            )
            .unwrap();
            assert_eq!(
                verified.context().identity.user_id,
                AuthorizationId::from_bytes([1; 16])
            );
            assert_eq!(
                verified.context().identity.identity_card_id,
                AuthorizationId::from_bytes([5; 16])
            );
            assert_eq!(
                verified.context().identity.user_card_id,
                AuthorizationId::from_bytes([6; 16])
            );
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(
                    "x-operation-id",
                    AuthorizationId::from_bytes([11; 16]).to_string(),
                )
                .body(Body::empty())
                .unwrap()
        }

        let profile = JwtTokenProfile {
            algorithm: "HS256".into(),
            secret: format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            ),
            kid: "test".into(),
            issuer: "identity".into(),
            audience: "gateway".into(),
            expiry_seconds: 600,
            ..Default::default()
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = UnifiedAccessClaims {
            claims_version: 1,
            issuer: profile.issuer.clone(),
            audience: profile.audience.clone(),
            user_id: AuthorizationId::from_bytes([1; 16]),
            token_id: AuthorizationId::from_bytes([2; 16]),
            session_id: AuthorizationId::from_bytes([3; 16]),
            family_id: AuthorizationId::from_bytes([4; 16]),
            identity_card_id: AuthorizationId::from_bytes([5; 16]),
            user_card_id: AuthorizationId::from_bytes([6; 16]),
            user_card_tenant_id: AuthorizationId::from_bytes([7; 16]),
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
        let bearer = encode(
            &header,
            &claims,
            &EncodingKey::from_secret(profile.secret.as_bytes()),
        )
        .unwrap();
        let operation = AuthorizationId::from_bytes([10; 16]);
        // This is larger than the unrelated 4 KiB governance paths, but within
        // the mapping owner's shared 8 KiB bound.
        let body = format!(
            r#"{{"operationId":"{operation}","padding":"{}"}}"#,
            "x".repeat(5000)
        )
        .into_bytes();
        let expected = Arc::new(Expected {
            operation,
            body: body.clone(),
            calls: AtomicUsize::new(0),
        });
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let upstream_task = tokio::spawn({
            let expected = expected.clone();
            async move {
                axum::serve(
                    listener,
                    Router::new()
                        .route(UNIFIED_SDK_MAPPING_CHANGE_PATH, post(upstream))
                        .route(UNIFIED_SDK_MAPPING_RECONCILE_PATH, post(upstream))
                        .with_state(expected),
                )
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
            }
        });
        let gateway = Arc::new(
            UnifiedGovernanceGateway::new(&profile, vec![42; 32], &format!("http://{address}/"))
                .unwrap(),
        )
        .sdk_mapping_router();
        let request = |path: &str, token: &str, body: Vec<u8>| {
            Request::builder()
                .method("POST")
                .uri(path)
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header("x-user-id", "forged")
                .header("x-gateway-context-user-id", "forged")
                .body(Body::from(body))
                .unwrap()
        };
        let response = gateway
            .clone()
            .oneshot(request(
                UNIFIED_SDK_MAPPING_CHANGE_PATH,
                &bearer,
                body.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get("x-operation-id").unwrap(),
            operation.to_string().as_str()
        );
        let response = gateway
            .clone()
            .oneshot(request(
                UNIFIED_SDK_MAPPING_RECONCILE_PATH,
                &bearer,
                body.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get("x-operation-id").unwrap(),
            operation.to_string().as_str()
        );
        let with_query = format!("{UNIFIED_SDK_MAPPING_CHANGE_PATH}?other=1");
        assert_eq!(
            gateway
                .clone()
                .oneshot(request(&with_query, &bearer, body.clone()))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            gateway
                .clone()
                .oneshot(request(
                    UNIFIED_SDK_MAPPING_CHANGE_PATH,
                    "invalid",
                    body.clone()
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            gateway
                .clone()
                .oneshot(request(
                    UNIFIED_SDK_MAPPING_CHANGE_PATH,
                    &bearer,
                    vec![b' '; UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY + 1]
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(expected.calls.load(Ordering::SeqCst), 2);
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), upstream_task)
            .await
            .unwrap()
            .unwrap();
        let disconnected = gateway
            .oneshot(request(UNIFIED_SDK_MAPPING_CHANGE_PATH, &bearer, body))
            .await
            .unwrap();
        assert_eq!(disconnected.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            disconnected.headers().get("x-operation-id").unwrap(),
            operation.to_string().as_str()
        );

        // The upstream consumes the exact request and then loses the reply;
        // Gateway must preserve the original id without assuming rollback.
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let expected_body = expected.body.clone();
        let lost_reply = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    let count = stream.read(&mut chunk).await.unwrap();
                    assert!(count > 0 && bytes.len() + count <= 32 * 1024);
                    bytes.extend_from_slice(&chunk[..count]);
                    if bytes
                        .windows(expected_body.len())
                        .any(|part| part == expected_body)
                    {
                        break;
                    }
                }
            })
            .await
            .unwrap();
        });
        let lost_gateway = Arc::new(
            UnifiedGovernanceGateway::new(&profile, vec![42; 32], &format!("http://{address}/"))
                .unwrap(),
        )
        .sdk_mapping_router();
        let response = lost_gateway
            .oneshot(request(
                UNIFIED_SDK_MAPPING_CHANGE_PATH,
                &bearer,
                expected.body.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get("x-operation-id").unwrap(),
            operation.to_string().as_str()
        );
        lost_reply.await.unwrap();
    }
}
