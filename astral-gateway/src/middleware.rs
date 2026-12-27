//! Shared header sanitization and single-node memory session authentication.
use axum::{
    body::Body,
    extract::Request,
    http::{HeaderName, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
/// 内部身份头列表（客户端伪造的可能来源）
const INTERNAL_AUTH_HEADERS: &[&str] = &[
    "x-user-id",
    "x-card-id",
    "x-domain-id",
    "x-tenant-id",
    "x-identity-card-id",
    "x-user-card-id",
    "x-identity-domain-id",
    "x-identity-tenant-id",
    "x-user-card-domain-id",
    "x-user-card-tenant-id",
    "x-token-id",
    "x-claims-version",
    "x-user-roles",
    "x-action-codes",
    "x-token-use",
    "x-principal-kind",
    "x-template-id",
    "x-gateway-auth",
    "x-gateway-ts",
    "x-gateway-signature",
    "x-original-path",
    "x-permissions-truncated",
    "x-perms-ref",
    "x-org-id",
    "x-tenant-status",
    // 对齐 Java GatewayIdentityHeaders.HAS_REQUIRED_HEADER / REQUIRED_PERMISSION_HEADER
    // （JwtGlobalFilter INTERNAL_IDENTITY_HEADERS 共 19 项；此前 Rust 缺这 2 项，
    //  客户端可伪造这两头诱导下游信任权限要求标记）
    "x-has-required",
    "x-required-permission",
    "x-resource-owner-id",
    // Resource ownership is an authorization fact, not a client-controlled identity header.
    // Gateway strips it before forwarding; protected services must derive it authoritatively.
    "x-internal-service",
    "x-internal-service-ts",
    "x-internal-service-signature",
];

/// Return true for client-controlled authentication, identity, or gateway
/// headers. The prefix checks keep newly-added security headers fail-closed.
/// memory—v1: Classify client-controlled credentials and internal identity headers.
pub(crate) fn is_sensitive_auth_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "authorization"
        || name.starts_with("x-user-")
        || name.starts_with("x-card-")
        || name.starts_with("x-identity-")
        || name.starts_with("x-token-")
        || name.starts_with("x-principal-")
        || name.starts_with("x-action-")
        || name.starts_with("x-permission-")
        || name.starts_with("x-gateway-")
        || name.starts_with("x-internal-")
        || name.starts_with("x-tenant-")
        || name.starts_with("x-resource-")
        || name == "forwarded"
        || matches!(
            name.as_str(),
            "x-claims-version"
                | "x-domain-id"
                | "x-tenant-id"
                | "x-template-id"
                | "x-tenant-status"
                | "x-original-path"
                | "cookie"
                | "x-perms-ref"
                | "x-permissions-truncated"
                | "x-org-id"
                | "x-has-required"
                | "x-required-permission"
                | "x-resource-owner-id"
                | "x-internal-service"
        )
}

pub(crate) fn is_proxy_forbidden_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    is_sensitive_auth_header(&name)
        || matches!(
            name.as_str(),
            "connection"
                | "host"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-protocol"
                | "x-forwarded-for"
                | "x-forwarded-host"
                | "x-forwarded-proto"
        )
}

/// memory—v1: Remove untrusted identity fields before authentication.
pub async fn sanitize_internal_auth_headers(mut req: Request, next: Next) -> Response {
    let headers = req.headers_mut();
    for name in INTERNAL_AUTH_HEADERS {
        headers.remove(*name);
    }
    let names: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str() != "authorization" && is_sensitive_auth_header(name.as_str()))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
    next.run(req).await
}

/// memory—v1: Authenticate an opaque memory—v1 access session for in-process dispatch.
///
/// Accepted only on access routes of the composed process, whose dispatcher then
/// rechecks the credential and binds the same session to the request's root
/// scope. No legacy identity header is injected: identity reaches the engine
/// only through the bound session facts. Unknown, malformed, expired or revoked
/// credentials are 401; an unavailable authority is 503. There is no fallback to
/// the JWT decoder, the MySQL session path or client-supplied identity.
async fn memory_v1_session_authentication(
    req: Request,
    next: Next,
    path: &str,
    credential: &str,
) -> Response {
    // A memory—v1 session cannot cross a network hop: only the composed process
    // can bind it to a request root, so other Gateway modes reject it.
    let verification = match req.extensions().get::<crate::proxy::InProcessTargets>() {
        Some(targets) => targets.session_verifier().verify_now(credential),
        None => {
            return json_error(
                req.method().as_str(),
                path,
                request_trace_id(&req),
                401,
                "memory-v1 sessions require the in-process composition",
                "UNAUTHORIZED",
                "AUTHENTICATION_REQUIRED",
            )
        }
    };
    match verification {
        Ok(_) => next.run(req).await,
        Err(astral_authorization_root::memory_v1_session_authority::MemoryV1SessionAuthorityError::Unavailable) => {
            json_error(
                req.method().as_str(),
                path,
                request_trace_id(&req),
                503,
                "Session authority unavailable",
                "SERVICE_UNAVAILABLE",
                "AUTH_STATE_UNAVAILABLE",
            )
        }
        Err(_) => json_error(
            req.method().as_str(),
            path,
            request_trace_id(&req),
            401,
            "Invalid, expired or revoked session",
            "UNAUTHORIZED",
            "AUTHENTICATION_REQUIRED",
        ),
    }
}

/// The composed gateway only accepts the opaque credential of this process.
pub(super) async fn memory_session_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let login = req.method() == Method::POST && path == "/api/v1/auth/sessions";
    let mut auth_values = req.headers().get_all("authorization").iter();
    let first_auth = auth_values.next();
    if auth_values.next().is_some() || first_auth.is_some_and(|value| value.to_str().is_err()) {
        return json_error(
            req.method().as_str(),
            &path,
            request_trace_id(&req),
            401,
            "Invalid Authorization header",
            "UNAUTHORIZED",
            "AUTHENTICATION_REQUIRED",
        );
    }
    let auth_header = first_auth.and_then(|value| value.to_str().ok());
    let token = match auth_header {
        Some(header) => match header
            .strip_prefix("Bearer ")
            .filter(|value| !value.trim().is_empty())
        {
            Some(value) => value.trim(),
            None => {
                return json_error(
                    req.method().as_str(),
                    &path,
                    request_trace_id(&req),
                    401,
                    "Invalid Authorization header",
                    "UNAUTHORIZED",
                    "AUTHENTICATION_REQUIRED",
                )
            }
        },
        None if login => {
            return next.run(req).await;
        }
        None => {
            return json_error(
                req.method().as_str(),
                &path,
                request_trace_id(&req),
                401,
                "missing token",
                "UNAUTHORIZED",
                "AUTHENTICATION_REQUIRED",
            )
        }
    };

    if login
        || !astral_authorization_root::memory_v1_session_authority::is_memory_v1_credential(token)
    {
        return json_error(
            req.method().as_str(),
            &path,
            request_trace_id(&req),
            401,
            "This route does not accept this credential",
            "UNAUTHORIZED",
            "TOKEN_ROUTE_MISMATCH",
        );
    }
    let credential = token.to_owned();
    memory_v1_session_authentication(req, next, &path, &credential).await
}

fn json_error(
    method: &str,
    path: &str,
    trace_id: Option<&str>,
    status: u16,
    message: &str,
    error_type: &str,
    reason: &str,
) -> Response {
    let trace_id = trace_id.map(str::to_string).unwrap_or_else(|| {
        format!(
            "req-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        )
    });
    let body = serde_json::json!({
        "code": status,
        "message": message,
        "traceId": trace_id,
        "requestPath": path,
        "requestMethod": method,
        "errorType": error_type,
        "decision": reason,
        "reasonCode": reason,
    });
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header("X-Trace-Id", &trace_id)
        .header("Content-Type", "application/json;charset=UTF-8")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// 读取请求关联标识。
fn request_trace_id(req: &Request) -> Option<&str> {
    req.headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_common::config::AppConfig;
    use axum::http::HeaderValue;

    // memory—v1: Exercise the real sanitizer before any identity can be injected.
    #[tokio::test]
    async fn sanitizer_removes_all_forged_variants_and_keeps_bearer() {
        use axum::{middleware, routing::get, Router};
        use tower::ServiceExt;

        let app = Router::new()
            .route(
                "/",
                get(|headers: axum::http::HeaderMap| async move {
                    assert!(!headers.contains_key("x-user-id"));
                    assert!(!headers.contains_key("x-user-future"));
                    assert!(!headers.contains_key("x-internal-future"));
                    assert!(!headers.contains_key("x-tenant-future"));
                    assert!(!headers.contains_key("cookie"));
                    assert_eq!(headers.get("authorization").unwrap(), "Bearer credential");
                    assert_eq!(headers.get("accept-language").unwrap(), "en");
                    StatusCode::NO_CONTENT
                }),
            )
            .layer(middleware::from_fn(sanitize_internal_auth_headers));
        let request = Request::builder()
            .uri("/")
            .header("X-User-Id", "one")
            .header("x-user-id", "two")
            .header("X-User-Future", "forged")
            .header("X-Internal-Future", "forged")
            .header("X-Tenant-Future", "forged")
            .header("Cookie", "session=secret")
            .header("Authorization", "Bearer credential")
            .header("Accept-Language", "en")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
    }

    // memory—v1: Public and protected routes reject ambiguous credentials and bare OPTIONS.
    #[tokio::test]
    async fn authentication_rejects_ambiguous_headers_and_uncredentialed_options() {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;

        let config = AppConfig::default();
        let app = Router::new()
            .route(
                "/api/v1/auth/sessions",
                any(|| async { StatusCode::NO_CONTENT }),
            )
            .route("/protected", any(|| async { StatusCode::NO_CONTENT }))
            .route_layer(middleware::from_fn(memory_session_middleware))
            .with_state(config);
        let duplicate = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/sessions")
            .header("authorization", "Bearer one")
            .header("authorization", "Bearer two")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(duplicate).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let invalid = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/sessions")
            .header("authorization", HeaderValue::from_bytes(&[0xff]).unwrap())
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(invalid).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let options = Request::builder()
            .method(Method::OPTIONS)
            .uri("/protected")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(options).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    // memory—v1: The outer CORS layer still answers valid browser preflights.
    #[tokio::test]
    async fn cors_preflight_completes_before_authentication() {
        use axum::{middleware, routing::any, Router};
        use tower::ServiceExt;
        use tower_http::cors::{Any, CorsLayer};

        let config = AppConfig::default();
        let app = Router::new()
            .route("/protected", any(|| async { StatusCode::NO_CONTENT }))
            .route_layer(middleware::from_fn(memory_session_middleware))
            .layer(
                CorsLayer::new()
                    .allow_origin(Any)
                    .allow_methods(Any)
                    .allow_headers(Any),
            )
            .with_state(config);
        let request = Request::builder()
            .method(Method::OPTIONS)
            .uri("/protected")
            .header("origin", "https://example.test")
            .header("access-control-request-method", "GET")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response
            .headers()
            .contains_key("access-control-allow-origin"));
    }

    #[test]
    fn sensitive_header_filter_preserves_business_headers() {
        assert!(is_proxy_forbidden_header("x-claims-version"));
        assert!(is_proxy_forbidden_header("x-user-custom"));
        assert!(is_proxy_forbidden_header("authorization"));
        assert!(!is_proxy_forbidden_header("content-type"));
        assert!(!is_proxy_forbidden_header("accept"));
        assert!(!is_proxy_forbidden_header("idempotency-key"));
        assert!(!is_proxy_forbidden_header("x-request-id"));
    }
}
