//! Exact Gateway adapter for unified self-context and rule-set detail reads.
//!
//! JWT verification establishes the signed identity candidate only. The
//! receiving authority must independently re-read current session, card and
//! authorization facts before it returns a successful business response.

use std::{sync::Arc, time::Duration};

use astral_common::middleware::monitor_routes;
use astral_common::{
    config::JwtTokenProfile,
    unified_gateway::{
        parse_unified_rule_set_collection_path, parse_unified_rule_set_detail_path,
        parse_unified_user_card_detail_path, unified_gateway_body_digest, UnifiedAccessVerifier,
        UnifiedGatewayContext, UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_DETAIL_ROUTE,
        UNIFIED_USER_CARD_DETAIL_ROUTE,
    },
};
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER},
        StatusCode,
    },
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_RULE_SET_RESPONSE_BYTES: usize = 512 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("invalid unified self-read Gateway configuration")]
pub struct UnifiedSelfReadConfigurationError;

/// The verifier, authority and signing key are supplied by deployment,
/// not chosen by the HTTP caller. No general request signing API is exposed.
pub struct UnifiedSelfReadGateway {
    verifier: UnifiedAccessVerifier,
    gateway_secret: Vec<u8>,
    path: String,
    authority: crate::GatewayTarget,
}

impl UnifiedSelfReadGateway {
    pub fn new(
        profile: &JwtTokenProfile,
        gateway_secret: Vec<u8>,
        authority: impl Into<crate::GatewayTarget>,
        path: String,
    ) -> Result<Self, UnifiedSelfReadConfigurationError> {
        if !(32..=1024).contains(&gateway_secret.len())
            || (!profile.secret.is_empty() && profile.secret.as_bytes() == gateway_secret)
            || !path.starts_with("/main/api/v1/")
            || path.len() > 1024
            || !path.split('/').skip(1).all(|segment| {
                !segment.is_empty()
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
        {
            return Err(UnifiedSelfReadConfigurationError);
        }
        Ok(Self {
            verifier: UnifiedAccessVerifier::new(profile)
                .map_err(|_| UnifiedSelfReadConfigurationError)?,
            gateway_secret,
            path,
            authority: authority.into(),
        })
    }

    pub(super) fn security_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/api/v1/auth/mfa/status",
                axum::routing::get(forward_security),
            )
            .route(
                "/api/v1/auth/mfa/verify",
                axum::routing::post(forward_security),
            )
            .route(
                "/api/v1/auth/mfa/enable",
                axum::routing::post(forward_security),
            )
            .route(
                "/api/v1/auth/mfa/disable",
                axum::routing::post(forward_security),
            )
            .route(
                "/api/v1/auth/mfa/recovery-codes",
                axum::routing::post(forward_security),
            )
            .with_state(self)
    }

    /// Exercise the same in-process dispatch as run_hosted in isolated tests.
    #[cfg(feature = "test-support")]
    pub fn hosted_read_fixture(self: Arc<Self>) -> Router {
        astral_common::unified_runtime::scoped_requests(crate::hosted::on_clock(
            self.router(),
            Arc::new(crate::hosted::fixture_time),
        ))
    }

    /// Route the configured self-context and canonical protected detail reads.
    pub fn router(self: Arc<Self>) -> Router {
        let path = self.path.clone();
        let mut router = Router::new();
        for route in monitor_routes::ROUTES {
            router = router.route(
                &format!("{}{}", monitor_routes::PREFIX, route.path),
                axum::routing::on(route.operation.filter(), forward_monitor),
            );
        }
        router
            .route(&path, get(forward_self_read))
            .route(
                UNIFIED_RULE_SET_CREATION_PATH,
                get(forward_rule_set_collection),
            )
            .route(UNIFIED_RULE_SET_DETAIL_ROUTE, get(forward_rule_set_read))
            .route(UNIFIED_USER_CARD_DETAIL_ROUTE, get(forward_user_card_read))
            .with_state(self)
    }
}

async fn forward_security(
    State(gateway): State<Arc<UnifiedSelfReadGateway>>,
    request: Request,
) -> Response {
    if request.uri().query().is_some()
        || !matches!(
            (request.method().as_str(), request.uri().path()),
            ("GET", "/api/v1/auth/mfa/status")
                | ("POST", "/api/v1/auth/mfa/verify")
                | ("POST", "/api/v1/auth/mfa/enable")
                | ("POST", "/api/v1/auth/mfa/disable")
                | ("POST", "/api/v1/auth/mfa/recovery-codes")
        )
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let write = request.method() == axum::http::Method::POST;
    forward_protected(gateway, request, write).await
}

async fn forward_monitor(
    State(gateway): State<Arc<UnifiedSelfReadGateway>>,
    request: Request,
) -> Response {
    let Some(route) = monitor_routes::operation(request.uri().path(), request.method().as_str())
    else {
        return status(StatusCode::BAD_REQUEST);
    };
    forward_protected(gateway, request, route.operation.method() != "GET").await
}

async fn forward_protected(
    gateway: Arc<UnifiedSelfReadGateway>,
    request: Request,
    write: bool,
) -> Response {
    let path = request.uri().path_and_query().unwrap().as_str().to_owned();
    let operation_id = if write {
        if request.uri().query().is_some() {
            return status(StatusCode::BAD_REQUEST);
        }
        let mut ids = request.headers().get_all("x-operation-id").iter();
        let Some(id) = ids
            .next()
            .and_then(|v| v.to_str().ok()?.parse::<AuthorizationId>().ok())
            .filter(|id| id.as_bytes() != &[0; 16] && ids.next().is_none())
        else {
            return status(StatusCode::BAD_REQUEST);
        };
        Some(id)
    } else {
        None
    };
    let mut response = forward_bound(
        gateway,
        request,
        path,
        monitor_routes::MAX_RESPONSE,
        true,
        operation_id,
    )
    .await;
    if let Some(id) = operation_id {
        response.headers_mut().insert(
            "x-operation-id",
            id.to_string().parse().expect("canonical UUID"),
        );
    }
    response
}

async fn forward_self_read(
    State(gateway): State<Arc<UnifiedSelfReadGateway>>,
    request: Request,
) -> Response {
    let path = gateway.path.clone();
    forward_read(gateway, request, path, MAX_RESPONSE_BYTES, false).await
}

async fn forward_rule_set_read(
    State(gateway): State<Arc<UnifiedSelfReadGateway>>,
    request: Request,
) -> Response {
    let Some(path) = request.uri().path_and_query().map(|value| value.as_str()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    if astral_common::unified_gateway::parse_rule_set_review(path).is_some() {
        let path = path.to_owned();
        return forward_read(gateway, request, path, 4 * 1024 * 1024, false).await;
    }
    if parse_unified_rule_set_detail_path(path).is_none() {
        return status(StatusCode::BAD_REQUEST);
    }
    let path = path.to_owned();
    forward_read(gateway, request, path, MAX_RULE_SET_RESPONSE_BYTES, false).await
}

async fn forward_user_card_read(
    State(gateway): State<Arc<UnifiedSelfReadGateway>>,
    request: Request,
) -> Response {
    let Some(path) = request.uri().path_and_query().map(|value| value.as_str()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    if parse_unified_user_card_detail_path(path).is_none() {
        return status(StatusCode::BAD_REQUEST);
    }
    let path = path.to_owned();
    forward_read(gateway, request, path, MAX_RESPONSE_BYTES, true).await
}

async fn forward_rule_set_collection(
    State(gateway): State<Arc<UnifiedSelfReadGateway>>,
    request: Request,
) -> Response {
    let Some(path) = request.uri().path_and_query().map(|value| value.as_str()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    if parse_unified_rule_set_collection_path(path).is_none() {
        return status(StatusCode::BAD_REQUEST);
    }
    let path = path.to_owned();
    forward_read(gateway, request, path, MAX_RULE_SET_RESPONSE_BYTES, false).await
}

async fn forward_read(
    gateway: Arc<UnifiedSelfReadGateway>,
    request: Request,
    path: String,
    max_response_bytes: usize,
    require_audit_id: bool,
) -> Response {
    forward_bound(
        gateway,
        request,
        path,
        max_response_bytes,
        require_audit_id,
        None,
    )
    .await
}

async fn forward_bound(
    gateway: Arc<UnifiedSelfReadGateway>,
    request: Request,
    path: String,
    max_response_bytes: usize,
    require_audit_id: bool,
    operation_id: Option<AuthorizationId>,
) -> Response {
    #[cfg(feature = "test-support")]
    tracing::event!(name: "gateway_request", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let (parts, body) = request.into_parts();
    if (operation_id.is_none() && parts.method != axum::http::Method::GET)
        || parts.uri.path_and_query().map(|value| value.as_str()) != Some(path.as_str())
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let limit = if operation_id.is_some() {
        monitor_routes::MAX_BODY
    } else {
        1
    };
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, limit)).await {
        Ok(Ok(body)) if operation_id.is_some() || body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let mut values = parts.headers.get_all(AUTHORIZATION).iter();
    let Some(Ok(value)) = values.next().map(|value| value.to_str()) else {
        return status(StatusCode::UNAUTHORIZED);
    };
    if values.next().is_some() {
        return status(StatusCode::UNAUTHORIZED);
    }
    let Some(token) = value
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
    else {
        return status(StatusCode::UNAUTHORIZED);
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "jwt", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let verified = match gateway.verifier.verify(token) {
        Ok(verified) => verified,
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "claims", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let now_ms: i64 = match crate::hosted::request_time() {
        Some(time) => time.issued,
        None => return status(StatusCode::SERVICE_UNAVAILABLE),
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
        audience: if path.starts_with("/api/v1/auth/mfa/") {
            "identity"
        } else {
            "trustgraph"
        }
        .into(),
        method: parts.method.to_string(),
        path_and_query: path.clone(),
        body_digest: unified_gateway_body_digest(&body),
        operation_id,
        issued_at_ms: now_ms,
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "gateway_sign", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let headers = match gateway.authority.signed(&gateway.gateway_secret, context) {
        Ok(headers) => headers,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "upstream_url", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let uri = match path.parse::<axum::http::Uri>() {
        Ok(uri) => uri,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "to_authority", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let mut upstream = match gateway
        .authority
        .send(parts.method, uri, headers, body)
        .await
    {
        Ok(response) => response,
        Err(()) => {
            tracing::error!("unified self-read authority unavailable");
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "gateway_headers", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let upstream_status = upstream.status();
    if matches!(
        upstream_status,
        StatusCode::FORBIDDEN | StatusCode::SERVICE_UNAVAILABLE
    ) {
        let mut response = status(upstream_status);
        if upstream_status == StatusCode::SERVICE_UNAVAILABLE {
            let mut hints = upstream.headers().get_all(RETRY_AFTER).iter();
            if (path == gateway.path
                || parse_unified_rule_set_detail_path(&path).is_some()
                || parse_unified_rule_set_collection_path(&path).is_some())
                && hints.next().is_some_and(|v| v == "1")
                && hints.next().is_none()
            {
                response
                    .headers_mut()
                    .insert(RETRY_AFTER, axum::http::HeaderValue::from_static("1"));
            } else {
                tracing::error!("unified self-read upstream returned service unavailable");
            }
        }
        if let Some(value) = upstream.headers().get("x-authorization-audit-id") {
            if value
                .to_str()
                .ok()
                .and_then(|text| text.parse::<AuthorizationId>().ok())
                .is_some()
            {
                response
                    .headers_mut()
                    .insert("x-authorization-audit-id", value.clone());
            }
        }
        return response;
    }
    if (path.starts_with(monitor_routes::PREFIX) || path.starts_with("/api/v1/auth/mfa/"))
        && matches!(
            upstream_status,
            StatusCode::BAD_REQUEST
                | StatusCode::NOT_FOUND
                | StatusCode::CONFLICT
                | StatusCode::UNPROCESSABLE_ENTITY
        )
    {
        return status(upstream_status);
    }
    if upstream_status != StatusCode::OK
        || upstream
            .content_length()
            .is_some_and(|length| length > max_response_bytes as u64)
    {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut audit_values = upstream
        .headers()
        .get_all("x-authorization-audit-id")
        .iter();
    let audit_id = audit_values
        .next()
        .filter(|value| {
            value
                .to_str()
                .ok()
                .and_then(|text| text.parse::<AuthorizationId>().ok())
                .is_some_and(|id| id.as_bytes() != &[0; 16])
        })
        .cloned();
    if audit_values.next().is_some() || (require_audit_id && audit_id.is_none()) {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    // Never forward a partial body. A known, bounded length avoids repeated
    // copies for large rule-set details. Single-frame responses stay shared.
    #[cfg(feature = "test-support")]
    tracing::event!(name: "upstream_body", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let expected = upstream.content_length().map(|n| n as usize);
    let mut first = None;
    let mut body = Vec::new();
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) => {
                if let Some(previous) = first.take() {
                    let previous: axum::body::Bytes = previous;
                    body.reserve_exact(expected.unwrap_or(previous.len()).min(max_response_bytes));
                    body.extend_from_slice(&previous);
                }
                if chunk.len() > max_response_bytes.saturating_sub(body.len()) {
                    return status(StatusCode::SERVICE_UNAVAILABLE);
                }
                if body.is_empty() {
                    first = Some(chunk);
                } else {
                    body.extend_from_slice(&chunk);
                }
            }
            Ok(None) => break,
            _ => return status(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
    #[cfg(feature = "test-support")]
    tracing::event!(name: "gateway_response", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let bytes = first.unwrap_or_else(|| body.into());
    if expected.is_some_and(|n| n != bytes.len()) {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        CONTENT_TYPE,
        "application/json".parse().expect("static header"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    if let Some(audit_id) = audit_id {
        response
            .headers_mut()
            .insert("x-authorization-audit-id", audit_id);
    }
    #[cfg(feature = "test-support")]
    tracing::event!(name: "to_client", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    response
}

fn status(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}

#[cfg(test)]
mod tests;
