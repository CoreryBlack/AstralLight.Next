//! Exact Gateway adapter for unified self-context and rule-set detail reads.
//!
//! JWT verification establishes the signed identity candidate only. The
//! receiving authority must independently re-read current session, card and
//! authorization facts before it returns a successful business response.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_common::{
    config::JwtTokenProfile,
    unified_gateway::{
        encode_unified_gateway_headers, parse_unified_rule_set_collection_path,
        parse_unified_rule_set_detail_path, parse_unified_user_card_detail_path,
        unified_gateway_body_digest, UnifiedAccessVerifier, UnifiedGatewayContext,
        UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_DETAIL_ROUTE,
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

/// The verifier, upstream address and signing key are supplied by deployment,
/// not chosen by the HTTP caller. No general request signing API is exposed.
pub struct UnifiedSelfReadGateway {
    verifier: UnifiedAccessVerifier,
    gateway_secret: Vec<u8>,
    path: String,
    upstream: reqwest::Url,
    client: reqwest::Client,
}

impl UnifiedSelfReadGateway {
    pub fn new(
        profile: &JwtTokenProfile,
        gateway_secret: Vec<u8>,
        upstream_base: &str,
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
        let mut upstream =
            reqwest::Url::parse(upstream_base).map_err(|_| UnifiedSelfReadConfigurationError)?;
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
            return Err(UnifiedSelfReadConfigurationError);
        }
        upstream.set_path(&path);
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(35))
            .build()
            .map_err(|_| UnifiedSelfReadConfigurationError)?;
        Ok(Self {
            verifier: UnifiedAccessVerifier::new(profile)
                .map_err(|_| UnifiedSelfReadConfigurationError)?,
            gateway_secret,
            path,
            upstream,
            client,
        })
    }

    /// Route the configured self-context and canonical protected detail reads.
    pub fn router(self: Arc<Self>) -> Router {
        let path = self.path.clone();
        Router::new()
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
    let (parts, body) = request.into_parts();
    if parts.method != axum::http::Method::GET
        || parts.uri.path_and_query().map(|value| value.as_str()) != Some(path.as_str())
        || !matches!(tokio::time::timeout(Duration::from_secs(10), to_bytes(body, 1)).await, Ok(Ok(body)) if body.is_empty())
    {
        return status(StatusCode::BAD_REQUEST);
    }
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
    let verified = match gateway.verifier.verify(token) {
        Ok(verified) => verified,
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    let now_ms: i64 = match SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| value.as_millis().try_into().ok())
    {
        Some(now) => now,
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
        audience: "trustgraph".into(),
        method: "GET".into(),
        path_and_query: path.clone(),
        body_digest: unified_gateway_body_digest(b""),
        operation_id: None,
        issued_at_ms: now_ms,
    };
    let headers = match encode_unified_gateway_headers(&gateway.gateway_secret, &context) {
        Ok(headers) => headers,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let uri = match path.parse::<axum::http::Uri>() {
        Ok(uri) => uri,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    let mut upstream_url = gateway.upstream.clone();
    upstream_url.set_path(uri.path());
    upstream_url.set_query(uri.query());
    let mut upstream = match gateway
        .client
        .get(upstream_url)
        .headers(headers)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            tracing::error!(
                is_timeout = error.is_timeout(),
                is_connect = error.is_connect(),
                is_body = error.is_body(),
                is_request = error.is_request(),
                is_decode = error.is_decode(),
                error = %error.without_url(),
                "unified self-read upstream request failed"
            );
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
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
