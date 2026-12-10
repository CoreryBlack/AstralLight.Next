//! Candidate exact forwarding for unified SDK requests.
//!
//! This router is deliberately not installed in the unified runtime until the
//! receiving authority, mappings, replay guard and decision audit are ready.
//! The Gateway signature authenticates the transported session and exact bytes;
//! it does not authenticate the app, establish a live session or grant access.

use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_common::{
    config::JwtTokenProfile,
    unified_gateway::{
        encode_unified_gateway_headers, unified_gateway_body_digest, UnifiedAccessVerifier,
        UnifiedGatewayContext,
    },
};
use astral_sdk_contracts::{
    SignedUnifiedAuthorizationRequest, SignedUnifiedWriteBundle, AUTHORIZATION_PATH,
    MAX_REQUEST_BODY_BYTES, MAX_REQUEST_CLOCK_SKEW_MS, MAX_RESPONSE_BODY_BYTES,
};
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{
        header::{ACCEPT_ENCODING, AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
        HeaderMap, Method, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Router,
};

mod execution;
mod read_execution;
mod recovery;

#[derive(Debug, thiserror::Error)]
#[error("invalid unified SDK Gateway configuration")]
pub(crate) struct UnifiedSdkGatewayError;

pub(crate) struct UnifiedSdkGateway {
    verifier: UnifiedAccessVerifier,
    secret: Vec<u8>,
    upstream: reqwest::Url,
    recovery_upstream: reqwest::Url,
    recovery_capacity: tokio::sync::Semaphore,
    execution_upstream: reqwest::Url,
    execution_capacity: tokio::sync::Semaphore,
    read_execution_upstream: reqwest::Url,
    read_execution_capacity: tokio::sync::Semaphore,
    client: reqwest::Client,
}

impl UnifiedSdkGateway {
    pub(crate) fn new(
        profile: &JwtTokenProfile,
        secret: Vec<u8>,
        upstream_base: &str,
    ) -> Result<Self, UnifiedSdkGatewayError> {
        if !(32..=1024).contains(&secret.len())
            || (!profile.secret.is_empty() && profile.secret.as_bytes() == secret)
        {
            return Err(UnifiedSdkGatewayError);
        }
        let mut upstream =
            reqwest::Url::parse(upstream_base).map_err(|_| UnifiedSdkGatewayError)?;
        let loopback = upstream
            .host_str()
            .and_then(|host| {
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .ok()
            })
            .is_some_and(|ip| ip.is_loopback());
        if !matches!(upstream.scheme(), "http" | "https")
            || upstream.host().is_none()
            || (upstream.scheme() == "http" && !loopback)
            || !upstream.username().is_empty()
            || upstream.password().is_some()
            || upstream.path() != "/"
            || upstream.query().is_some()
            || upstream.fragment().is_some()
        {
            return Err(UnifiedSdkGatewayError);
        }
        let mut recovery_upstream = upstream.clone();
        recovery_upstream.set_path(astral_sdk_contracts::UNIFIED_SDK_BUSINESS_RECOVERY_PATH);
        let mut execution_upstream = upstream.clone();
        execution_upstream.set_path(astral_sdk_contracts::UNIFIED_SDK_WRITE_EXECUTION_PATH);
        let mut read_execution_upstream = upstream.clone();
        read_execution_upstream.set_path(astral_sdk_contracts::UNIFIED_SDK_READ_EXECUTION_PATH);
        upstream.set_path(AUTHORIZATION_PATH);
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .connect_timeout(Duration::from_secs(3))
            // Leave a small transport margin inside the signed request's
            // bounded freshness window. The authority may reject sooner.
            .timeout(Duration::from_millis(MAX_REQUEST_CLOCK_SKEW_MS - 1_000))
            .build()
            .map_err(|_| UnifiedSdkGatewayError)?;
        Ok(Self {
            verifier: UnifiedAccessVerifier::new(profile).map_err(|_| UnifiedSdkGatewayError)?,
            secret,
            upstream,
            recovery_upstream,
            recovery_capacity: tokio::sync::Semaphore::new(32),
            execution_upstream,
            execution_capacity: tokio::sync::Semaphore::new(8),
            read_execution_upstream,
            read_execution_capacity: tokio::sync::Semaphore::new(8),
            client,
        })
    }

    /// Building this router does not attach it to any runtime or listener.
    pub(crate) fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(AUTHORIZATION_PATH, post(forward))
            .with_state(self)
    }
}

fn one_json_header(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let valid = values
        .next()
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == "application/json");
    valid && values.next().is_none()
}

fn identity_encoding_only(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_ENCODING).iter();
    !values
        .next()
        .is_some_and(|value| value.as_bytes() != b"identity")
        && values.next().is_none()
}

async fn forward(State(gateway): State<Arc<UnifiedSdkGateway>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|value| value.as_str()) != Some(AUTHORIZATION_PATH)
        || !one_json_header(&parts.headers)
        || !identity_encoding_only(&parts.headers)
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut auth = parts.headers.get_all(AUTHORIZATION).iter();
    let bearer = auth
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty());
    if auth.next().is_some() {
        return status(StatusCode::UNAUTHORIZED);
    }
    let Some(verified) = bearer.and_then(|token| gateway.verifier.verify(token).ok()) else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(body, MAX_REQUEST_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let Some(now_ms) = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from(now.as_millis()).ok())
    else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let signed = match serde_json::from_slice::<SignedUnifiedAuthorizationRequest>(&body) {
        Ok(signed) if matches!(signed.request.method.as_str(), "GET" | "HEAD") => signed,
        Ok(_) => return status(StatusCode::BAD_REQUEST),
        Err(_) => match serde_json::from_slice::<SignedUnifiedWriteBundle>(&body) {
            Ok(bundle)
                if bundle.authorization.request == bundle.write.intent.request
                    && bundle.write.intent.validate().is_ok() =>
            {
                bundle.authorization
            }
            _ => return status(StatusCode::BAD_REQUEST),
        },
    };
    if signed.request.validate_at(now_ms).is_err()
        || signed.request.session_token_id != verified.claims().token_id.to_string()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let Ok(issued_at_ms) = i64::try_from(now_ms) else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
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
        method: "POST".into(),
        path_and_query: AUTHORIZATION_PATH.into(),
        body_digest: unified_gateway_body_digest(&body),
        // This is a decision request, not a business write. Its external
        // operation ID is bound inside the MAC-protected body.
        operation_id: None,
        issued_at_ms,
    };
    let headers = match encode_unified_gateway_headers(&gateway.secret, &context) {
        Ok(headers) => headers,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let upstream = match gateway
        .client
        .post(gateway.upstream.clone())
        .headers(headers)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT_ENCODING, "identity")
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    forward_upstream_response(upstream).await
}

async fn forward_upstream_response(upstream: reqwest::Response) -> Response {
    forward_upstream_response_with_limit(upstream, MAX_RESPONSE_BODY_BYTES, false).await
}

/// Preserve a bounded signed business DENY exactly. SDKs still verify its
/// signature; a Gateway header alone is never proof of a durable denial.
async fn forward_business_response(
    mut upstream: reqwest::Response,
    limit: usize,
    require_success_audit: bool,
) -> Response {
    if upstream.status() != StatusCode::FORBIDDEN {
        return forward_upstream_response_with_limit(upstream, limit, require_success_audit).await;
    }
    let mut values = upstream
        .headers()
        .get_all("x-authorization-audit-id")
        .iter();
    let audit = values
        .next()
        .filter(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse::<AuthorizationId>().ok())
                .is_some_and(|id| id.as_bytes() != &[0; 16])
        })
        .cloned();
    if values.next().is_some()
        || audit.is_none()
        || !one_json_header(upstream.headers())
        || !identity_encoding_only(upstream.headers())
    {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut cache = upstream.headers().get_all(CACHE_CONTROL).iter();
    if cache.next().and_then(|v| v.to_str().ok()) != Some("no-store") || cache.next().is_some() {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    const MAX_DENIAL_BYTES: usize = 8192;
    if upstream
        .content_length()
        .is_some_and(|v| v > MAX_DENIAL_BYTES as u64)
    {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut body = Vec::new();
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= MAX_DENIAL_BYTES.saturating_sub(body.len()) => {
                body.extend_from_slice(&chunk)
            }
            Ok(None) if !body.is_empty() => break,
            _ => return status(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::FORBIDDEN;
    response.headers_mut().insert(
        CONTENT_TYPE,
        "application/json".parse().expect("static header"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
        .headers_mut()
        .insert("x-authorization-audit-id", audit.expect("checked above"));
    response
}

async fn forward_upstream_response_with_limit(
    mut upstream: reqwest::Response,
    limit: usize,
    require_success_audit: bool,
) -> Response {
    let code = upstream.status();
    if code != StatusCode::OK {
        let mut values = upstream
            .headers()
            .get_all("x-authorization-audit-id")
            .iter();
        let audit_id = values.next().filter(|value| {
            value
                .to_str()
                .ok()
                .and_then(|text| text.parse::<AuthorizationId>().ok())
                .is_some_and(|id| id.as_bytes() != &[0; 16])
        });
        let audit_id = if values.next().is_none() {
            audit_id
        } else {
            None
        };
        // A definitive denial requires an audit ID. Its presence alone does
        // not prove durability: the receiving authority must establish that.
        if code == StatusCode::FORBIDDEN && audit_id.is_none() {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
        let mut response = status(
            if matches!(
                code,
                StatusCode::BAD_REQUEST
                    | StatusCode::UNAUTHORIZED
                    | StatusCode::FORBIDDEN
                    | StatusCode::CONFLICT
                    | StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::SERVICE_UNAVAILABLE
            ) {
                code
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
        );
        if let Some(value) = audit_id {
            response
                .headers_mut()
                .insert("x-authorization-audit-id", value.clone());
        }
        return response;
    }
    let audit_id = if require_success_audit {
        let mut values = upstream
            .headers()
            .get_all("x-authorization-audit-id")
            .iter();
        let value = values
            .next()
            .filter(|value| {
                value
                    .to_str()
                    .ok()
                    .and_then(|text| text.parse::<AuthorizationId>().ok())
                    .is_some_and(|id| id.as_bytes() != &[0; 16])
            })
            .cloned();
        if values.next().is_some() || value.is_none() {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
        value
    } else {
        None
    };
    if !one_json_header(upstream.headers())
        || !identity_encoding_only(upstream.headers())
        || upstream
            .content_length()
            .is_some_and(|length| length > limit as u64)
    {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut body = Vec::new();
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= limit.saturating_sub(body.len()) => {
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            _ => return status(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
    let mut response = Response::new(Body::from(body));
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

fn status(code: StatusCode) -> Response {
    let mut response = code.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}

#[cfg(test)]
mod tests;
