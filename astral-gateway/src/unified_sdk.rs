//! Candidate exact forwarding for unified SDK requests.
//!
//! The Gateway signature authenticates the transported session and exact bytes;
//! it does not authenticate the app, establish a live session or grant access.

use astral_common::{config::JwtTokenProfile, unified_gateway::UnifiedAccessVerifier};
use astral_sdk_contracts::MAX_RESPONSE_BODY_BYTES;
use astral_types::unified_authorization::AuthorizationId;
use axum::body::Body;
use axum::{
    http::{
        header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
        HeaderMap, StatusCode,
    },
    response::{IntoResponse, Response},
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
    recovery_capacity: tokio::sync::Semaphore,
    execution_capacity: tokio::sync::Semaphore,
    read_execution_capacity: tokio::sync::Semaphore,
    authority: crate::GatewayTarget,
}

impl UnifiedSdkGateway {
    pub(crate) fn new(
        profile: &JwtTokenProfile,
        secret: Vec<u8>,
        authority: impl Into<crate::GatewayTarget>,
    ) -> Result<Self, UnifiedSdkGatewayError> {
        if !(32..=1024).contains(&secret.len())
            || (!profile.secret.is_empty() && profile.secret.as_bytes() == secret)
        {
            return Err(UnifiedSdkGatewayError);
        }
        Ok(Self {
            verifier: UnifiedAccessVerifier::new(profile).map_err(|_| UnifiedSdkGatewayError)?,
            secret,
            recovery_capacity: tokio::sync::Semaphore::new(32),
            execution_capacity: tokio::sync::Semaphore::new(8),
            read_execution_capacity: tokio::sync::Semaphore::new(8),
            authority: authority.into(),
        })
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

async fn forward_upstream_response(upstream: crate::hosted::Reply) -> Response {
    forward_upstream_response_with_limit(upstream, MAX_RESPONSE_BODY_BYTES, false).await
}

/// Preserve a bounded signed business DENY exactly. SDKs still verify its
/// signature; a Gateway header alone is never proof of a durable denial.
async fn forward_business_response(
    mut upstream: crate::hosted::Reply,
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
    mut upstream: crate::hosted::Reply,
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
