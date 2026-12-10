//! Explicit candidate Gateway forwarding for a historical SDK observation.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::{
    encode_unified_gateway_headers, unified_gateway_body_digest, UnifiedGatewayContext,
};
use astral_sdk_contracts::{UnifiedSdkBusinessRecoveryRequest, UNIFIED_SDK_BUSINESS_RECOVERY_PATH};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{
        header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE},
        Method, StatusCode,
    },
    response::Response,
    routing::post,
    Router,
};

use super::{
    forward_upstream_response, identity_encoding_only, one_json_header, status, UnifiedSdkGateway,
};

const MAX_LOOKUP_BODY: usize = 4096;

impl UnifiedSdkGateway {
    /// Explicit injection only; no runtime mounts this route automatically.
    pub(crate) fn recovery_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_BUSINESS_RECOVERY_PATH, post(forward_recovery))
            .with_state(self)
    }
}

async fn forward_recovery(
    State(gateway): State<Arc<UnifiedSdkGateway>>,
    request: Request,
) -> Response {
    let Ok(_permit) = gateway.recovery_capacity.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|v| v.as_str())
            != Some(UNIFIED_SDK_BUSINESS_RECOVERY_PATH)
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
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, MAX_LOOKUP_BODY))
        .await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let lookup: UnifiedSdkBusinessRecoveryRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    if lookup.validate().is_err() {
        return status(StatusCode::BAD_REQUEST);
    }
    let Some(issued_at_ms) = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| i64::try_from(now.as_millis()).ok())
    else {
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
        path_and_query: UNIFIED_SDK_BUSINESS_RECOVERY_PATH.into(),
        body_digest: unified_gateway_body_digest(&body),
        operation_id: None,
        issued_at_ms,
    };
    let headers = match encode_unified_gateway_headers(&gateway.secret, &context) {
        Ok(value) => value,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let upstream = match gateway
        .client
        .post(gateway.recovery_upstream.clone())
        .headers(headers)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT_ENCODING, "identity")
        .body(body)
        .send()
        .await
    {
        Ok(value) => value,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    forward_upstream_response(upstream).await
}
