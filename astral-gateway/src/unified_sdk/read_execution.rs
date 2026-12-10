//! Candidate fixed-path forwarding for a protected SDK business read.
use super::{
    forward_business_response, identity_encoding_only, one_json_header, status, UnifiedSdkGateway,
};
use astral_common::unified_gateway::{
    encode_unified_gateway_headers, unified_gateway_body_digest, UnifiedGatewayContext,
};
use astral_sdk_contracts::{
    SignedUnifiedSdkBusinessReadRequest, MAX_REQUEST_BODY_BYTES,
    MAX_UNIFIED_SDK_READ_RESPONSE_BYTES, UNIFIED_SDK_READ_EXECUTION_PATH,
};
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
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

impl UnifiedSdkGateway {
    pub(crate) fn read_execution_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(forward_read))
            .with_state(self)
    }
}

async fn forward_read(State(gateway): State<Arc<UnifiedSdkGateway>>, request: Request) -> Response {
    let Ok(_permit) = gateway.read_execution_capacity.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|v| v.as_str()) != Some(UNIFIED_SDK_READ_EXECUTION_PATH)
        || !one_json_header(&parts.headers)
        || !identity_encoding_only(&parts.headers)
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut auth = parts.headers.get_all(AUTHORIZATION).iter();
    let bearer = auth
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty());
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
        Ok(Ok(value)) if !value.is_empty() => value,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let signed: SignedUnifiedSdkBusinessReadRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    let Some(now) = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|v| u64::try_from(v.as_millis()).ok())
    else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    if !matches!(signed.authorization.request.method.as_str(), "GET" | "HEAD")
        || signed.authorization.request.validate_at(now).is_err()
        || signed.authorization.request.session_token_id != verified.claims().token_id.to_string()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let request_id = signed.authorization.request.request_id.clone();
    let Ok(issued_at_ms) = i64::try_from(now) else {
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
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH.into(),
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
        .post(gateway.read_execution_upstream.clone())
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
    let mut response =
        forward_business_response(upstream, MAX_UNIFIED_SDK_READ_RESPONSE_BYTES, true).await;
    if response.status() == StatusCode::FORBIDDEN {
        let Ok(value) = request_id.parse() else {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        };
        response.headers_mut().insert("x-sdk-request-id", value);
    }
    response
}
