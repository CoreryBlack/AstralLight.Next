//! Candidate forwarding for one signed SDK business write; not auto-mounted.
use super::{
    forward_business_response, identity_encoding_only, one_json_header, status, UnifiedSdkGateway,
};
use astral_common::unified_gateway::{
    encode_unified_gateway_headers, unified_gateway_body_digest, UnifiedGatewayContext,
};
use astral_sdk_contracts::{
    UnifiedSdkWriteExecution, MAX_UNIFIED_WRITE_TRANSPORT_BYTES, UNIFIED_SDK_WRITE_EXECUTION_PATH,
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
    /// Host must explicitly select and secure the matching trusted owner.
    pub(crate) fn execution_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_WRITE_EXECUTION_PATH, post(forward_execution))
            .with_state(self)
    }
}

async fn forward_execution(
    State(gateway): State<Arc<UnifiedSdkGateway>>,
    request: Request,
) -> Response {
    let Ok(_permit) = gateway.execution_capacity.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|v| v.as_str()) != Some(UNIFIED_SDK_WRITE_EXECUTION_PATH)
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
        to_bytes(body, MAX_UNIFIED_WRITE_TRANSPORT_BYTES),
    )
    .await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let execution: UnifiedSdkWriteExecution = match serde_json::from_slice(&body) {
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
    if execution.decode_inputs().is_err()
        || execution
            .bundle
            .authorization
            .request
            .validate_at(now)
            .is_err()
        || execution.bundle.authorization.request.session_token_id
            != verified.claims().token_id.to_string()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    // Only attach the operation selected from the already bound request;
    // never forward a caller-supplied response correlation header.
    let operation_id = execution.bundle.authorization.request.operation_id.clone();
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
        path_and_query: UNIFIED_SDK_WRITE_EXECUTION_PATH.into(),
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
        .post(gateway.execution_upstream.clone())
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
    let mut response = forward_business_response(
        upstream,
        astral_sdk_contracts::MAX_RESPONSE_BODY_BYTES,
        false,
    )
    .await;
    if response.status() == StatusCode::FORBIDDEN {
        let Ok(value) = operation_id.parse() else {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        };
        response.headers_mut().insert("x-sdk-operation-id", value);
    }
    response
}
