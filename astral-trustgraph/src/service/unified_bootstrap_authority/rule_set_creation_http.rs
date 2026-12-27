//! Exact HTTP adapter for a governed empty rule-set creation.

use std::{sync::Arc, time::Duration};

use astral_common::unified_gateway::{
    ObservedGatewayRequest, UNIFIED_RULE_SET_CREATION_PATH,
    UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
};
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        Method, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};

use super::{
    rule_set_creation::{RuleSetCreationError, MAX_RULE_SET_CREATION_BODY},
    UnifiedBootstrapSelfAuthority,
};

impl UnifiedBootstrapSelfAuthority {
    pub fn rule_set_creation_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_RULE_SET_CREATION_PATH, post(create_rule_set))
            .route(
                UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
                post(reconcile_rule_set),
            )
            .with_state(self)
    }
}

async fn create_rule_set(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    process_rule_set(authority, request, false).await
}

async fn reconcile_rule_set(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    process_rule_set(authority, request, true).await
}

async fn process_rule_set(
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    request: Request,
    reconcile_only: bool,
) -> Response {
    let path = if reconcile_only {
        UNIFIED_RULE_SET_CREATION_RECONCILE_PATH
    } else {
        UNIFIED_RULE_SET_CREATION_PATH
    };
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST || parts.uri.path_and_query().map(|v| v.as_str()) != Some(path)
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut content_types = parts.headers.get_all(CONTENT_TYPE).iter();
    if content_types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
        || content_types.next().is_some()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut operations = parts
        .headers
        .get_all("x-gateway-context-operation-id")
        .iter();
    let operation_id = operations
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<AuthorizationId>().ok());
    if operation_id.is_none() || operations.next().is_some() {
        return status(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(body, MAX_RULE_SET_CREATION_BODY),
    )
    .await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: path,
        body: &body,
        operation_id,
    };
    let result = if reconcile_only {
        authority
            .reconcile_rule_set_creation_http(&parts.headers, &observed)
            .await
    } else {
        authority
            .create_rule_set_http(&parts.headers, &observed)
            .await
    };
    match result {
        Ok((receipt, candidates, deadline)) => {
            let code = if reconcile_only {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            let mut response = (code, Json(receipt)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            super::guarded_response::hold_mutation_responses(response, candidates, deadline)
                .unwrap_or_else(|_| unknown(operation_id))
        }
        Err(RuleSetCreationError::BadRequest) => status(StatusCode::BAD_REQUEST),
        Err(RuleSetCreationError::Unauthenticated) => status(StatusCode::UNAUTHORIZED),
        Err(RuleSetCreationError::Conflict) => status(StatusCode::CONFLICT),
        Err(RuleSetCreationError::Unknown) => unknown(operation_id),
        Err(RuleSetCreationError::Denied(decision, deadline)) => {
            super::guarded_response::hold_denial_response(*decision, deadline)
                .unwrap_or_else(|_| status(StatusCode::SERVICE_UNAVAILABLE))
        }
    }
}

fn unknown(operation_id: Option<AuthorizationId>) -> Response {
    let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
    if let Some(value) = operation_id.and_then(|id| id.to_string().parse().ok()) {
        response.headers_mut().insert("x-operation-id", value);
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
