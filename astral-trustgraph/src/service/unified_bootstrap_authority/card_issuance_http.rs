//! Exact HTTP adapter for governed creation of an initially unbound card.

use std::{sync::Arc, time::Duration};

use astral_common::unified_gateway::{
    ObservedGatewayRequest, UNIFIED_USER_CARD_ISSUANCE_PATH,
    UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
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
    card_issuance::{CardIssuanceError, MAX_ISSUANCE_BODY},
    UnifiedBootstrapSelfAuthority,
};

impl UnifiedBootstrapSelfAuthority {
    pub fn card_issuance_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_USER_CARD_ISSUANCE_PATH, post(issue_card))
            .route(
                UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
                post(reconcile_card),
            )
            .with_state(self)
    }
}

async fn issue_card(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    process_card(authority, request, false).await
}

async fn reconcile_card(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    process_card(authority, request, true).await
}

async fn process_card(
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    request: Request,
    reconcile_only: bool,
) -> Response {
    let path = if reconcile_only {
        UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH
    } else {
        UNIFIED_USER_CARD_ISSUANCE_PATH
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
        to_bytes(body, MAX_ISSUANCE_BODY),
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
            .reconcile_card_issuance_http(&parts.headers, &observed)
            .await
    } else {
        authority.issue_card_http(&parts.headers, &observed).await
    };
    match result {
        Ok((receipt, candidate, deadline)) => {
            let code = if reconcile_only {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            let mut response = (code, Json(receipt)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            super::guarded_response::hold_mutation_response(response, *candidate, deadline)
                .unwrap_or_else(|_| unknown(operation_id))
        }
        Err(CardIssuanceError::BadRequest) => status(StatusCode::BAD_REQUEST),
        Err(CardIssuanceError::Unauthenticated) => status(StatusCode::UNAUTHORIZED),
        Err(CardIssuanceError::Conflict) => status(StatusCode::CONFLICT),
        Err(CardIssuanceError::Unknown) => unknown(operation_id),
        Err(CardIssuanceError::Denied(decision, deadline)) => {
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
