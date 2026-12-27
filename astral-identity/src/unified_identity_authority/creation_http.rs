//! Exact Gateway-authenticated Identity creation route; not installed by default.

use std::{sync::Arc, time::Duration};

use astral_common::unified_gateway::{
    guarded_response::{hold_denial_response, hold_mutation_response},
    ObservedGatewayRequest, UNIFIED_USER_CREATION_PATH, UNIFIED_USER_CREATION_RECONCILE_PATH,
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

use super::{creation::IdentityCreationError, UnifiedIdentityAuthority, MAX_CREATION_BODY};

impl UnifiedIdentityAuthority {
    /// Assembly must verify the new schema and pinned deployment configuration
    /// before exposing this router. This constructor does not do that preflight.
    pub fn identity_creation_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_USER_CREATION_PATH, post(create))
            .route(UNIFIED_USER_CREATION_RECONCILE_PATH, post(reconcile))
            .with_state(self)
    }
}

async fn create(
    State(authority): State<Arc<UnifiedIdentityAuthority>>,
    request: Request,
) -> Response {
    process(authority, request, false).await
}

async fn reconcile(
    State(authority): State<Arc<UnifiedIdentityAuthority>>,
    request: Request,
) -> Response {
    process(authority, request, true).await
}

async fn process(
    authority: Arc<UnifiedIdentityAuthority>,
    request: Request,
    reconcile_only: bool,
) -> Response {
    let path = if reconcile_only {
        UNIFIED_USER_CREATION_RECONCILE_PATH
    } else {
        UNIFIED_USER_CREATION_PATH
    };
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|value| value.as_str()) != Some(path)
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut types = parts.headers.get_all(CONTENT_TYPE).iter();
    if types.next().and_then(|value| value.to_str().ok()) != Some("application/json")
        || types.next().is_some()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut operations = parts
        .headers
        .get_all("x-gateway-context-operation-id")
        .iter();
    let operation = operations
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<AuthorizationId>().ok());
    if operation.is_none() || operations.next().is_some() {
        return status(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(body, MAX_CREATION_BODY),
    )
    .await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let actual = ObservedGatewayRequest {
        audience: "identity",
        method: "POST",
        path_and_query: path,
        body: &body,
        operation_id: operation,
    };
    let result = authority
        .process_identity_creation(&parts.headers, &actual, reconcile_only)
        .await;
    let unavailable = || {
        let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
        if let Some(operation) = operation {
            if let Ok(value) = operation.to_string().parse() {
                response.headers_mut().insert("x-operation-id", value);
            }
        }
        response
    };
    match result {
        Ok((receipt, candidate, deadline)) => {
            let status = if reconcile_only {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            let mut response = (status, Json(receipt)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            hold_mutation_response(response, *candidate, deadline).unwrap_or_else(|_| unavailable())
        }
        Err(IdentityCreationError::BadRequest) => status(StatusCode::BAD_REQUEST),
        Err(IdentityCreationError::Unauthenticated) => status(StatusCode::UNAUTHORIZED),
        Err(IdentityCreationError::Conflict) => status(StatusCode::CONFLICT),
        Err(IdentityCreationError::Unknown) => unavailable(),
        Err(IdentityCreationError::Denied(decision, deadline)) => {
            hold_denial_response(*decision, deadline).unwrap_or_else(|_| unavailable())
        }
    }
}

fn status(code: StatusCode) -> Response {
    let mut response = code.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}
