//! Exact HTTP adapter for a PolicyEngine-governed SDK mapping change.

use std::{sync::Arc, time::Duration};

use astral_common::unified_gateway::{
    ObservedGatewayRequest, UNIFIED_SDK_MAPPING_CHANGE_PATH, UNIFIED_SDK_MAPPING_RECONCILE_PATH,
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

use super::sdk_mapping_governance::{
    SdkMappingGovernanceError, UnifiedSdkMappingGovernance, MAX_SDK_MAPPING_BODY,
};

enum ResponseGuard {
    Mutation(
        Vec<policy_engine::UnifiedMutationCandidate>,
        std::time::Instant,
    ),
    Observation(super::guarded_response::LocalResponseFence),
}

impl UnifiedSdkMappingGovernance {
    /// This adapter alone does not install the route in the running service.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_MAPPING_CHANGE_PATH, post(change))
            .route(UNIFIED_SDK_MAPPING_RECONCILE_PATH, post(reconcile))
            .with_state(self)
    }
}

async fn change(
    State(owner): State<Arc<UnifiedSdkMappingGovernance>>,
    request: Request,
) -> Response {
    handle(owner, request, false).await
}

async fn reconcile(
    State(owner): State<Arc<UnifiedSdkMappingGovernance>>,
    request: Request,
) -> Response {
    handle(owner, request, true).await
}

async fn handle(
    owner: Arc<UnifiedSdkMappingGovernance>,
    request: Request,
    reconcile: bool,
) -> Response {
    let path = if reconcile {
        UNIFIED_SDK_MAPPING_RECONCILE_PATH
    } else {
        UNIFIED_SDK_MAPPING_CHANGE_PATH
    };
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|value| value.as_str()) != Some(path)
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut content_types = parts.headers.get_all(CONTENT_TYPE).iter();
    if content_types.next().and_then(|value| value.to_str().ok()) != Some("application/json")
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
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<AuthorizationId>().ok());
    if operation_id.is_none() || operations.next().is_some() {
        return status(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(body, MAX_SDK_MAPPING_BODY),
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
    let result = if reconcile {
        owner
            .reconcile_http(&parts.headers, &observed)
            .await
            .map(|(receipt, observation)| (receipt, observation.map(ResponseGuard::Observation)))
    } else {
        owner
            .change_http(&parts.headers, &observed)
            .await
            .map(|(receipt, candidates, deadline)| {
                (receipt, Some(ResponseGuard::Mutation(candidates, deadline)))
            })
    };
    match result {
        Ok((receipt, guards)) => {
            let code = if reconcile {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            let mut response = (code, Json(receipt)).into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            match guards {
                Some(ResponseGuard::Mutation(candidates, deadline)) => {
                    super::guarded_response::hold_mutation_responses(response, candidates, deadline)
                        .unwrap_or_else(|_| unknown(operation_id))
                }
                Some(ResponseGuard::Observation(fence)) => fence
                    .hold(response)
                    .unwrap_or_else(|_| unknown(operation_id)),
                None => response,
            }
        }
        Err(SdkMappingGovernanceError::BadRequest) => status(StatusCode::BAD_REQUEST),
        Err(SdkMappingGovernanceError::Unauthenticated) => status(StatusCode::UNAUTHORIZED),
        Err(SdkMappingGovernanceError::Conflict) => status(StatusCode::CONFLICT),
        Err(SdkMappingGovernanceError::Unknown) => unknown(operation_id),
        Err(SdkMappingGovernanceError::Denied(decision, deadline)) => {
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
