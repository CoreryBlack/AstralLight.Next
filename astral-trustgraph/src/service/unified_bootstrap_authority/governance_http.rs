//! Exact HTTP endpoint for signed, transactionally governed batches.

use std::{sync::Arc, time::Duration};

use astral_common::unified_gateway::{
    ObservedGatewayRequest, MAX_UNIFIED_GOVERNANCE_BODY_BYTES, UNIFIED_GOVERNANCE_BATCH_PATH,
    UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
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
use serde::Serialize;

use super::{
    UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError, UnifiedGovernanceReconcileError,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AcceptedBatch {
    batch_id: AuthorizationId,
    state: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReconciledBatch {
    batch_id: AuthorizationId,
    state: &'static str,
    committed_at: i64,
    operation_count: usize,
    admission_digest: String,
    scope_digest: String,
}

impl UnifiedBootstrapSelfAuthority {
    pub fn governance_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_GOVERNANCE_BATCH_PATH, post(governance_batch))
            .route(UNIFIED_GOVERNANCE_RECONCILE_PATH, post(reconcile_batch))
            .route(
                UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH,
                post(reconcile_publication),
            )
            .with_state(self)
    }
}

async fn governance_batch(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|v| v.as_str()) != Some(UNIFIED_GOVERNANCE_BATCH_PATH)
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
        to_bytes(body, MAX_UNIFIED_GOVERNANCE_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id,
    };
    let trusted = match authority.bind_governance(&parts.headers, &observed) {
        Ok(trusted) => trusted,
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    match authority.commit_governance_guarded(&trusted).await {
        Ok((receipt, preflight)) => {
            let mut response = (
                StatusCode::ACCEPTED,
                Json(AcceptedBatch {
                    batch_id: receipt.ledger().batch_id(),
                    state: "PENDING_PUBLICATION",
                }),
            )
                .into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            super::guarded_response::hold_mutation_responses(
                response,
                preflight.into_candidates(),
                trusted.gateway_deadline,
            )
            .unwrap_or_else(|_| {
                let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
                if let Some(value) = operation_id.and_then(|id| id.to_string().parse().ok()) {
                    response.headers_mut().insert("x-operation-id", value);
                }
                response
            })
        }
        Err(UnifiedGovernanceCommitError::Denied(decision)) => {
            super::guarded_response::hold_denial_response(*decision, trusted.gateway_deadline)
                .unwrap_or_else(|_| status(StatusCode::SERVICE_UNAVAILABLE))
        }
        Err(UnifiedGovernanceCommitError::Conflict) => status(StatusCode::CONFLICT),
        Err(UnifiedGovernanceCommitError::Unknown) => {
            let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
            if let Some(operation_id) = operation_id {
                if let Ok(value) = operation_id.to_string().parse() {
                    response.headers_mut().insert("x-operation-id", value);
                }
            }
            response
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

async fn reconcile_batch(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    reconcile(authority, request, false).await
}

async fn reconcile_publication(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    reconcile(authority, request, true).await
}

async fn reconcile(
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    request: Request,
    publication: bool,
) -> Response {
    let path = if publication {
        UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH
    } else {
        UNIFIED_GOVERNANCE_RECONCILE_PATH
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
        to_bytes(body, MAX_UNIFIED_GOVERNANCE_BODY_BYTES),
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
    let bound = if publication {
        authority.bind_governance_publication_reconcile(&parts.headers, &observed)
    } else {
        authority.bind_governance_reconcile(&parts.headers, &observed)
    };
    let trusted = match bound {
        Ok(trusted) => trusted,
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    let batch_id = trusted.request().batch().batch_id();
    let result = authority
        .reconcile_governance_for_http(&trusted, publication)
        .await;
    match result {
        Ok((receipt, local)) => {
            let ledger = receipt.ledger();
            let material = &receipt.admission().material;
            let mut response = (
                StatusCode::OK,
                Json(ReconciledBatch {
                    batch_id: ledger.batch_id(),
                    state: if publication {
                        "PUBLISHED"
                    } else {
                        "COMMITTED"
                    },
                    committed_at: ledger.committed_at(),
                    operation_count: ledger.operation_count(),
                    admission_digest: hex::encode(material.decisions_digest),
                    scope_digest: hex::encode(material.scope_digest),
                }),
            )
                .into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            match local {
                Some(guard) => guard.hold(response).unwrap_or_else(|_| {
                    let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
                    if let Ok(value) = batch_id.to_string().parse() {
                        response.headers_mut().insert("x-operation-id", value);
                    }
                    response
                }),
                None => response,
            }
        }
        Err(UnifiedGovernanceReconcileError::Conflict) => status(StatusCode::CONFLICT),
        Err(UnifiedGovernanceReconcileError::Unknown) => {
            let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
            if let Ok(value) = batch_id.to_string().parse() {
                response.headers_mut().insert("x-operation-id", value);
            }
            response
        }
    }
}
