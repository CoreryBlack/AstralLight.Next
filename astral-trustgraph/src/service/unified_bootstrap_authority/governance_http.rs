//! Exact HTTP endpoint for signed, transactionally governed batches.

use std::{sync::Arc, time::Duration};

use astral_common::unified_gateway::{
    ObservedGatewayRequest, MAX_UNIFIED_GOVERNANCE_BODY_BYTES, UNIFIED_GOVERNANCE_BATCH_PATH,
    UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan};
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

use super::{UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AcceptedBatch {
    batch_id: AuthorizationId,
    state: &'static str,
}

impl UnifiedBootstrapSelfAuthority {
    pub fn governance_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_GOVERNANCE_BATCH_PATH, post(governance_batch))
            .route(UNIFIED_GOVERNANCE_RECONCILE_PATH, post(reconcile_batch))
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
    let mut trusted = match authority.bind_governance(&parts.headers, &observed) {
        Ok(trusted) => trusted,
        Err(super::UnifiedBootstrapAuthorityError::InvalidBatch) => {
            return status(StatusCode::BAD_REQUEST)
        }
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };

    // Only the verified body supplies a correlation ID. A missing control
    // or replica cannot execute the operation or return a completion.
    let id = trusted.request().batch().batch_id();
    if let Some(control) = astral_generation::request_control() {
        let Some(stage) = authority.replica_stage.get() else {
            return unavailable(id);
        };
        if let Some(result) = authority.existing_edit(&mut trusted).await {
            return result;
        }
        let batch = trusted.request().batch();
        if !Arc::ptr_eq(&control, &stage.control) {
            return unavailable(id);
        }
        if stage.local_set(&trusted) && control.cluster().book().receipt(id).is_none() {
            let Some(membership) = parts
                .extensions
                .get::<astral_types::unified_authorization::FenceMembership>()
            else {
                return unavailable(id);
            };
            let Ok(plan) = FencePlan::prepare(batch, membership.clone()) else {
                return status(StatusCode::CONFLICT);
            };
            match tokio::time::timeout_at(
                trusted.gateway_deadline.into(),
                stage.nominate_set(&authority, &trusted, &plan),
            )
            .await
            {
                Ok(Ok(())) => {
                    if control
                        .await_visible(id, trusted.gateway_deadline)
                        .await
                        .is_err()
                    {
                        return unavailable(id);
                    }
                    let mut out = (
                        StatusCode::ACCEPTED,
                        Json(AcceptedBatch {
                            batch_id: id,
                            state: "COMMITTED",
                        }),
                    )
                        .into_response();
                    out.headers_mut()
                        .insert(CACHE_CONTROL, "no-store".parse().expect("static"));
                    return out;
                }
                Ok(Err(UnifiedGovernanceCommitError::Conflict)) => {
                    return status(StatusCode::CONFLICT)
                }
                Ok(Err(UnifiedGovernanceCommitError::Denied(decision))) => {
                    return super::guarded_response::hold_denial_response(
                        *decision,
                        trusted.gateway_deadline,
                    )
                    .unwrap_or_else(|_| unavailable(id))
                }
                _ => return unavailable(id),
            }
        }
    }
    unavailable(id)
}

fn unavailable(id: AuthorizationId) -> Response {
    let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
    if let Ok(value) = id.to_string().parse() {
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

async fn reconcile_batch(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    reconcile(authority, request).await
}

async fn reconcile(authority: Arc<UnifiedBootstrapSelfAuthority>, request: Request) -> Response {
    let path = UNIFIED_GOVERNANCE_RECONCILE_PATH;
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
    let mut trusted = match authority
        .bind_governance_reconcile(&parts.headers, &observed)
        .await
    {
        Ok(trusted) => trusted,
        Err(super::UnifiedBootstrapAuthorityError::InvalidBatch) => {
            return status(StatusCode::BAD_REQUEST)
        }
        Err(super::UnifiedBootstrapAuthorityError::Configuration) => {
            return status(StatusCode::SERVICE_UNAVAILABLE)
        }
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    if let Some(result) = authority.existing_edit(&mut trusted).await {
        return result;
    }
    let batch_id = trusted.request().batch().batch_id();
    if let Some(control) = astral_generation::request_control() {
        let Some(stage) = authority.replica_stage.get() else {
            return unavailable(batch_id);
        };
        let gateway = trusted.request().gateway();
        if !Arc::ptr_eq(&control, &stage.control) || stage.reads.acquire(gateway).is_none() {
            return unavailable(batch_id);
        }
        let Ok(book) = control.admitted() else {
            return unavailable(batch_id);
        };
        let Some(record) = book.receipt(batch_id) else {
            return unavailable(batch_id);
        };
        let context = gateway.context();
        if record.kind != astral_generation::Change::Governance
            || record.actor != context.identity.user_id
            || record.digest != super::replica_reads::operation_digest(context)
            || record.divergence.is_some()
        {
            return status(StatusCode::CONFLICT);
        }
        let Ok(Some(at)) = control.activated(batch_id, record.digest) else {
            return unavailable(batch_id);
        };
        let mut out=(StatusCode::OK,Json(serde_json::json!({"batchId":batch_id,"state":"COMPLETED","activatedPosition":at,"installationProof":record.installation.map(hex::encode)}))).into_response();
        out.headers_mut()
            .insert(CACHE_CONTROL, "no-store".parse().expect("static"));
        return out;
    }
    unavailable(batch_id)
}
