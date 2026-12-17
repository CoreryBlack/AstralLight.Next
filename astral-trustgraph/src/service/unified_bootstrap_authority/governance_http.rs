//! Exact HTTP endpoint for signed, transactionally governed batches.

use std::{sync::Arc, time::Duration};

use super::{FenceReadinessBudget, GovernanceDelivery, StartedGovernanceAdvance};
use astral_common::unified_gateway::{
    ObservedGatewayRequest, MAX_UNIFIED_GOVERNANCE_BODY_BYTES, UNIFIED_GOVERNANCE_BATCH_PATH,
    UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_db::unified_governance_reconcile::SignedGovernanceLedgerReceipt;
use astral_mq::unified_session_fence::SessionFenceContext;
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
    if authority.distributed_governance_required || authority.governance_fence_verifier.is_some() {
        let batch = trusted.request().batch();
        let id = batch.batch_id();
        let Some(delivery) = parts.extensions.get::<GovernanceDelivery>() else {
            return unavailable(id);
        };
        let Ok(plan) = FencePlan::prepare(batch, delivery.membership.clone()) else {
            return status(StatusCode::CONFLICT);
        };
        let Ok(context) = SessionFenceContext::new(delivery.region.clone(), id.to_string()) else {
            return unavailable(id);
        };
        let Ok(budget) = FenceReadinessBudget::new(
            64,
            Duration::from_millis(100),
            authority.limits.timeout.min(Duration::from_secs(30)),
        ) else {
            return unavailable(id);
        };
        return match authority
            .start_and_advance_distributed_governance(
                &trusted,
                &plan,
                &context,
                delivery.lease(),
                budget,
                delivery.publisher.as_ref(),
            )
            .await
        {
            Ok(StartedGovernanceAdvance::Committed { .. }) => {
                delivery.committed.notify_one();
                let mut response = (
                    StatusCode::ACCEPTED,
                    Json(AcceptedBatch {
                        batch_id: id,
                        state: "COMMITTED_PENDING_APPLICATION",
                    }),
                )
                    .into_response();
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
                response
            }
            Err(UnifiedGovernanceCommitError::Denied(decision)) => {
                super::guarded_response::hold_denial_response(*decision, trusted.gateway_deadline)
                    .unwrap_or_else(|_| unavailable(id))
            }
            Err(UnifiedGovernanceCommitError::Conflict) => status(StatusCode::CONFLICT),
            Ok(StartedGovernanceAdvance::Pending { .. })
            | Err(UnifiedGovernanceCommitError::Unknown) => unavailable(id),
        };
    }
    match authority.commit_governance_guarded(&trusted).await {
        Ok((receipt, preflight)) => {
            let mut response = (
                StatusCode::ACCEPTED,
                Json(AcceptedBatch {
                    batch_id: receipt.ledger().batch_id(),
                    state: "COMMITTED",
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
    let trusted = match authority.bind_governance_reconcile(&parts.headers, &observed) {
        Ok(trusted) => trusted,
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    let batch_id = trusted.request().batch().batch_id();
    let distributed =
        authority.distributed_governance_required || authority.governance_fence_verifier.is_some();
    if distributed {
        let Some(delivery) = parts.extensions.get::<GovernanceDelivery>() else {
            return unavailable(batch_id);
        };
        let Ok(plan) = FencePlan::prepare(trusted.request().batch(), delivery.membership.clone())
        else {
            return status(StatusCode::CONFLICT);
        };
        // The rollback writer must confirm this exact batch's witnessed
        // operation before its signed history is reported as reconciled. A
        // pending reservation from a lost post-COMMIT response is completed
        // exactly once from the committed source; any other failure stays
        // unavailable without replaying the batch.
        if let Some(rollback) = authority.rollback_writer() {
            let batch = trusted.request().batch();
            let confirmed = async {
                match rollback
                    .require_confirmed(batch.batch_id(), batch.digest())
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(_) => {
                        rollback.complete_pending(batch.batch_id()).await?;
                        rollback
                            .require_confirmed(batch.batch_id(), batch.digest())
                            .await
                    }
                }
            };
            if confirmed.await.is_err() {
                return unavailable(batch_id);
            }
        }
        let receipt = match authority.reconcile_fenced_governance(&trusted, &plan).await {
            Ok(receipt) => receipt,
            Err(super::FencedCommitReconcileError::Conflict) => {
                return status(StatusCode::CONFLICT);
            }
            Err(super::FencedCommitReconcileError::Unknown) => return unavailable(batch_id),
        };
        let state = if receipt.all_historically_applied() {
            "COMPLETED"
        } else {
            "COMMITTED_PENDING_APPLICATION"
        };
        return reconciled_response(receipt.ledger(), state);
    }

    match authority.reconcile_governance_for_http(&trusted).await {
        Ok((receipt, local)) => {
            let response = reconciled_response(&receipt, "COMMITTED");
            match local {
                Some(guard) => guard
                    .hold(response)
                    .unwrap_or_else(|_| unavailable(batch_id)),
                None => response,
            }
        }
        Err(UnifiedGovernanceReconcileError::Conflict) => status(StatusCode::CONFLICT),
        Err(UnifiedGovernanceReconcileError::Unknown) => unavailable(batch_id),
    }
}

fn reconciled_response(receipt: &SignedGovernanceLedgerReceipt, state: &'static str) -> Response {
    let ledger = receipt.ledger();
    let material = &receipt.admission().material;
    let mut response = (
        StatusCode::OK,
        Json(ReconciledBatch {
            batch_id: ledger.batch_id(),
            state,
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
    response
}
