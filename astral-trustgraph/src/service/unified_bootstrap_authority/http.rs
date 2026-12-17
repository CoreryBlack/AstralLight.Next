//! Exact self-context HTTP adapter. It never selects a client-provided owner.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{unified_policy_denial_response, ObservedGatewayRequest};
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header::CACHE_CONTROL, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use policy_engine::UnifiedPolicyDecision;
use serde::Serialize;
use uuid::Uuid;

use super::UnifiedBootstrapSelfAuthority;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SelfContext {
    user_id: AuthorizationId,
    identity_card_id: AuthorizationId,
    user_card_id: AuthorizationId,
    tenant_id: AuthorizationId,
}

#[derive(Clone)]
enum SelfReads {
    Durable(Arc<UnifiedBootstrapSelfAuthority>),
    Memory(
        Arc<UnifiedBootstrapSelfAuthority>,
        super::partition_reads::Reads,
    ),
}

impl UnifiedBootstrapSelfAuthority {
    /// The handler returns only the authenticated user's own verified context.
    /// It performs Gateway verification and PolicyEngine authorization itself;
    /// it must not be used as a middleware for other business handlers.
    pub fn self_read_router(self: Arc<Self>) -> Router {
        let path = self.route.path.clone();
        Router::new()
            .route(&path, get(self_context))
            .with_state(SelfReads::Durable(self))
    }

    pub(crate) fn partition_read_router(
        self: Arc<Self>,
        node: Arc<crate::service::unified_governance_fence_node::GovernanceFenceNode>,
        sessions: astral_db::unified_governance_fence::SessionFenceVerifier,
    ) -> Result<(Router, tokio::task::JoinHandle<()>), policy_engine::UnifiedPolicyRepositoryError>
    {
        let (reads, worker) = self.start_partition_reads(node, sessions)?;
        Ok((self.memory_router(reads), worker))
    }

    pub(super) fn memory_router(self: Arc<Self>, reads: super::partition_reads::Reads) -> Router {
        Router::new()
            .route(&self.route.path, get(self_context))
            .with_state(SelfReads::Memory(self.clone(), reads.clone()))
            .merge(self.rule_set_reads(Some(reads)))
    }

    /// Isolated rehearsal only. No production route or configuration can
    /// select a fixture lease in place of the distributed publication proof.
    #[cfg(feature = "test-support")]
    pub async fn memory_self_router_for_test(
        self: Arc<Self>,
        headers: &axum::http::HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        deadline: Instant,
    ) -> Result<Router, policy_engine::UnifiedPolicyRepositoryError> {
        use policy_engine::UnifiedPolicyRepositoryError as Error;
        if self.distributed_governance_required || self.rollback_request_guard.get().is_some() {
            return Err(Error);
        }
        let bound = self.bind(headers, actual).map_err(|_| Error)?;
        let reads = self.fixture_partition(bound.bound, deadline).await?;
        Ok(self.memory_router(reads))
    }
}

async fn self_context(State(reads): State<SelfReads>, request: Request) -> Response {
    let authority = match &reads {
        SelfReads::Durable(authority) => authority,
        SelfReads::Memory(authority, _) => authority,
    };
    let started = Instant::now();
    let (parts, body) = request.into_parts();
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, 1)).await {
        Ok(Ok(body)) if body.is_empty() => body,
        _ => return response(StatusCode::BAD_REQUEST),
    };
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("");
    let actual = ObservedGatewayRequest {
        audience: &authority.route.audience,
        method: parts.method.as_str(),
        path_and_query,
        body: &body,
        operation_id: None,
    };
    let bound = match authority.bind(&parts.headers, &actual) {
        Ok(bound) => bound,
        Err(_) => return response(StatusCode::UNAUTHORIZED),
    };
    let audit_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    let policy_request = match bound.policy_request(audit_id, Duration::from_secs(30)) {
        Ok(request) => request,
        Err(_) => {
            tracing::error!("unified self-context request binding failed");
            return response(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    let decision = match &reads {
        SelfReads::Durable(_) => {
            let Ok(engine) = authority.policy_engine() else {
                tracing::error!("unified self-context policy engine unavailable");
                return response(StatusCode::SERVICE_UNAVAILABLE);
            };
            engine.evaluate(&policy_request, &bound).await
        }
        SelfReads::Memory(_, directory) => {
            let Some(slot) = directory.acquire(&bound.bound).await else {
                return super::rule_set_read::read_error_response(
                    super::rule_set_read::ReadError::Cold,
                );
            };
            slot.evaluate_read(
                directory.engine(),
                &policy_request,
                bound.bound.gateway().candidate_token_session(),
                &bound,
            )
            .await
        }
    };
    match decision {
        UnifiedPolicyDecision::Allow { validity, .. } => {
            let identity = bound.identity();
            let mut response = Json(SelfContext {
                user_id: identity.user_id,
                identity_card_id: identity.identity_card_id,
                user_card_id: identity.user_card_id,
                tenant_id: identity.tenant_id,
            })
            .into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            let Some(deadline) = bound.bound.gateway().local_transport_deadline() else {
                tracing::error!(
                    elapsed_ms = started.elapsed().as_millis(),
                    "unified self-context transport deadline unavailable"
                );
                return self::response(StatusCode::SERVICE_UNAVAILABLE);
            };
            if !bound.transport_is_current() {
                tracing::error!(
                    elapsed_ms = started.elapsed().as_millis(),
                    "unified self-context gateway binding changed"
                );
                return self::response(StatusCode::SERVICE_UNAVAILABLE);
            }
            super::guarded_response::hold_buffered_response(response, validity, deadline)
                .unwrap_or_else(|_| {
                    tracing::error!(
                        elapsed_ms = started.elapsed().as_millis(),
                        "unified self-context response guard rejected allow"
                    );
                    self::response(StatusCode::SERVICE_UNAVAILABLE)
                })
        }
        decision @ UnifiedPolicyDecision::Deny { .. } => {
            let result = unified_policy_denial_response(&decision);
            if bound.transport_is_current() {
                let UnifiedPolicyDecision::Deny { validity, .. } = decision else {
                    unreachable!("matched denial")
                };
                let Some(deadline) = bound.bound.gateway().local_transport_deadline() else {
                    tracing::error!(
                        elapsed_ms = started.elapsed().as_millis(),
                        "unified self-context deny transport deadline unavailable"
                    );
                    return response(StatusCode::SERVICE_UNAVAILABLE);
                };
                super::guarded_response::hold_buffered_response(result, validity, deadline)
                    .unwrap_or_else(|_| {
                        tracing::error!(
                            elapsed_ms = started.elapsed().as_millis(),
                            "unified self-context response guard rejected deny"
                        );
                        response(StatusCode::SERVICE_UNAVAILABLE)
                    })
            } else {
                let mut result = response(StatusCode::SERVICE_UNAVAILABLE);
                if let Ok(value) = audit_id.to_string().parse() {
                    result
                        .headers_mut()
                        .insert("x-authorization-audit-id", value);
                }
                result
            }
        }
        UnifiedPolicyDecision::Pending { reason, audit } => {
            let mut result = response(StatusCode::SERVICE_UNAVAILABLE);
            tracing::error!(elapsed_ms = started.elapsed().as_millis(), pending_reason = ?reason, has_audit_intent = audit.is_some(), "unified self-context policy decision pending");
            if let Some(intent) = audit {
                // This log is a recovery hint, not durable audit proof. The
                // same exact intent must be reconciled before any retry.
                tracing::error!(
                    pending_reason = ?reason,
                    audit_id = %intent.audit_id,
                    actor_user_id = %intent.actor.user_id,
                    identity_card_id = %intent.actor.identity_card_id,
                    user_card_id = %intent.actor.user_card_id,
                    tenant_id = %intent.actor.tenant_id,
                    session_id = %intent.session_id,
                    resource = %intent.resource,
                    action = %intent.action,
                    deny_reason = ?intent.reason,
                    request_digest = %hex::encode(intent.request_digest),
                    evidence_digest = %hex::encode(intent.evidence_digest),
                    decided_at = intent.decided_at,
                    "unified deny audit needs reconciliation"
                );
                if let Ok(value) = intent.audit_id.to_string().parse() {
                    result
                        .headers_mut()
                        .insert("x-authorization-audit-id", value);
                }
            }
            result
        }
    }
}

fn response(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}
