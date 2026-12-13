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

impl UnifiedBootstrapSelfAuthority {
    /// The handler returns only the authenticated user's own verified context.
    /// It performs Gateway verification and PolicyEngine authorization itself;
    /// it must not be used as a middleware for other business handlers.
    pub fn self_read_router(self: Arc<Self>) -> Router {
        let path = self.route.path.clone();
        Router::new()
            .route(&path, get(self_context))
            .with_state(self)
    }
}

async fn self_context(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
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
    let engine = match authority.policy_engine() {
        Ok(engine) => engine,
        Err(_) => {
            tracing::error!("unified self-context policy engine unavailable");
            return response(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    match engine.evaluate(&policy_request, &bound).await {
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
