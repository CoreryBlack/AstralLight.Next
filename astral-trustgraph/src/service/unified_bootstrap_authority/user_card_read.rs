//! Same-tenant user-card metadata through the unified policy engine.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::{
    parse_unified_user_card_detail_path, prepare_unified_authorization_request,
    verify_unified_gateway_headers, ObservedGatewayRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_USER_CARD_DETAIL_ROUTE,
};
use astral_db::{
    unified_candidate::UserCardDetailCandidate,
    unified_sensitive_read_audit::{
        reconcile_sensitive_read_audit, stage_sensitive_read_audit, SensitiveReadAuditInput,
        SensitiveReadAuditIntent,
    },
    unified_session_candidate::lock_access_session_candidate,
};
use astral_types::unified_authorization::{AuthorizationId, UserCardState, ValidityWindow};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        HeaderMap, StatusCode,
    },
    response::Response,
    routing::get,
    Router,
};
use policy_engine::{UnifiedDecisionValidity, UnifiedPolicyDecision};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::Connection;
use uuid::Uuid;

use super::{
    rule_set_read::{read_error_response, response, ReadError},
    UnifiedBootstrapSelfAuthority,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserCardDetail {
    user_card_id: AuthorizationId,
    user_id: AuthorizationId,
    tenant_id: AuthorizationId,
    state: UserCardState,
    binding_set_generation: u64,
    validity: Option<ValidityWindow>,
}

impl From<UserCardDetailCandidate> for UserCardDetail {
    fn from(value: UserCardDetailCandidate) -> Self {
        Self {
            user_card_id: value.user_card_id,
            user_id: value.user_id,
            tenant_id: value.tenant_id,
            state: value.state,
            binding_set_generation: value.binding_set_generation.get(),
            validity: value.validity,
        }
    }
}

impl UnifiedBootstrapSelfAuthority {
    pub fn user_card_read_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_USER_CARD_DETAIL_ROUTE, get(read_user_card))
            .with_state(self)
    }

    fn bind_user_card_read(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(VerifiedUnifiedGatewayContext, AuthorizationId, Instant), ReadError> {
        let user_card_id = parse_unified_user_card_detail_path(actual.path_and_query)
            .ok_or(ReadError::BadRequest)?;
        if actual.audience != self.route.audience
            || actual.method != "GET"
            || !actual.body.is_empty()
            || actual.operation_id.is_some()
        {
            return Err(ReadError::BadRequest);
        }
        let clock_started = Instant::now();
        let now_ms: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ReadError::Unknown)?
            .as_millis()
            .try_into()
            .map_err(|_| ReadError::Unknown)?;
        let gateway = verify_unified_gateway_headers(
            &self.gateway_secret,
            headers,
            actual,
            now_ms,
            self.max_gateway_skew_ms,
            1,
        )
        .map_err(|_| ReadError::Unauthenticated)?;
        let deadline = gateway
            .transport_deadline(clock_started, now_ms, self.max_gateway_skew_ms)
            .map_err(|_| ReadError::Unauthenticated)?;
        Ok((gateway, user_card_id, deadline))
    }

    async fn read_user_card_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(Vec<u8>, UnifiedDecisionValidity, AuthorizationId, Instant), ReadError> {
        let (gateway, user_card_id, deadline) = self.bind_user_card_read(headers, actual)?;
        let started = Instant::now();
        let audit_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.read_user_card_inner(&gateway, user_card_id, audit_id),
        )
        .await
        .unwrap_or(Err(ReadError::AuditUnknown(audit_id)));
        let result = if Instant::now() >= deadline {
            Err(ReadError::AuditUnknown(audit_id))
        } else {
            match result {
                Ok((_, ref validity)) if validity.remaining().is_none() => {
                    Err(ReadError::AuditUnknown(audit_id))
                }
                Ok((body, validity)) => Ok((body, validity, audit_id, deadline)),
                Err(error) => Err(error.bind_decision_deadline(deadline)),
            }
        };
        let outcome = match &result {
            Ok(_) => "allow",
            Err(ReadError::BadRequest) => "invalid",
            Err(ReadError::Unauthenticated) => "unauthenticated",
            Err(ReadError::Decision(decision) | ReadError::GuardedDecision(decision, _))
                if matches!(**decision, UnifiedPolicyDecision::Deny { .. }) =>
            {
                "deny"
            }
            Err(ReadError::Decision(_) | ReadError::GuardedDecision(_, _))
            | Err(ReadError::AuditUnknown(_))
            | Err(ReadError::Cold | ReadError::Unknown) => "pending",
        };
        metrics::histogram!("astral_unified_user_card_read_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_user_card_read_total", "outcome" => outcome).increment(1);
        result
    }

    async fn read_user_card_inner(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        user_card_id: AuthorizationId,
        audit_id: AuthorizationId,
    ) -> Result<(Vec<u8>, UnifiedDecisionValidity), ReadError> {
        let mut connection = self.pool.acquire().await.map_err(|_| ReadError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| ReadError::Unknown)?;
        let mut tx = connection.begin().await.map_err(|_| ReadError::Unknown)?;
        let result = async {
            let context = gateway.context();
            let mut session = lock_access_session_candidate(
                &mut tx,
                &self.database,
                gateway,
                context.issued_at_ms / 1_000,
                self.limits.timeout,
            )
            .await
            .map_err(|_| ReadError::Unknown)?;
            let mut actor = session
                .lock_actor_policy_scope(&self.database, self.limits.timeout)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let mut scope = actor
                .lock_user_card_read(&self.database, gateway, user_card_id, self.limits.timeout)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let bound =
                prepare_unified_authorization_request(gateway, "user_card", "read", scope.target())
                    .map_err(|_| ReadError::Unknown)?;
            let request = bound
                .policy_request(audit_id, self.limits.timeout)
                .map_err(|_| ReadError::Unknown)?;
            let engine = self.policy_engine().map_err(|_| ReadError::Unknown)?;
            let repository = self
                .user_card_read_policy_repository(&mut scope, gateway, &bound)
                .map_err(|_| ReadError::Unknown)?;
            let decision = engine.evaluate(&request, &repository).await;
            drop(repository);
            if let UnifiedPolicyDecision::Pending {
                reason,
                audit: Some(intent),
            } = &decision
            {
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
                    "unified user-card deny audit needs reconciliation"
                );
            }
            match decision {
                UnifiedPolicyDecision::Allow { validity, .. } => {
                    if validity.remaining().is_none() {
                        return Err(ReadError::AuditUnknown(audit_id));
                    }
                    let detail = UserCardDetail::from(scope.detail().clone());
                    let body = serde_json::to_vec(&detail).map_err(|_| ReadError::Unknown)?;
                    let input = SensitiveReadAuditInput {
                        audit_id,
                        actor: context.identity,
                        session_id: context.session_id,
                        target_id: user_card_id,
                        resource: "user_card".into(),
                        action: "read".into(),
                        request_digest: *bound.digest(),
                        output_digest: Sha256::digest(&body).into(),
                    };
                    let intent = stage_sensitive_read_audit(
                        scope.transaction(),
                        &self.database,
                        input,
                        self.limits.timeout,
                    )
                    .await
                    .map_err(|_| ReadError::AuditUnknown(audit_id))?;
                    if validity.remaining().is_none() {
                        return Err(ReadError::AuditUnknown(audit_id));
                    }
                    Ok((body, validity, intent))
                }
                other => Err(ReadError::Decision(Box::new(other))),
            }
        }
        .await;
        let (body, validity, intent) = match result {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| ReadError::Unknown)?;
                return Err(error);
            }
        };
        tracing::info!(
            audit_id = %intent.input.audit_id,
            actor_user_id = %intent.input.actor.user_id,
            identity_card_id = %intent.input.actor.identity_card_id,
            user_card_id = %intent.input.actor.user_card_id,
            tenant_id = %intent.input.actor.tenant_id,
            session_id = %intent.input.session_id,
            target_id = %intent.input.target_id,
            resource = %intent.input.resource,
            action = %intent.input.action,
            request_digest = %hex::encode(intent.input.request_digest),
            output_digest = %hex::encode(intent.input.output_digest),
            created_at = intent.created_at,
            "sensitive read audit prepared"
        );
        if tx.commit().await.is_err() {
            log_audit_unknown(&intent, "commit");
            return Err(ReadError::AuditUnknown(audit_id));
        }
        drop(connection);
        if reconcile_sensitive_read_audit(&self.pool, &self.database, &intent, self.limits.timeout)
            .await
            .is_err()
        {
            log_audit_unknown(&intent, "reconcile");
            return Err(ReadError::AuditUnknown(audit_id));
        }
        if validity.remaining().is_none() {
            return Err(ReadError::AuditUnknown(audit_id));
        }
        Ok((body, validity))
    }
}

fn log_audit_unknown(intent: &SensitiveReadAuditIntent, phase: &'static str) {
    tracing::error!(
        phase,
        audit_id = %intent.input.audit_id,
        actor_user_id = %intent.input.actor.user_id,
        identity_card_id = %intent.input.actor.identity_card_id,
        user_card_id = %intent.input.actor.user_card_id,
        tenant_id = %intent.input.actor.tenant_id,
        session_id = %intent.input.session_id,
        target_id = %intent.input.target_id,
        resource = %intent.input.resource,
        action = %intent.input.action,
        request_digest = %hex::encode(intent.input.request_digest),
        output_digest = %hex::encode(intent.input.output_digest),
        created_at = intent.created_at,
        "sensitive read audit needs reconciliation"
    );
}

async fn read_user_card(
    State(authority): State<Arc<UnifiedBootstrapSelfAuthority>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, 1)).await {
        Ok(Ok(body)) if body.is_empty() => body,
        _ => return response(StatusCode::BAD_REQUEST),
    };
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: parts.method.as_str(),
        path_and_query: parts
            .uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or(""),
        body: &body,
        operation_id: None,
    };
    match authority.read_user_card_http(&parts.headers, &actual).await {
        Ok((body, validity, audit_id, deadline)) => {
            let mut result = Response::new(Body::from(body));
            result.headers_mut().insert(
                CONTENT_TYPE,
                "application/json".parse().expect("static header"),
            );
            result
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            if let Ok(value) = audit_id.to_string().parse() {
                result
                    .headers_mut()
                    .insert("x-authorization-audit-id", value);
            }
            super::guarded_response::hold_buffered_response(result, validity, deadline)
                .unwrap_or_else(|_| read_error_response(ReadError::AuditUnknown(audit_id)))
        }
        Err(error) => read_error_response(error),
    }
}
