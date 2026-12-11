//! Read one rule-set detail only through its locked, published policy path.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::{
    parse_unified_rule_set_detail_path, prepare_unified_authorization_request,
    verify_unified_gateway_headers, ObservedGatewayRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_DETAIL_ROUTE,
};
use astral_db::{
    unified_candidate::RuleSetDetailCandidate,
    unified_session_candidate::lock_access_session_candidate,
};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationScope, PublicationScopeKind, RuleSetState,
};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use policy_engine::{UnifiedDecisionValidity, UnifiedPolicyDecision};
use serde::Serialize;
use sqlx::Connection;
use uuid::Uuid;

use super::UnifiedBootstrapSelfAuthority;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleSetDetail {
    rule_set_id: AuthorizationId,
    tenant_id: AuthorizationId,
    state: RuleSetState,
    generation: u64,
    version: String,
    content: String,
    timestamp: String,
    hash: String,
}

impl TryFrom<RuleSetDetailCandidate> for RuleSetDetail {
    type Error = ();

    fn try_from(value: RuleSetDetailCandidate) -> Result<Self, Self::Error> {
        Ok(Self {
            rule_set_id: value.rule_set_id,
            tenant_id: value.tenant_id,
            state: value.state,
            generation: value.generation.get(),
            version: String::from_utf8(value.version).map_err(|_| ())?,
            content: String::from_utf8(value.content).map_err(|_| ())?,
            timestamp: String::from_utf8(value.timestamp).map_err(|_| ())?,
            hash: hex::encode(value.hash),
        })
    }
}

#[derive(Debug)]
pub(super) enum ReadError {
    BadRequest,
    Unauthenticated,
    Decision(Box<UnifiedPolicyDecision>),
    GuardedDecision(Box<UnifiedPolicyDecision>, Instant),
    AuditUnknown(AuthorizationId),
    Unknown,
}

impl ReadError {
    pub(super) fn bind_decision_deadline(self, deadline: Instant) -> Self {
        match self {
            Self::Decision(decision) => Self::GuardedDecision(decision, deadline),
            other => other,
        }
    }
}

impl UnifiedBootstrapSelfAuthority {
    pub fn rule_set_read_router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_RULE_SET_DETAIL_ROUTE, get(read_rule_set))
            .route(
                UNIFIED_RULE_SET_CREATION_PATH,
                get(super::rule_set_collection::read_rule_set_collection),
            )
            .with_state(self)
    }

    fn bind_rule_set_read(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(VerifiedUnifiedGatewayContext, AuthorizationId, Instant), ReadError> {
        let rule_set_id = parse_unified_rule_set_detail_path(actual.path_and_query)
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
        Ok((gateway, rule_set_id, deadline))
    }

    async fn read_rule_set_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(RuleSetDetail, UnifiedDecisionValidity, Instant), ReadError> {
        let (gateway, rule_set_id, deadline) = self.bind_rule_set_read(headers, actual)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.read_rule_set_inner(&gateway, rule_set_id),
        )
        .await
        .unwrap_or(Err(ReadError::Unknown));
        let result = match result {
            _ if Instant::now() >= deadline => Err(ReadError::Unknown),
            Ok((_, ref validity)) if validity.remaining().is_none() => Err(ReadError::Unknown),
            Ok((detail, validity)) => Ok((detail, validity, deadline)),
            Err(error) => Err(error.bind_decision_deadline(deadline)),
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
            | Err(ReadError::Unknown) => "pending",
        };
        metrics::histogram!("astral_unified_rule_set_read_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_rule_set_read_total", "outcome" => outcome).increment(1);
        result
    }

    async fn read_rule_set_inner(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        rule_set_id: AuthorizationId,
    ) -> Result<(RuleSetDetail, UnifiedDecisionValidity), ReadError> {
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
                .lock_rule_set_read(&self.database, gateway, rule_set_id, self.limits.timeout)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let publication_scope = PublicationScope {
                tenant_id: context.identity.tenant_id,
                aggregate_id: rule_set_id,
                kind: PublicationScopeKind::SharedRuleSet,
            };
            let anchor = self
                .resolve_rule_set_anchor_in_transaction(scope.transaction(), publication_scope)
                .await
                .map_err(|_| ReadError::Unknown)?;
            scope
                .verify_publication(
                    &self.database,
                    &anchor,
                    self.signer.verifying_key().to_bytes(),
                    self.limits.timeout,
                )
                .await
                .map_err(|_| ReadError::Unknown)?;
            let bound =
                prepare_unified_authorization_request(gateway, "rule_set", "read", scope.target())
                    .map_err(|_| ReadError::Unknown)?;
            let request = bound
                .policy_request(
                    AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
                    self.limits.timeout,
                )
                .map_err(|_| ReadError::Unknown)?;
            let engine = self.policy_engine().map_err(|_| ReadError::Unknown)?;
            let repository = self
                .rule_set_read_policy_repository(&mut scope, gateway, &bound)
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
                    "unified rule-set deny audit needs reconciliation"
                );
            }
            match decision {
                UnifiedPolicyDecision::Allow { validity, .. } => {
                    RuleSetDetail::try_from(scope.detail().clone())
                        .map(|detail| (detail, validity))
                        .map_err(|_| ReadError::Unknown)
                }
                other => Err(ReadError::Decision(Box::new(other))),
            }
        }
        .await;
        tx.rollback().await.map_err(|_| ReadError::Unknown)?;
        result
    }
}

async fn read_rule_set(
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
    match authority.read_rule_set_http(&parts.headers, &actual).await {
        Ok((detail, validity, deadline)) => {
            let mut result = Json(detail).into_response();
            result
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            super::guarded_response::hold_buffered_response(result, validity, deadline)
                .unwrap_or_else(|_| response(StatusCode::SERVICE_UNAVAILABLE))
        }
        Err(error) => read_error_response(error),
    }
}

pub(super) fn read_error_response(error: ReadError) -> Response {
    match error {
        ReadError::BadRequest => response(StatusCode::BAD_REQUEST),
        ReadError::Unauthenticated => response(StatusCode::UNAUTHORIZED),
        ReadError::Decision(_) => response(StatusCode::SERVICE_UNAVAILABLE),
        ReadError::GuardedDecision(decision, deadline) => {
            super::guarded_response::hold_denial_response(*decision, deadline)
                .unwrap_or_else(|_| response(StatusCode::SERVICE_UNAVAILABLE))
        }
        ReadError::AuditUnknown(audit_id) => {
            let mut result = response(StatusCode::SERVICE_UNAVAILABLE);
            if let Ok(value) = audit_id.to_string().parse() {
                result
                    .headers_mut()
                    .insert("x-authorization-audit-id", value);
            }
            result
        }
        ReadError::Unknown => response(StatusCode::SERVICE_UNAVAILABLE),
    }
}

pub(super) fn response(status: StatusCode) -> Response {
    let mut result = status.into_response();
    result
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    result
}
