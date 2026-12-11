//! Authorized, tenant-owned rule-set summaries from one locked page.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::{
    parse_unified_rule_set_collection_path, prepare_unified_authorization_request,
    verify_unified_gateway_headers, BoundUnifiedRequest, ObservedGatewayRequest,
    VerifiedUnifiedGatewayContext,
};
use astral_db::{
    unified_candidate::{LockedRuleSetCollectionScope, RuleSetDetailCandidate},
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
    Json,
};
use policy_engine::{UnifiedDecisionValidity, UnifiedPolicyDecision};
use serde::Serialize;
use sqlx::Connection;
use uuid::Uuid;

use super::{
    rule_set_read::{read_error_response, response, ReadError},
    UnifiedBootstrapSelfAuthority,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleSetSummary {
    rule_set_id: AuthorizationId,
    tenant_id: AuthorizationId,
    state: RuleSetState,
    generation: u64,
    version: String,
    timestamp: String,
    hash: String,
}

impl TryFrom<RuleSetDetailCandidate> for RuleSetSummary {
    type Error = ();

    fn try_from(value: RuleSetDetailCandidate) -> Result<Self, Self::Error> {
        Ok(Self {
            rule_set_id: value.rule_set_id,
            tenant_id: value.tenant_id,
            state: value.state,
            generation: value.generation.get(),
            version: String::from_utf8(value.version).map_err(|_| ())?,
            timestamp: String::from_utf8(value.timestamp).map_err(|_| ())?,
            hash: hex::encode(value.hash),
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleSetCollection {
    items: Vec<RuleSetSummary>,
    next_after: Option<AuthorizationId>,
}

impl UnifiedBootstrapSelfAuthority {
    fn bind_rule_set_collection(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(VerifiedUnifiedGatewayContext, Instant), ReadError> {
        if actual.audience != self.route.audience
            || actual.method != "GET"
            || !actual.body.is_empty()
            || actual.operation_id.is_some()
            || parse_unified_rule_set_collection_path(actual.path_and_query).is_none()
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
        Ok((gateway, deadline))
    }

    async fn evaluate_rule_set_collection(
        &self,
        scope: &mut LockedRuleSetCollectionScope<'_, '_>,
        gateway: &VerifiedUnifiedGatewayContext,
        bound: &BoundUnifiedRequest,
    ) -> Result<UnifiedDecisionValidity, ReadError> {
        let request = bound
            .policy_request(
                AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
                self.limits.timeout,
            )
            .map_err(|_| ReadError::Unknown)?;
        let engine = self.policy_engine().map_err(|_| ReadError::Unknown)?;
        let repository = self
            .rule_set_collection_policy_repository(scope, gateway, bound)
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
                "unified rule-set collection deny audit needs reconciliation"
            );
        }
        match decision {
            UnifiedPolicyDecision::Allow { validity, .. } => Ok(validity),
            other => Err(ReadError::Decision(Box::new(other))),
        }
    }

    async fn read_rule_set_collection_inner(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
    ) -> Result<(RuleSetCollection, UnifiedDecisionValidity), ReadError> {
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
                .lock_rule_set_collection(&self.database, gateway, self.limits.timeout)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let bound =
                prepare_unified_authorization_request(gateway, "rule_set", "read", scope.target())
                    .map_err(|_| ReadError::Unknown)?;
            self.evaluate_rule_set_collection(&mut scope, gateway, &bound)
                .await?;
            let ids = scope.ids().to_vec();
            let next_after = scope.next_after();
            let mut items = Vec::with_capacity(ids.len());
            for set in ids {
                let mut item = scope
                    .lock_item(&self.database, set, self.limits.timeout)
                    .await
                    .map_err(|_| ReadError::Unknown)?;
                let publication = PublicationScope {
                    tenant_id: context.identity.tenant_id,
                    aggregate_id: set,
                    kind: PublicationScopeKind::SharedRuleSet,
                };
                let anchor = self
                    .resolve_rule_set_anchor_in_transaction(item.transaction(), publication)
                    .await
                    .map_err(|_| ReadError::Unknown)?;
                item.verify_publication(
                    &self.database,
                    &anchor,
                    self.signer.verifying_key().to_bytes(),
                    self.limits.timeout,
                )
                .await
                .map_err(|_| ReadError::Unknown)?;
                items.push(
                    RuleSetSummary::try_from(item.detail().clone())
                        .map_err(|_| ReadError::Unknown)?,
                );
            }
            scope
                .verify_current(&self.database)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let validity = self
                .evaluate_rule_set_collection(&mut scope, gateway, &bound)
                .await?;
            Ok((RuleSetCollection { items, next_after }, validity))
        }
        .await;
        tx.rollback().await.map_err(|_| ReadError::Unknown)?;
        result
    }

    async fn read_rule_set_collection_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(RuleSetCollection, UnifiedDecisionValidity, Instant), ReadError> {
        let (gateway, deadline) = self.bind_rule_set_collection(headers, actual)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.read_rule_set_collection_inner(&gateway),
        )
        .await
        .unwrap_or(Err(ReadError::Unknown));
        let result = match result {
            _ if Instant::now() >= deadline => Err(ReadError::Unknown),
            Ok((_, ref validity)) if validity.remaining().is_none() => Err(ReadError::Unknown),
            Ok((collection, validity)) => Ok((collection, validity, deadline)),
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
        metrics::histogram!("astral_unified_rule_set_collection_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_rule_set_collection_total", "outcome" => outcome)
            .increment(1);
        result
    }
}

pub(super) async fn read_rule_set_collection(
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
    match authority
        .read_rule_set_collection_http(&parts.headers, &actual)
        .await
    {
        Ok((collection, validity, deadline)) => {
            let mut result = Json(collection).into_response();
            result
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            super::guarded_response::hold_buffered_response(result, validity, deadline)
                .unwrap_or_else(|_| response(StatusCode::SERVICE_UNAVAILABLE))
        }
        Err(error) => read_error_response(error),
    }
}
