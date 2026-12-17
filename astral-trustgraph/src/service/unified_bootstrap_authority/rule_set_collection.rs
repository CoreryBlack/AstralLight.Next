//! Authorized, tenant-owned rule-set summaries from one locked page.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{
    parse_unified_rule_set_collection_path, prepare_unified_authorization_request,
    verify_unified_gateway_headers_local, BoundUnifiedRequest, ObservedGatewayRequest,
    UnifiedTargetCandidate, VerifiedUnifiedGatewayContext,
};
use astral_db::{
    unified_candidate::{
        rule_set_collection_target, LockedRuleSetCollectionScope, LockedRuleSetPage,
        RuleSetDetailCandidate,
    },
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
    partition_reads::Reads,
    rule_set_read::{read_error_response, response, ReadError, RuleSetReader},
    UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRequest,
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

impl TryFrom<&RuleSetDetailCandidate> for RuleSetSummary {
    type Error = ();

    fn try_from(value: &RuleSetDetailCandidate) -> Result<Self, Self::Error> {
        Ok(Self {
            rule_set_id: value.rule_set_id,
            tenant_id: value.tenant_id,
            state: value.state,
            generation: value.generation.get(),
            version: String::from_utf8(value.version.clone()).map_err(|_| ())?,
            timestamp: String::from_utf8(value.timestamp.clone()).map_err(|_| ())?,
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
        let gateway = verify_unified_gateway_headers_local(
            &self.gateway_secret,
            headers,
            actual,
            self.max_gateway_skew_ms,
            1,
        )
        .map_err(|_| ReadError::Unauthenticated)?;
        let deadline = gateway
            .local_transport_deadline()
            .ok_or(ReadError::Unauthenticated)?;
        Ok((gateway, deadline))
    }

    pub(super) fn collection_actor(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        tree: NonZeroU64,
    ) -> Result<UnifiedBootstrapSelfRequest<'_>, ReadError> {
        let context = gateway.context();
        if context.audience != self.route.audience
            || context.method != "GET"
            || context.operation_id.is_some()
            || parse_unified_rule_set_collection_path(&context.path_and_query).is_none()
        {
            return Err(ReadError::BadRequest);
        }
        let target = rule_set_collection_target(context.identity.tenant_id, tree);
        let bound = prepare_unified_authorization_request(gateway, "rule_set", "read", target)
            .map_err(|_| ReadError::Unknown)?;
        Ok(UnifiedBootstrapSelfRequest {
            authority: self,
            bound,
        })
    }

    /// Authorization completes before the business connection is acquired.
    /// The cursor selects data, never a different authorization object.
    pub(super) async fn authorize_memory_collection(
        &self,
        reads: &Reads,
        gateway: &VerifiedUnifiedGatewayContext,
    ) -> Result<(UnifiedTargetCandidate, UnifiedDecisionValidity), ReadError> {
        let (slot, tree) = reads.collection(gateway).await.ok_or(ReadError::Cold)?;
        let actor = self.collection_actor(gateway, tree)?;
        let request = actor
            .policy_request(
                AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
                self.limits.timeout,
            )
            .map_err(|_| ReadError::Unknown)?;
        let decision = slot
            .evaluate_read(
                reads.engine(),
                &request,
                gateway.candidate_token_session(),
                &actor,
            )
            .await;
        let validity = Self::collection_decision(decision)?;
        Ok((
            rule_set_collection_target(gateway.context().identity.tenant_id, tree),
            validity,
        ))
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
        Self::collection_decision(decision)
    }

    fn collection_decision(
        decision: UnifiedPolicyDecision,
    ) -> Result<UnifiedDecisionValidity, ReadError> {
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

    async fn read_collection_page(
        &self,
        scope: &mut LockedRuleSetPage<'_, '_>,
    ) -> Result<RuleSetCollection, ReadError> {
        let tenant = scope.tenant();
        let ids = scope.ids().to_vec();
        let next_after = scope.next_after();
        let mut items = Vec::with_capacity(ids.len());
        for set in ids {
            let mut item = scope
                .lock_item(&self.database, set, self.limits.timeout)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let publication = PublicationScope {
                tenant_id: tenant,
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
            items.push(RuleSetSummary::try_from(item.detail()).map_err(|_| ReadError::Unknown)?);
        }
        scope
            .verify_current(&self.database)
            .await
            .map_err(|_| ReadError::Unknown)?;
        Ok(RuleSetCollection { items, next_after })
    }

    async fn read_rule_set_collection_inner(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        directory: Option<&Reads>,
    ) -> Result<(RuleSetCollection, UnifiedDecisionValidity), ReadError> {
        let memory = match directory {
            Some(reads) => Some(self.authorize_memory_collection(reads, gateway).await?),
            None => None,
        };
        let observation = self
            .read_source_observation()
            .await
            .map_err(|_| ReadError::Unknown)?;
        let mut connection = self.pool.acquire().await.map_err(|_| ReadError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| ReadError::Unknown)?;
        let mut tx = connection.begin().await.map_err(|_| ReadError::Unknown)?;
        let result = async {
            if let Some((target, validity)) = memory {
                let mut page =
                    LockedRuleSetPage::lock(&mut tx, &self.database, gateway, self.limits.timeout)
                        .await
                        .map_err(|_| ReadError::Unknown)?;
                if page.target() != target || validity.remaining().is_none() {
                    return Err(ReadError::Unknown);
                }
                let collection = self.read_collection_page(&mut page).await?;
                // Recheck the exact captured generation and local dependencies
                // while the page is still locked. Never substitute a later grant.
                validity.remaining().ok_or(ReadError::Unknown)?;
                return Ok((collection, validity));
            }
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
            let collection = self.read_collection_page(scope.page()).await?;
            let validity = self
                .evaluate_rule_set_collection(&mut scope, gateway, &bound)
                .await?;
            Ok((collection, validity))
        }
        .await;
        tx.rollback().await.map_err(|_| ReadError::Unknown)?;
        drop(connection);
        if self
            .read_source_observation()
            .await
            .map_err(|_| ReadError::Unknown)?
            != observation
        {
            return Err(ReadError::Unknown);
        }
        result
    }

    async fn read_rule_set_collection_http(
        &self,
        directory: Option<&Reads>,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(RuleSetCollection, UnifiedDecisionValidity, Instant), ReadError> {
        let (gateway, deadline) = self.bind_rule_set_collection(headers, actual)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits
                .timeout
                .min(deadline.saturating_duration_since(started)),
            self.read_rule_set_collection_inner(&gateway, directory),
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
            | Err(ReadError::Cold | ReadError::Unknown) => "pending",
        };
        metrics::histogram!("astral_unified_rule_set_collection_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_rule_set_collection_total", "outcome" => outcome)
            .increment(1);
        result
    }
}

pub(super) async fn read_rule_set_collection(
    State(reader): State<RuleSetReader>,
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
    match reader
        .authority
        .read_rule_set_collection_http(reader.directory.as_ref(), &parts.headers, &actual)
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
