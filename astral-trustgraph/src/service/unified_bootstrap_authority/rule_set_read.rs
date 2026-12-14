//! Read one rule-set detail only from independently verified consistent snapshots.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{
    parse_unified_rule_set_detail_path, prepare_unified_authorization_request,
    verify_unified_gateway_headers_local, ObservedGatewayRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_DETAIL_ROUTE,
};
use astral_db::{
    unified_candidate::{PublishedRuleSetDetail, RuleSetDetailCandidate},
    unified_snapshot::capture_bound_unified_snapshot_in_transaction,
};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
    RuleSetState,
};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use policy_engine::{
    UnifiedCaptureNonce, UnifiedDecisionValidity, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt,
    UnifiedPolicyDecision, UnifiedPolicyEvidence, UnifiedPolicyRepository,
    UnifiedPolicyRepositoryError as CaptureError, UnifiedPolicyRequest,
};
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
            self.limits
                .timeout
                .min(deadline.saturating_duration_since(started)),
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
        let scope = PublicationScope {
            tenant_id: gateway.context().identity.tenant_id,
            aggregate_id: rule_set_id,
            kind: PublicationScopeKind::SharedRuleSet,
        };
        // Wait inside the transport budget, without a DB connection or a reader
        // registration that the publisher would itself have to drain.
        if let Some(fence) = &self.local_request_fence {
            while fence
                .rule_set_publication_pending(scope.tenant_id, rule_set_id)
                .map_err(|_| ReadError::Unknown)?
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        let (anchor, detail) = {
            let mut connection = read_connection(self)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let mut tx = connection
                .inner
                .begin_with(SNAPSHOT)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let anchor = self
                .resolve_rule_set_anchor_in_transaction(&mut tx, scope)
                .await
                .map_err(|_| ReadError::Unknown)?;
            let detail = PublishedRuleSetDetail::capture(
                &mut tx,
                &self.database,
                gateway,
                &anchor,
                self.governance_public_key(),
                self.limits.timeout,
            )
            .await
            .map_err(|_| ReadError::Unknown)?;
            tx.commit().await.map_err(|_| ReadError::Unknown)?;
            connection.committed = true;
            (anchor, detail)
        };
        let bound =
            prepare_unified_authorization_request(gateway, "rule_set", "read", detail.target())
                .map_err(|_| ReadError::Unknown)?;
        let actor = super::UnifiedBootstrapSelfRequest {
            authority: self,
            bound,
        };
        let request = actor
            .policy_request(
                AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
                self.limits.timeout,
            )
            .and_then(|request| request.with_rule_set_read_fence(rule_set_id))
            .map_err(|_| ReadError::Unknown)?;
        let engine = self.policy_engine().map_err(|_| ReadError::Unknown)?;
        let repository = DetailRepository {
            anchors: actor.anchors().await.map_err(|_| ReadError::Unknown)?,
            actor,
            detail,
            anchor,
        };
        let decision = engine.evaluate(&request, &repository).await;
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
                RuleSetDetail::try_from(repository.detail.into_detail())
                    .map(|detail| (detail, validity))
                    .map_err(|_| ReadError::Unknown)
            }
            other => Err(ReadError::Decision(Box::new(other))),
        }
    }
}

const SNAPSHOT: &str = "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY";

struct SnapshotConnection {
    inner: sqlx::pool::PoolConnection<sqlx::MySql>,
    committed: bool,
}

impl Drop for SnapshotConnection {
    fn drop(&mut self) {
        // Cancellation between SET TRANSACTION and START must not leak
        // transaction characteristics into the next borrower's connection.
        if !self.committed {
            self.inner.close_on_drop();
        }
    }
}

async fn read_connection(
    authority: &UnifiedBootstrapSelfAuthority,
) -> Result<SnapshotConnection, CaptureError> {
    let mut connection = SnapshotConnection {
        inner: authority
            .read_pool
            .acquire()
            .await
            .map_err(|_| CaptureError)?,
        committed: false,
    };
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection.inner)
        .await
        .map_err(|_| CaptureError)?;
    Ok(connection)
}

struct DetailRepository<'a> {
    actor: super::UnifiedBootstrapSelfRequest<'a>,
    anchors: Vec<PublicationBootstrapAnchor>,
    anchor: PublicationBootstrapAnchor,
    detail: PublishedRuleSetDetail,
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for DetailRepository<'_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, CaptureError> {
        if !self.actor.transport_is_current() {
            return Err(CaptureError);
        }
        let authority = self.actor.authority;
        // A new snapshot on every observation. Reusing a REPEATABLE READ
        // transaction would hide commits between evaluation and final check.
        let mut connection = read_connection(authority).await?;
        let mut tx = connection
            .inner
            .begin_with(SNAPSHOT)
            .await
            .map_err(|_| CaptureError)?;
        let snapshot = capture_bound_unified_snapshot_in_transaction(
            &mut tx,
            &authority.database,
            &self.actor.bound,
            &self.anchors,
            request.rule_read_plan(),
            authority.limits,
        )
        .await
        .map_err(|_| CaptureError)?;
        self.detail
            .recheck(
                &mut tx,
                &authority.database,
                &self.anchor,
                authority.governance_public_key(),
                authority.limits.timeout,
                &snapshot,
            )
            .await
            .map_err(|_| CaptureError)?;
        tx.commit().await.map_err(|_| CaptureError)?;
        connection.committed = true;
        drop(connection);
        if !self.actor.transport_is_current() {
            return Err(CaptureError);
        }
        authority.attest_snapshot(
            &self.actor.bound,
            request,
            nonce,
            &self.anchors,
            &snapshot,
            None,
        )
    }
    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, CaptureError> {
        self.actor.persist_deny(intent).await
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
