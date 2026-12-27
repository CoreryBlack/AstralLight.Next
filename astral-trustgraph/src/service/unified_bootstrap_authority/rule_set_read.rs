//! Read details from the pinned replica. SQL comparison is test-only.

mod review;
use astral_common::unified_gateway::parse_rule_set_review;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{
    parse_unified_rule_set_detail_path, prepare_unified_authorization_request,
    verify_unified_gateway_headers_local, ObservedGatewayRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_DETAIL_ROUTE,
};
use astral_db::unified_candidate::RuleSetDetailCandidate;
#[cfg(any(test, feature = "test-support"))]
use astral_db::{
    unified_candidate::PublishedRuleSetDetail,
    unified_snapshot::capture_bound_unified_snapshot_in_transaction,
};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBoundary, PublicationScopeKind, RuleSetState,
};
#[cfg(any(test, feature = "test-support"))]
use astral_types::unified_authorization::{PublicationBootstrapAnchor, PublicationScope};
use axum::{
    body::{to_bytes, Bytes},
    extract::{Request, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
#[cfg(any(test, feature = "test-support"))]
use policy_engine::{
    UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedPolicyEvidence,
    UnifiedPolicyRepository,
};
use policy_engine::{
    UnifiedDecisionValidity, UnifiedPolicyDecision, UnifiedPolicyRepositoryError as CaptureError,
    UnifiedPolicyRequest,
};
use serde::Serialize;
#[cfg(any(test, feature = "test-support"))]
use sqlx::Connection;
use uuid::Uuid;

use super::{replica_reads::Reads, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRequest};
use astral_common::unified_gateway::UnifiedTargetCandidate;
#[cfg(any(test, feature = "test-support"))]
use astral_db::unified_snapshot::UnifiedSnapshotCandidate;
#[cfg(any(test, feature = "test-support"))]
use policy_engine::UnifiedRuleReadPlan;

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

// The response is encoded once per verified target. Only a matching
// per-actor decision may expose its bytes.
pub(super) struct PreparedDetail {
    pub(super) target: UnifiedTargetCandidate,
    body: Bytes,
}

impl PreparedDetail {
    #[cfg(any(test, feature = "test-support"))]
    fn encode(detail: PublishedRuleSetDetail) -> Result<Self, CaptureError> {
        Self::from_parts(detail.boundary().clone(), detail.into_detail())
    }

    pub(super) fn from_parts(
        head: PublicationBoundary,
        candidate: RuleSetDetailCandidate,
    ) -> Result<Self, CaptureError> {
        if head.scope.kind != PublicationScopeKind::SharedRuleSet
            || head.scope.tenant_id != candidate.tenant_id
            || head.scope.aggregate_id != candidate.rule_set_id
            || head.source_generation != candidate.generation
        {
            return Err(CaptureError);
        }
        let target = candidate.target();
        let body = RuleSetDetail::try_from(candidate).map_err(|_| CaptureError)?;
        let body = serde_json::to_vec(&body).map_err(|_| CaptureError)?.into();
        Ok(Self { target, body })
    }
}

#[derive(Clone)]
pub(super) enum ReadSource {
    Replica(Reads),
    #[cfg(any(test, feature = "test-support"))]
    SnapshotFixture,
}

#[derive(Clone)]
pub(super) struct RuleSetReader {
    pub(super) authority: Arc<UnifiedBootstrapSelfAuthority>,
    pub(super) directory: ReadSource,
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
    #[cfg(any(test, feature = "test-support"))]
    pub fn rule_set_read_router(self: Arc<Self>) -> Router {
        self.rule_set_reads(ReadSource::SnapshotFixture)
    }

    pub(super) fn rule_set_reads(self: Arc<Self>, directory: ReadSource) -> Router {
        Router::new()
            .route(UNIFIED_RULE_SET_DETAIL_ROUTE, get(read_rule_set))
            .route(
                UNIFIED_RULE_SET_CREATION_PATH,
                get(super::rule_set_collection::read_rule_set_collection),
            )
            .with_state(RuleSetReader {
                authority: self,
                directory,
            })
    }

    fn bind_rule_set_read(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(VerifiedUnifiedGatewayContext, AuthorizationId, Instant), ReadError> {
        let rule_set_id = parse_unified_rule_set_detail_path(actual.path_and_query)
            .or_else(|| parse_rule_set_review(actual.path_and_query).map(|view| view.0))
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
        directory: &ReadSource,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(Bytes, UnifiedDecisionValidity, Instant), ReadError> {
        let (gateway, rule_set_id, deadline) = self.bind_rule_set_read(headers, actual)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits
                .timeout
                .min(deadline.saturating_duration_since(started)),
            self.read_rule_set_inner(&gateway, rule_set_id, directory),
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
                if decision.is_denial() =>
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

    fn detail_actor(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        rule_set_id: AuthorizationId,
        target: UnifiedTargetCandidate,
        audit: AuthorizationId,
    ) -> Result<(UnifiedBootstrapSelfRequest<'_>, UnifiedPolicyRequest), ReadError> {
        let bound = prepare_unified_authorization_request(gateway, "rule_set", "read", target)
            .map_err(|_| ReadError::Unknown)?;
        let actor = UnifiedBootstrapSelfRequest {
            authority: self,
            bound,
        };
        let request = actor
            .policy_request(audit, self.limits.timeout)
            .and_then(|request| request.with_rule_set_read_fence(rule_set_id))
            .map_err(|_| ReadError::Unknown)?;
        Ok((actor, request))
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn open_detail(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        rule_set_id: AuthorizationId,
        audit: AuthorizationId,
    ) -> Result<(DetailRepository<'_>, UnifiedPolicyRequest), ReadError> {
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
        let (actor, request) = self.detail_actor(gateway, rule_set_id, detail.target(), audit)?;
        let repository = DetailRepository {
            anchors: actor.anchors().await.map_err(|_| ReadError::Unknown)?,
            actor,
            detail,
            anchor,
        };
        Ok((repository, request))
    }

    async fn read_rule_set_inner(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        rule_set_id: AuthorizationId,
        directory: &ReadSource,
    ) -> Result<(Bytes, UnifiedDecisionValidity), ReadError> {
        let audit = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let (decision, detail) = match directory {
            ReadSource::Replica(reads) => {
                let review = parse_rule_set_review(&gateway.context().path_and_query);
                if review.is_none() {
                    let fence = self
                        .local_request_fence
                        .as_deref()
                        .ok_or(ReadError::Unknown)?;
                    reads
                        .await_detail(fence, gateway.context().identity.tenant_id, rule_set_id)
                        .await
                        .ok_or(ReadError::Unknown)?;
                }
                let slot = reads.acquire(gateway).ok_or(ReadError::Unknown)?;
                let detail = slot
                    .detail(gateway.context().identity.tenant_id, rule_set_id)
                    .ok_or(ReadError::Unknown)?;
                if let Some(view) = review {
                    let bound = prepare_unified_authorization_request(
                        gateway,
                        "rule_set",
                        "read",
                        detail.target,
                    )
                    .map_err(|_| ReadError::Unknown)?;
                    let actor = UnifiedBootstrapSelfRequest {
                        authority: self,
                        bound,
                    };
                    let request = actor
                        .policy_request(audit, self.limits.timeout)
                        .map_err(|_| ReadError::Unknown)?;
                    return match slot.evaluate(reads, &request, &actor).await {
                        UnifiedPolicyDecision::Allow { validity, .. } => {
                            self.review_rule_set(
                                gateway,
                                view,
                                detail.body,
                                validity,
                                *actor.bound.digest(),
                                audit,
                            )
                            .await
                        }
                        other => Err(ReadError::Decision(Box::new(other))),
                    };
                }
                let (actor, request) =
                    self.detail_actor(gateway, rule_set_id, detail.target.clone(), audit)?;
                let decision = slot.evaluate(reads, &request, &actor).await;
                (decision, detail.body.clone())
            }
            #[cfg(any(test, feature = "test-support"))]
            ReadSource::SnapshotFixture => {
                if parse_rule_set_review(&gateway.context().path_and_query).is_some() {
                    return Err(ReadError::Unknown);
                }
                let engine = self.policy_engine().map_err(|_| ReadError::Unknown)?;
                let (repository, request) = self.open_detail(gateway, rule_set_id, audit).await?;
                let decision = engine.evaluate(&request, &repository).await;
                let body = if matches!(decision, UnifiedPolicyDecision::Allow { .. }) {
                    PreparedDetail::encode(repository.detail)
                        .map_err(|_| ReadError::Unknown)?
                        .body
                } else {
                    Bytes::new()
                };
                (decision, body)
            }
        };
        match decision {
            UnifiedPolicyDecision::Allow { validity, .. } => Ok((detail, validity)),
            other => Err(ReadError::Decision(Box::new(other))),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
const SNAPSHOT: &str = "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY";

#[cfg(any(test, feature = "test-support"))]
struct SnapshotConnection {
    inner: sqlx::pool::PoolConnection<sqlx::MySql>,
    committed: bool,
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for SnapshotConnection {
    fn drop(&mut self) {
        // Cancellation between SET TRANSACTION and START must not leak
        // transaction characteristics into the next borrower's connection.
        if !self.committed {
            self.inner.close_on_drop();
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
async fn read_connection(
    authority: &UnifiedBootstrapSelfAuthority,
) -> Result<SnapshotConnection, CaptureError> {
    let mut connection = SnapshotConnection {
        inner: authority.pool.acquire().await.map_err(|_| CaptureError)?,
        committed: false,
    };
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection.inner)
        .await
        .map_err(|_| CaptureError)?;
    Ok(connection)
}

#[cfg(any(test, feature = "test-support"))]
struct DetailRepository<'a> {
    actor: super::UnifiedBootstrapSelfRequest<'a>,
    anchors: Vec<PublicationBootstrapAnchor>,
    anchor: PublicationBootstrapAnchor,
    detail: PublishedRuleSetDetail,
}

#[cfg(any(test, feature = "test-support"))]
impl DetailRepository<'_> {
    async fn snapshot(
        &self,
        plan: UnifiedRuleReadPlan,
    ) -> Result<UnifiedSnapshotCandidate, CaptureError> {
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
            plan,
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
        Ok(snapshot)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[async_trait::async_trait]
impl UnifiedPolicyRepository for DetailRepository<'_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, CaptureError> {
        let snapshot = self.snapshot(request.rule_read_plan()).await?;
        self.actor.authority.attest_snapshot(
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

async fn read_rule_set(State(reader): State<RuleSetReader>, request: Request) -> Response {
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
        .read_rule_set_http(&reader.directory, &parts.headers, &actual)
        .await
    {
        Ok((detail, validity, deadline)) => {
            let mut result = (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                detail,
            )
                .into_response();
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
