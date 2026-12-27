//! Same-tenant user-card metadata through the unified policy engine.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{
    parse_unified_user_card_detail_path, prepare_unified_authorization_request,
    verify_unified_gateway_headers_local, ObservedGatewayRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_USER_CARD_DETAIL_ROUTE,
};
use astral_db::{
    unified_candidate::UserCardDetailCandidate,
    unified_sensitive_read_audit::SensitiveReadAuditInput,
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
use uuid::Uuid;

use super::{
    rule_set_read::{read_error_response, response, ReadError, ReadSource},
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
    #[cfg(feature = "test-support")]
    pub fn user_card_read_router(self: Arc<Self>) -> Router {
        astral_common::unified_runtime::scoped_requests(
            self.card_reads(ReadSource::SnapshotFixture),
        )
    }
    pub(super) fn card_reads(self: Arc<Self>, directory: ReadSource) -> Router {
        Router::new()
            .route(UNIFIED_USER_CARD_DETAIL_ROUTE, get(read_user_card))
            .with_state((self, directory))
    }

    // Isolated tests deliberately supply incomplete graphs and unaffiliated
    // target cards. This fixture cannot run on a configured distributed owner.
    #[cfg(any(test, feature = "test-support"))]
    async fn fixture_card(
        &self,
        tenant_id: AuthorizationId,
        user_card_id: AuthorizationId,
    ) -> Result<UserCardDetailCandidate, ReadError> {
        if self.distributed_governance_required || self.rollback_request_guard.get().is_some() {
            return Err(ReadError::Unknown);
        }
        let (user,state,generation,from,until)=sqlx::query_as::<_,(Vec<u8>,Vec<u8>,u64,Option<i64>,Option<i64>)>(
            "SELECT user_id,CAST(status AS BINARY),binding_set_generation,valid_from,valid_until FROM memory_user_card WHERE tenant_id=? AND user_card_id=?"
        ).bind(tenant_id.as_bytes().as_slice()).bind(user_card_id.as_bytes().as_slice()).fetch_one(&self.pool).await.map_err(|_|ReadError::Unknown)?;
        let state = match state.as_slice() {
            b"ACTIVE" => UserCardState::Active,
            b"DISABLED" => UserCardState::Disabled,
            b"REVOKED" => UserCardState::Revoked,
            _ => return Err(ReadError::Unknown),
        };
        let validity = ValidityWindow::normalize_optional(Some(ValidityWindow { from, until }));
        if validity.is_some_and(|w| !w.is_valid()) || generation == u64::MAX || user == [0; 16] {
            return Err(ReadError::Unknown);
        }
        Ok(UserCardDetailCandidate {
            user_card_id,
            tenant_id,
            state,
            validity,
            user_id: AuthorizationId::from_bytes(user.try_into().map_err(|_| ReadError::Unknown)?),
            binding_set_generation: std::num::NonZeroU64::new(generation)
                .ok_or(ReadError::Unknown)?,
        })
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
        Ok((gateway, user_card_id, deadline))
    }

    async fn read_user_card_http(
        self: &Arc<Self>,
        directory: &ReadSource,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(Vec<u8>, UnifiedDecisionValidity, AuthorizationId, Instant), ReadError> {
        let (gateway, user_card_id, deadline) = self.bind_user_card_read(headers, actual)?;
        let started = Instant::now();
        let audit_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.read_user_card_inner(directory, &gateway, user_card_id, audit_id),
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
                if decision.is_denial() =>
            {
                "deny"
            }
            Err(ReadError::Decision(_) | ReadError::GuardedDecision(_, _))
            | Err(ReadError::AuditUnknown(_))
            | Err(ReadError::Unknown) => "pending",
        };
        metrics::histogram!("astral_unified_user_card_read_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_user_card_read_total", "outcome" => outcome).increment(1);
        result
    }

    async fn read_user_card_inner(
        self: &Arc<Self>,
        directory: &ReadSource,
        gateway: &VerifiedUnifiedGatewayContext,
        user_card_id: AuthorizationId,
        audit_id: AuthorizationId,
    ) -> Result<(Vec<u8>, UnifiedDecisionValidity), ReadError> {
        let context = gateway.context();
        let (detail, local) = match directory {
            ReadSource::Replica(reads) => {
                let (slot, detail) = reads
                    .acquire_card(gateway, user_card_id, self.limits.timeout)
                    .await
                    .ok_or(ReadError::Unknown)?;
                (detail, Some((slot, reads)))
            }
            #[cfg(any(test, feature = "test-support"))]
            ReadSource::SnapshotFixture => (
                self.fixture_card(context.identity.tenant_id, user_card_id)
                    .await?,
                None,
            ),
        };
        let bound =
            prepare_unified_authorization_request(gateway, "user_card", "read", detail.target())
                .map_err(|_| ReadError::Unknown)?;
        let actor = super::UnifiedBootstrapSelfRequest {
            authority: self,
            bound,
        };
        let request = actor
            .policy_request(audit_id, self.limits.timeout)
            .and_then(|r| r.with_card_read_fence(user_card_id))
            .map_err(|_| ReadError::Unknown)?;
        let decision = match local {
            Some((slot, reads)) => slot.evaluate(reads, &request, &actor).await,
            #[cfg(any(test, feature = "test-support"))]
            None => {
                self.policy_engine()
                    .map_err(|_| ReadError::Unknown)?
                    .evaluate(&request, &actor)
                    .await
            }
            #[cfg(not(any(test, feature = "test-support")))]
            None => return Err(ReadError::Unknown),
        };
        let (body, validity, input) = match decision {
            UnifiedPolicyDecision::Allow { validity, .. } => {
                if validity.remaining().is_none() {
                    return Err(ReadError::AuditUnknown(audit_id));
                }
                let detail = UserCardDetail::from(detail);
                let body = serde_json::to_vec(&detail).map_err(|_| ReadError::Unknown)?;
                let input = SensitiveReadAuditInput {
                    audit_id,
                    actor: context.identity,
                    session_id: context.session_id,
                    target_id: user_card_id,
                    resource: "user_card".into(),
                    action: "read".into(),
                    request_digest: *actor.bound.digest(),
                    output_digest: Sha256::digest(&body).into(),
                };
                (body, validity, input)
            }
            other => return Err(ReadError::Decision(Box::new(other))),
        };
        match directory {
            ReadSource::Replica(_) => self.audit_read(input, &validity).await?,
            #[cfg(any(test, feature = "test-support"))]
            ReadSource::SnapshotFixture => {
                // These isolated SQL schema fixtures have no cluster or WAL.
                // Never substitute them for a failed replica audit.
                use astral_db::unified_sensitive_read_audit::{
                    reconcile_sensitive_read_audit, stage_sensitive_read_audit,
                };
                if self.replica_stage.get().is_some()
                    || self.distributed_governance_required
                    || self.rollback_request_guard.get().is_some()
                {
                    return Err(ReadError::Unknown);
                }
                let error = || ReadError::AuditUnknown(audit_id);
                let mut connection = astral_db::UnifiedConnection::acquire(&self.pool)
                    .await
                    .map_err(|_| ReadError::Unknown)?;
                let mut tx = connection.begin().await.map_err(|_| error())?;
                let intent =
                    stage_sensitive_read_audit(&mut tx, &self.database, input, self.limits.timeout)
                        .await
                        .map_err(|_| error())?;
                validity.remaining().ok_or_else(error)?;
                tx.commit().await.map_err(|_| error())?;
                connection.release();
                reconcile_sensitive_read_audit(
                    &self.pool,
                    &self.database,
                    &intent,
                    self.limits.timeout,
                )
                .await
                .map_err(|_| error())?;
                validity.remaining().ok_or_else(error)?;
            }
        }
        Ok((body, validity))
    }

    pub(super) async fn audit_read(
        &self,
        input: SensitiveReadAuditInput,
        validity: &UnifiedDecisionValidity,
    ) -> Result<(), ReadError> {
        let audit_id = input.audit_id;
        // Hold the same policy fence across the durable local append. Neither
        // broker receipt nor cold materialization may extend this decision.
        let stage = self.replica_stage.get().ok_or(ReadError::Unknown)?;
        if validity.remaining().is_none() {
            return Err(ReadError::AuditUnknown(audit_id));
        }
        stage
            .control
            .record_read_attempt(input)
            .await
            .map_err(|error| {
                tracing::error!(%audit_id,?error,"read attempt WAL unconfirmed");
                ReadError::AuditUnknown(audit_id)
            })?;
        if validity.remaining().is_none() {
            return Err(ReadError::AuditUnknown(audit_id));
        }
        Ok(())
    }
}

async fn read_user_card(
    State((authority, directory)): State<(Arc<UnifiedBootstrapSelfAuthority>, ReadSource)>,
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
        .read_user_card_http(&directory, &parts.headers, &actual)
        .await
    {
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
