//! Isolated SDK read-decision transport for completing the unified chain.
//!
//! This module is available only with `test-support`. Its router must not be
//! mounted by a runtime: a short-lived decision is not a business-owner read
//! guard, a write commit permit, or proof of distributed revocation safety.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use astral_common::{
    contract::ApiResponse,
    unified_gateway::{unified_policy_denial_response, ObservedGatewayRequest},
};
use astral_sdk_contracts::{
    DecisionOutcome, SignedUnifiedAuthorizationDecision, SignedUnifiedAuthorizationRequest,
    UnifiedAuthorizationDecision, AUTHORIZATION_PATH, MAX_DECISION_TTL_MS, MAX_REQUEST_BODY_BYTES,
};
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use ed25519_dalek::SigningKey;
use policy_engine::{UnifiedDecisionValidity, UnifiedPolicyDecision, UnifiedRequestKind};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::service::unified_target_owner::{UnifiedSdkAdmissionError, UnifiedSdkMappedAdmission};

use super::UnifiedBootstrapSelfAuthority;

const MAX_IN_FLIGHT: usize = 64;
const MAX_REQUEST_TIME: Duration = Duration::from_secs(30);
const SIGNING_MARGIN_MS: u64 = 50;

/// A candidate for isolated tests only; not a production service constructor.
pub struct CandidateUnifiedSdkReadApi {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    admission: Arc<UnifiedSdkMappedAdmission>,
    decision_key_id: String,
    decision_key: SigningKey,
    capacity: Semaphore,
}

impl CandidateUnifiedSdkReadApi {
    pub fn new_for_test(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        admission: Arc<UnifiedSdkMappedAdmission>,
        decision_key_id: String,
        decision_key: SigningKey,
    ) -> Result<Self, &'static str> {
        if astral_sdk_contracts::identifier(&decision_key_id).is_err()
            || decision_key_id.len() > 64
            || !admission.matches_policy_pins(
                authority.database.fingerprint(),
                &authority.gateway_secret,
                authority.signer.verifying_key().to_bytes(),
            )
            || !admission.has_independent_decision_key(&decision_key)
        {
            return Err("invalid candidate SDK read configuration");
        }
        Ok(Self {
            authority,
            admission,
            decision_key_id,
            decision_key,
            capacity: Semaphore::new(MAX_IN_FLIGHT),
        })
    }

    /// Returns a router for an isolated listener; it is not runtime wiring.
    pub fn router_for_test(self: Arc<Self>) -> Router {
        Router::new()
            .route(AUTHORIZATION_PATH, post(handle))
            .with_state(self)
    }
}

fn one_header(headers: &HeaderMap, name: header::HeaderName, expected: &str) -> bool {
    let mut values = headers.get_all(name).iter();
    values.next().and_then(|value| value.to_str().ok()) == Some(expected) && values.next().is_none()
}

fn identity_encoding_only(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    values
        .next()
        .is_none_or(|value| value.as_bytes() == b"identity")
        && values.next().is_none()
}

async fn handle(State(api): State<Arc<CandidateUnifiedSdkReadApi>>, request: Request) -> Response {
    let started = Instant::now();
    let Ok(_permit) = api.capacity.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|path| path.as_str()) != Some(AUTHORIZATION_PATH)
        || !one_header(&parts.headers, header::CONTENT_TYPE, "application/json")
        || !identity_encoding_only(&parts.headers)
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(MAX_REQUEST_TIME, to_bytes(body, MAX_REQUEST_BODY_BYTES))
        .await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let response = match tokio::time::timeout(
        MAX_REQUEST_TIME.saturating_sub(started.elapsed()),
        api.authorize(&parts.headers, &body),
    )
    .await
    {
        Ok(response) => response,
        Err(_) => {
            tracing::warn!(
                elapsed_ms = started.elapsed().as_millis(),
                "SDK read candidate timed out"
            );
            status(StatusCode::SERVICE_UNAVAILABLE)
        }
    };
    metrics::histogram!("astral_unified_sdk_read_candidate_seconds")
        .record(started.elapsed().as_secs_f64());
    response
}

impl CandidateUnifiedSdkReadApi {
    async fn authorize(&self, headers: &HeaderMap, body: &[u8]) -> Response {
        let started = Instant::now();
        let signed: SignedUnifiedAuthorizationRequest = match serde_json::from_slice(body) {
            Ok(signed) => signed,
            Err(_) => return status(StatusCode::BAD_REQUEST),
        };
        // A write never obtains even a provisional read decision.
        if !matches!(signed.request.method.as_str(), "GET" | "HEAD") {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
        let actual = ObservedGatewayRequest {
            audience: "trustgraph",
            method: "POST",
            path_and_query: AUTHORIZATION_PATH,
            body,
            operation_id: None,
        };
        let admitted = match self.admission.begin(headers, &actual).await {
            Ok(admitted) => admitted,
            Err(UnifiedSdkAdmissionError::Unknown(intent)) => {
                // One read-only reconciliation of the original claim; never
                // insert the nonce again after an unknown commit.
                match self
                    .admission
                    .reconcile_unknown(intent, headers, &actual)
                    .await
                {
                    Ok(admitted) => admitted,
                    Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
                }
            }
            Err(UnifiedSdkAdmissionError::Replay) => return status(StatusCode::CONFLICT),
            Err(UnifiedSdkAdmissionError::Invalid) => return status(StatusCode::BAD_REQUEST),
            Err(UnifiedSdkAdmissionError::Unavailable) => {
                return status(StatusCode::SERVICE_UNAVAILABLE);
            }
        };
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis(),
            "SDK read candidate admitted"
        );
        if admitted.bound().kind() != UnifiedRequestKind::Read {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
        let request = match admitted.bound().policy_request(
            AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            self.authority.limits.timeout,
        ) {
            Ok(request) => request,
            Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
        };
        let engine = match self.authority.policy_engine() {
            Ok(engine) => engine,
            Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
        };
        let repository = match self
            .authority
            .sdk_policy_repository(&self.admission, &admitted)
        {
            Ok(repository) => repository,
            Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
        };
        let decision = engine.evaluate(&request, &repository).await;
        if admitted
            .gateway_deadline()
            .is_none_or(|deadline| Instant::now() >= deadline)
        {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis(),
            outcome = match &decision {
                UnifiedPolicyDecision::Allow { .. } => "allow",
                UnifiedPolicyDecision::Deny { .. } => "deny",
                UnifiedPolicyDecision::Pending { .. } => "pending",
            },
            "SDK read candidate evaluated"
        );
        if let UnifiedPolicyDecision::Pending { reason, audit } = &decision {
            tracing::warn!(
                ?reason,
                has_audit_intent = audit.is_some(),
                "SDK read candidate remained pending"
            );
        }
        let UnifiedPolicyDecision::Allow { validity, .. } = &decision else {
            let response = unified_policy_denial_response(&decision);
            if let (UnifiedPolicyDecision::Deny { validity, .. }, Some(deadline)) =
                (&decision, admitted.gateway_deadline())
            {
                return super::guarded_response::hold_buffered_response(
                    response,
                    validity.clone(),
                    deadline,
                )
                .unwrap_or_else(|_| status(StatusCode::SERVICE_UNAVAILABLE));
            }
            return response;
        };
        // Keep the original durable claim live across the decision. This does
        // not replace the later business-owner guard or revoke fencing.
        if self
            .admission
            .check_replay_for_policy(&admitted)
            .await
            .is_err()
        {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
        let Some(gateway_deadline) = admitted.gateway_deadline() else {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Some((issued_at, expires_at)) = decision_window(validity, gateway_deadline) else {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        };
        let request = &admitted.signed_request().request;
        let candidate = match UnifiedAuthorizationDecision::bound_to(
            request,
            hex::encode(admitted.mapping_digest()),
            DecisionOutcome::Allow,
            None,
            issued_at,
            expires_at,
        ) {
            Ok(candidate) => candidate,
            Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
        };
        let signed = match SignedUnifiedAuthorizationDecision::sign(
            &self.decision_key_id,
            &self.decision_key,
            candidate,
        ) {
            Ok(signed) => signed,
            Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
        };
        if admitted
            .gateway_deadline()
            .is_none_or(|deadline| Instant::now() >= deadline)
            || validity.remaining().is_none()
            || now_ms().is_none_or(|now| now < issued_at || now >= expires_at)
        {
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
        let response = no_store(
            Json(ApiResponse::success(signed).with_trace_id(request.request_id.clone()))
                .into_response(),
        );
        super::guarded_response::hold_buffered_response(
            response,
            validity.clone(),
            gateway_deadline,
        )
        .unwrap_or_else(|_| status(StatusCode::SERVICE_UNAVAILABLE))
    }
}

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

fn decision_window(
    validity: &UnifiedDecisionValidity,
    gateway_deadline: Instant,
) -> Option<(u64, u64)> {
    let now = now_ms()?;
    let remaining_ms: u64 = validity.remaining()?.as_millis().try_into().ok()?;
    let gateway_remaining_ms: u64 = gateway_deadline
        .checked_duration_since(Instant::now())?
        .as_millis()
        .try_into()
        .ok()?;
    let monotonic_end = now.checked_add(remaining_ms.checked_sub(SIGNING_MARGIN_MS)?)?;
    let gateway_end = now.checked_add(gateway_remaining_ms.checked_sub(SIGNING_MARGIN_MS)?)?;
    let absolute_end = u64::try_from(validity.valid_until())
        .ok()?
        .checked_mul(1_000)?;
    let expiry = monotonic_end
        .min(absolute_end)
        .min(gateway_end)
        .min(now.checked_add(MAX_DECISION_TTL_MS)?);
    (expiry > now).then_some((now, expiry))
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn status(code: StatusCode) -> Response {
    no_store(code.into_response())
}
