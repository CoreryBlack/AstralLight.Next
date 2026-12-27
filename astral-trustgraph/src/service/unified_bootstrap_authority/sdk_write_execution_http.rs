//! Explicitly injected same-writer SDK business execution; never auto-mounted.
use super::{
    UnifiedBootstrapSelfAuthority, UnifiedSdkWriteAttempt, UnifiedSdkWriteAttemptError,
    UnifiedSdkWriteAttemptInput,
};
use crate::service::unified_target_owner::{
    UnifiedSdkAdmissionError, UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalTargetOwner,
    UnifiedSdkMappedAdmission,
};
use astral_common::{contract::ApiResponse, unified_gateway::ObservedGatewayRequest};
use astral_db::unified_sdk_business_operation::{
    UnifiedSdkBusinessOperationStore, UnifiedSdkBusinessPostconditionReader,
};
use astral_sdk_contracts::{
    SignedUnifiedSdkBusinessObservation, UnifiedSdkBusinessRecoveryObservation,
    UnifiedWriteContext, MAX_UNIFIED_WRITE_TRANSPORT_BYTES, UNIFIED_SDK_WRITE_EXECUTION_PATH,
};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
        Method, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

/// These injected components and all competing writers need independent
/// deployment review. Pin equality alone cannot prove honest implementations.
pub struct CandidateUnifiedSdkWriteApi {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    admission: Arc<UnifiedSdkMappedAdmission>,
    owner: Arc<dyn UnifiedSdkLocalTargetOwner>,
    writer: Arc<dyn UnifiedSdkLocalBusinessWriter>,
    reader: Arc<dyn UnifiedSdkBusinessPostconditionReader>,
    decision_key_id: String,
    decision_key: ed25519_dalek::SigningKey,
    capacity: Semaphore,
}

impl CandidateUnifiedSdkWriteApi {
    pub async fn new(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        admission: Arc<UnifiedSdkMappedAdmission>,
        owner: Arc<dyn UnifiedSdkLocalTargetOwner>,
        writer: Arc<dyn UnifiedSdkLocalBusinessWriter>,
        reader: Arc<dyn UnifiedSdkBusinessPostconditionReader>,
        decision_key_id: String,
        decision_key: ed25519_dalek::SigningKey,
    ) -> Result<Self, &'static str> {
        Self::new_inner(
            authority,
            admission,
            owner,
            writer,
            reader,
            (decision_key_id, decision_key),
            None,
        )
        .await
    }

    pub(super) async fn new_with_registry(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        admission: Arc<UnifiedSdkMappedAdmission>,
        owner: Arc<dyn UnifiedSdkLocalTargetOwner>,
        writer: Arc<dyn UnifiedSdkLocalBusinessWriter>,
        reader: Arc<dyn UnifiedSdkBusinessPostconditionReader>,
        decision: (String, ed25519_dalek::SigningKey),
        registry: &astral_types::unified_authorization::RegistrySnapshot,
    ) -> Result<Self, &'static str> {
        Self::new_inner(
            authority,
            admission,
            owner,
            writer,
            reader,
            decision,
            Some(registry),
        )
        .await
    }

    async fn new_inner(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        admission: Arc<UnifiedSdkMappedAdmission>,
        owner: Arc<dyn UnifiedSdkLocalTargetOwner>,
        writer: Arc<dyn UnifiedSdkLocalBusinessWriter>,
        reader: Arc<dyn UnifiedSdkBusinessPostconditionReader>,
        decision: (String, ed25519_dalek::SigningKey),
        registry: Option<&astral_types::unified_authorization::RegistrySnapshot>,
    ) -> Result<Self, &'static str> {
        let (decision_key_id, decision_key) = decision;
        let pin = admission.registration_digest();
        if astral_sdk_contracts::identifier(&decision_key_id).is_err()
            || decision_key_id.len() > 64
            || !admission.has_independent_decision_key(&decision_key)
            || pin != owner.registration_digest()
            || pin != writer.registration_digest()
            || reader.app_id() != admission.application_id()
            || !admission.matches_policy_pins(
                authority.sdk_database().fingerprint(),
                &authority.gateway_secret,
                authority.signer.verifying_key().to_bytes(),
            )
        {
            return Err("SDK business execution pins mismatch");
        }
        let observed = if registry.is_none() {
            Some(
                authority
                    .startup_registry()
                    .await
                    .map_err(|_| "SDK registry unavailable")?,
            )
        } else {
            None
        };
        let registry = registry
            .or(observed.as_ref())
            .ok_or("SDK registry unavailable")?;
        if !super::sdk_business_registry::registry_matches_authority(&authority, registry)
            || !super::sdk_business_registry::registered_business_actions(
                registry,
                admission.manifest(),
                false,
                true,
                false,
            )
        {
            return Err("SDK business write resource or action is not active");
        }
        UnifiedSdkBusinessOperationStore::open(
            authority.sdk_pool(),
            authority.sdk_database(),
            authority.limits.timeout,
        )
        .await
        .map_err(|_| "SDK business execution schema unavailable")?;
        Ok(Self {
            authority,
            admission,
            owner,
            writer,
            reader,
            decision_key_id,
            decision_key,
            capacity: Semaphore::new(8),
        })
    }
    /// Mounting requires a reviewed same-database business owner and fencing.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_WRITE_EXECUTION_PATH, post(handle))
            .with_state(self)
    }
}

pub(super) async fn handle(
    State(api): State<Arc<CandidateUnifiedSdkWriteApi>>,
    request: Request,
) -> Response {
    let Ok(_permit) = api.capacity.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    match tokio::time::timeout(api.authority.limits.timeout, handle_bounded(&api, request)).await {
        Ok(response) => response,
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn handle_bounded(api: &CandidateUnifiedSdkWriteApi, request: Request) -> Response {
    let started = std::time::Instant::now();
    let (parts, body) = request.into_parts();
    let mut types = parts.headers.get_all(CONTENT_TYPE).iter();
    let mut encodings = parts.headers.get_all(CONTENT_ENCODING).iter();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|v| v.as_str()) != Some(UNIFIED_SDK_WRITE_EXECUTION_PATH)
        || types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
        || types.next().is_some()
        || encodings
            .next()
            .is_some_and(|v| v.as_bytes() != b"identity")
        || encodings.next().is_some()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(body, MAX_UNIFIED_WRITE_TRANSPORT_BYTES),
    )
    .await
    {
        Ok(Ok(value)) if !value.is_empty() => value,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_WRITE_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    let admitted = match api
        .admission
        .begin_write_execution(&parts.headers, &observed)
        .await
    {
        Ok(value) => Ok(value),
        Err(UnifiedSdkAdmissionError::Unknown(intent)) => {
            api.admission
                .reconcile_unknown_write_execution(intent, &parts.headers, &observed)
                .await
        }
        Err(error) => Err(error),
    };
    let (write, business_body, metadata) = match admitted {
        Ok(value) => value,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let remaining = match api.authority.limits.timeout.checked_sub(started.elapsed()) {
        Some(v) if !v.is_zero() => v,
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let ledger = match UnifiedSdkBusinessOperationStore::open(
        api.authority.sdk_pool(),
        api.authority.sdk_database(),
        remaining,
    )
    .await
    {
        Ok(value) => value,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let remaining = match api.authority.limits.timeout.checked_sub(started.elapsed()) {
        Some(v) if !v.is_zero() => v,
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let request = &write.bundle().authorization.request;
    let context = UnifiedWriteContext {
        app_id: &request.app_id,
        subject: &request.subject,
        session_token_id: &request.session_token_id,
        method: &request.method,
        path_and_query: &request.path,
        action: &request.action,
        operation_id: &request.operation_id,
        facts: &request.facts,
    };
    let mut attempt = match UnifiedSdkWriteAttempt::new(UnifiedSdkWriteAttemptInput {
        authority: &api.authority,
        admission: &api.admission,
        write: &write,
        context,
        body: &business_body,
        metadata: &metadata,
        target_owner: api.owner.as_ref(),
        business_writer: api.writer.as_ref(),
        postcondition_reader: api.reader.as_ref(),
        ledger: &ledger,
        timeout: remaining,
    }) {
        Ok(value) => value,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    if attempt.prepare_recovery_ticket().await.is_err() {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let gateway_deadline = match write.request().gateway_deadline() {
        Some(value) => value,
        None => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let response = match attempt.execute().await {
        Ok(observation) => {
            let result = UnifiedSdkBusinessRecoveryObservation {
                app_id: request.app_id.clone(),
                operation_id: request.operation_id.clone(),
                recorded_at: observation.recorded_at,
                observed_at: observation.observed_at,
            };
            let expiry = match super::sdk_denial_http::conservative_signed_expiry(|| {
                attempt.response_remaining()
            }) {
                Some(value) => value,
                None => return status(StatusCode::SERVICE_UNAVAILABLE),
            };
            let signed = match SignedUnifiedSdkBusinessObservation::sign_until(
                &api.decision_key_id,
                &api.decision_key,
                UNIFIED_SDK_WRITE_EXECUTION_PATH,
                &body,
                result,
                expiry,
            ) {
                Ok(value) => value,
                Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
            };
            let response = no_store(
                Json(ApiResponse::success(signed).with_trace_id(request.operation_id.clone()))
                    .into_response(),
            );
            let Some(guard) = attempt.take_response_guard() else {
                return status(StatusCode::SERVICE_UNAVAILABLE);
            };
            return super::guarded_response::hold_mutation_response(
                response,
                guard,
                gateway_deadline,
            )
            .unwrap_or_else(|_| status(StatusCode::SERVICE_UNAVAILABLE));
        }
        Err(UnifiedSdkWriteAttemptError::Denied(decision)) => super::sdk_denial_http::response(
            &decision,
            &api.decision_key_id,
            &api.decision_key,
            UNIFIED_SDK_WRITE_EXECUTION_PATH,
            &body,
            gateway_deadline,
        ),
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    };
    if Instant::now() >= gateway_deadline
        || (response.status() == StatusCode::OK && attempt.response_remaining().is_none())
    {
        status(StatusCode::SERVICE_UNAVAILABLE)
    } else {
        response
    }
}
fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}
fn status(code: StatusCode) -> Response {
    no_store(code.into_response())
}
