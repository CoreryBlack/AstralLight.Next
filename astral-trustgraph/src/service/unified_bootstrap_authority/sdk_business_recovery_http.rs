//! Explicitly injected SDK recovery router; not mounted by any runtime.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_common::{
    contract::ApiResponse,
    unified_gateway::{ObservedGatewayRequest, UNIFIED_SDK_BUSINESS_RECOVERY_PATH},
};
use astral_db::unified_sdk_business_operation::{
    UnifiedSdkBusinessOperationStore, UnifiedSdkBusinessPostconditionReader,
};
use astral_sdk_contracts::{
    SignedUnifiedSdkBusinessObservation, UnifiedSdkBusinessRecoveryObservation,
    UnifiedSdkBusinessRecoveryRequest,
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
use tokio::sync::Semaphore;

use super::{
    sdk_recovery_ticket::MAX_TICKET_BYTES, UnifiedBootstrapSelfAuthority, UnifiedSdkRecoveryError,
};
use crate::service::unified_target_owner::UnifiedSdkMappedAdmission;

const MAX_IN_FLIGHT: usize = 32;

/// Hosts must independently audit the owner reader, writer topology and
/// deployment pins. Constructing or routing this value does not prove them.
pub struct CandidateUnifiedSdkRecoveryApi {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    admission: Arc<UnifiedSdkMappedAdmission>,
    reader: Arc<dyn UnifiedSdkBusinessPostconditionReader>,
    decision_key_id: String,
    decision_key: ed25519_dalek::SigningKey,
    capacity: Semaphore,
}

impl CandidateUnifiedSdkRecoveryApi {
    pub async fn new(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        admission: Arc<UnifiedSdkMappedAdmission>,
        reader: Arc<dyn UnifiedSdkBusinessPostconditionReader>,
        decision_key_id: String,
        decision_key: ed25519_dalek::SigningKey,
    ) -> Result<Self, &'static str> {
        Self::new_inner(
            authority,
            admission,
            reader,
            decision_key_id,
            decision_key,
            None,
        )
        .await
    }

    pub(super) async fn new_with_registry(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        admission: Arc<UnifiedSdkMappedAdmission>,
        reader: Arc<dyn UnifiedSdkBusinessPostconditionReader>,
        decision_key_id: String,
        decision_key: ed25519_dalek::SigningKey,
        registry: &astral_types::unified_authorization::RegistrySnapshot,
    ) -> Result<Self, &'static str> {
        Self::new_inner(
            authority,
            admission,
            reader,
            decision_key_id,
            decision_key,
            Some(registry),
        )
        .await
    }

    async fn new_inner(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        admission: Arc<UnifiedSdkMappedAdmission>,
        reader: Arc<dyn UnifiedSdkBusinessPostconditionReader>,
        decision_key_id: String,
        decision_key: ed25519_dalek::SigningKey,
        registry: Option<&astral_types::unified_authorization::RegistrySnapshot>,
    ) -> Result<Self, &'static str> {
        if astral_sdk_contracts::identifier(&decision_key_id).is_err()
            || decision_key_id.len() > 64
            || !admission.has_independent_decision_key(&decision_key)
            || reader.app_id() != admission.application_id()
            || !admission.matches_policy_pins(
                authority.sdk_database().fingerprint(),
                &authority.gateway_secret,
                authority.signer.verifying_key().to_bytes(),
            )
        {
            return Err("SDK recovery pins mismatch");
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
                false,
                true,
            )
        {
            return Err("SDK recovery resource or action is not active");
        }
        UnifiedSdkBusinessOperationStore::open(
            authority.sdk_pool(),
            authority.sdk_database(),
            authority.limits.timeout,
        )
        .await
        .map_err(|_| "SDK recovery schema unavailable")?;
        authority
            .verify_sdk_audit()
            .await
            .map_err(|_| "sensitive audit schema unavailable")?;
        Ok(Self {
            authority,
            admission,
            reader,
            decision_key_id,
            decision_key,
            capacity: Semaphore::new(MAX_IN_FLIGHT),
        })
    }

    /// The caller explicitly decides where this candidate router is mounted.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_BUSINESS_RECOVERY_PATH, post(handle))
            .with_state(self)
    }
}

pub(super) async fn handle(
    State(api): State<Arc<CandidateUnifiedSdkRecoveryApi>>,
    request: Request,
) -> Response {
    let Ok(_permit) = api.capacity.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let started = std::time::Instant::now();
    let (parts, body) = request.into_parts();
    let mut types = parts.headers.get_all(CONTENT_TYPE).iter();
    let mut encodings = parts.headers.get_all(CONTENT_ENCODING).iter();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|v| v.as_str())
            != Some(UNIFIED_SDK_BUSINESS_RECOVERY_PATH)
        || types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
        || types.next().is_some()
        || encodings
            .next()
            .is_some_and(|v| v.as_bytes() != b"identity")
        || encodings.next().is_some()
    {
        return status(StatusCode::BAD_REQUEST);
    }
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, MAX_TICKET_BYTES))
        .await
    {
        Ok(Ok(body)) if !body.is_empty() => body,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let query: UnifiedSdkBusinessRecoveryRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    if query.validate().is_err() || query.lookup.app_id != api.admission.application_id() {
        return status(StatusCode::BAD_REQUEST);
    }
    let lookup = query.lookup;
    let remaining = match api.authority.limits.timeout.checked_sub(started.elapsed()) {
        Some(value) if !value.is_zero() => value,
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
        Some(value) if !value.is_zero() => value,
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
        body: &body,
        operation_id: None,
    };
    let result = api
        .authority
        .observe_sdk_business_recovery_with_budget(
            &api.admission,
            &parts.headers,
            &observed,
            &ledger,
            api.reader.as_ref(),
            remaining,
        )
        .await;
    match result {
        Ok(observation) => {
            let wall_ms = match SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|v| u64::try_from(v.as_millis()).ok())
            {
                Some(value) => value,
                None => return status(StatusCode::SERVICE_UNAVAILABLE),
            };
            let remaining_ms = match observation
                .remaining()
                .and_then(|v| u64::try_from(v.as_millis()).ok())
                .and_then(|v| v.checked_sub(1))
            {
                Some(value) if value > 0 => value.min(astral_sdk_contracts::MAX_DECISION_TTL_MS),
                _ => return status(StatusCode::SERVICE_UNAVAILABLE),
            };
            let expiry = match wall_ms.checked_add(remaining_ms) {
                Some(value) => value,
                None => return status(StatusCode::SERVICE_UNAVAILABLE),
            };
            let output = UnifiedSdkBusinessRecoveryObservation {
                app_id: lookup.app_id,
                operation_id: lookup.operation_id.clone(),
                recorded_at: observation.observation.recorded_at,
                observed_at: observation.observation.observed_at,
            };
            let signed = match SignedUnifiedSdkBusinessObservation::sign_until(
                &api.decision_key_id,
                &api.decision_key,
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &body,
                output,
                expiry,
            ) {
                Ok(value) => value,
                Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
            };
            if !observation.is_current() {
                return status(StatusCode::SERVICE_UNAVAILABLE);
            }
            let response = no_store(
                Json(ApiResponse::success(signed).with_trace_id(lookup.operation_id))
                    .into_response(),
            );
            let (validity, deadline) = observation.into_response_guard();
            super::guarded_response::hold_buffered_response(response, validity, deadline)
                .unwrap_or_else(|_| status(StatusCode::SERVICE_UNAVAILABLE))
        }
        Err(UnifiedSdkRecoveryError::AuditUnknown(id)) => {
            let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
            if let Ok(value) = id.to_string().parse() {
                response
                    .headers_mut()
                    .insert("x-authorization-audit-id", value);
            }
            response
        }
        // Keep actor mismatch, unknown key and unverifiable ticket externally
        // indistinguishable after the selector has passed syntax validation.
        Err(UnifiedSdkRecoveryError::Invalid | UnifiedSdkRecoveryError::Unavailable) => {
            status(StatusCode::SERVICE_UNAVAILABLE)
        }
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
