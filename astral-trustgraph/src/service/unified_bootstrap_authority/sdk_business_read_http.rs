//! Explicitly injected protected SDK business read router; not auto-mounted.
use super::{
    UnifiedBootstrapSelfAuthority, UnifiedSdkBusinessReadError, UnifiedSdkLocalBusinessReader,
};
use crate::service::unified_target_owner::{
    UnifiedSdkAdmissionError, UnifiedSdkLocalTargetOwner, UnifiedSdkMappedAdmission,
};
use astral_common::{contract::ApiResponse, unified_gateway::ObservedGatewayRequest};
use astral_sdk_contracts::{
    SignedUnifiedSdkBusinessReadRequest, SignedUnifiedSdkBusinessReadResponse,
    UnifiedSdkBusinessReadResponse, MAX_REQUEST_BODY_BYTES, MAX_UNIFIED_SDK_READ_RESPONSE_BYTES,
    UNIFIED_SDK_READ_EXECUTION_PATH,
};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
        Method, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

/// Pinned owner and reader must independently be audited, use the same writer
/// and cover every competing business and authority writer.
pub struct CandidateUnifiedSdkBusinessReadApi {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    admission: Arc<UnifiedSdkMappedAdmission>,
    owner: Arc<dyn UnifiedSdkLocalTargetOwner>,
    reader: Arc<dyn UnifiedSdkLocalBusinessReader>,
    decision_key_id: String,
    decision_key: ed25519_dalek::SigningKey,
    capacity: Semaphore,
}

impl CandidateUnifiedSdkBusinessReadApi {
    pub async fn new(
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        admission: Arc<UnifiedSdkMappedAdmission>,
        owner: Arc<dyn UnifiedSdkLocalTargetOwner>,
        reader: Arc<dyn UnifiedSdkLocalBusinessReader>,
        decision_key_id: String,
        decision_key: ed25519_dalek::SigningKey,
    ) -> Result<Self, &'static str> {
        Self::new_inner(
            authority,
            admission,
            owner,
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
        owner: Arc<dyn UnifiedSdkLocalTargetOwner>,
        reader: Arc<dyn UnifiedSdkLocalBusinessReader>,
        decision_key_id: String,
        decision_key: ed25519_dalek::SigningKey,
        registry: &astral_types::unified_authorization::RegistrySnapshot,
    ) -> Result<Self, &'static str> {
        Self::new_inner(
            authority,
            admission,
            owner,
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
        owner: Arc<dyn UnifiedSdkLocalTargetOwner>,
        reader: Arc<dyn UnifiedSdkLocalBusinessReader>,
        decision_key_id: String,
        decision_key: ed25519_dalek::SigningKey,
        registry: Option<&astral_types::unified_authorization::RegistrySnapshot>,
    ) -> Result<Self, &'static str> {
        let registration = admission.registration_digest();
        if registration == [0; 32]
            || astral_sdk_contracts::identifier(&decision_key_id).is_err()
            || decision_key_id.len() > 64
            || !admission.has_independent_decision_key(&decision_key)
            || owner.registration_digest() != registration
            || reader.registration_digest() != registration
            || !admission.matches_policy_pins(
                authority.database.fingerprint(),
                &authority.gateway_secret,
                authority.signer.verifying_key().to_bytes(),
            )
        {
            return Err("SDK business read pins mismatch");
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
                true,
                false,
                false,
            )
        {
            return Err("SDK business read resource or action is not active");
        }
        authority
            .verify_sensitive_read_schema()
            .await
            .map_err(|_| "sensitive audit schema unavailable")?;
        Ok(Self {
            authority,
            admission,
            owner,
            reader,
            decision_key_id,
            decision_key,
            capacity: Semaphore::new(8),
        })
    }
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_SDK_READ_EXECUTION_PATH, post(handle))
            .with_state(self)
    }
}

pub(super) async fn handle(
    State(api): State<Arc<CandidateUnifiedSdkBusinessReadApi>>,
    request: Request,
) -> Response {
    let Ok(_permit) = api.capacity.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let started = Instant::now();
    let (parts, body) = request.into_parts();
    let mut types = parts.headers.get_all(CONTENT_TYPE).iter();
    let mut encodings = parts.headers.get_all(CONTENT_ENCODING).iter();
    if parts.method != Method::POST
        || parts.uri.path_and_query().map(|v| v.as_str()) != Some(UNIFIED_SDK_READ_EXECUTION_PATH)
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
        Duration::from_secs(10).min(api.authority.limits.timeout),
        to_bytes(body, MAX_REQUEST_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(value)) if !value.is_empty() => value,
        _ => return status(StatusCode::BAD_REQUEST),
    };
    let signed: SignedUnifiedSdkBusinessReadRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_SDK_READ_EXECUTION_PATH,
        body: &body,
        operation_id: None,
    };
    let remaining = match api.authority.limits.timeout.checked_sub(started.elapsed()) {
        Some(v) if !v.is_zero() => v,
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let admitted = match tokio::time::timeout(
        remaining,
        api.admission.begin_read_execution(&parts.headers, &actual),
    )
    .await
    {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(UnifiedSdkAdmissionError::Unknown(intent))) => {
            let remaining = match api.authority.limits.timeout.checked_sub(started.elapsed()) {
                Some(v) if !v.is_zero() => v,
                _ => return status(StatusCode::SERVICE_UNAVAILABLE),
            };
            match tokio::time::timeout(
                remaining,
                api.admission
                    .reconcile_unknown_read_execution(intent, &parts.headers, &actual),
            )
            .await
            {
                Ok(value) => value,
                Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
            }
        }
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let admitted = match admitted {
        Ok(value) if value.signed_request() == &signed.authorization => value,
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let gateway_deadline = match admitted.gateway_deadline() {
        Some(value) => value,
        None => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let remaining = match api.authority.limits.timeout.checked_sub(started.elapsed()) {
        Some(v) if !v.is_zero() => v,
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let result = api
        .authority
        .read_sdk_business_once_with_budget(
            &api.admission,
            admitted,
            api.owner.as_ref(),
            api.reader.as_ref(),
            remaining,
        )
        .await;
    match result {
        Ok(observation) => {
            let audit_id = observation.audit_id.to_string();
            let payload = match UnifiedSdkBusinessReadResponse::new(
                &signed.authorization.request,
                &audit_id,
                observation.valid_until(),
                &observation.body,
            ) {
                Ok(value) => value,
                Err(_) => return audit_unknown(&audit_id),
            };
            let signed_response = match SignedUnifiedSdkBusinessReadResponse::sign(
                &api.decision_key_id,
                &api.decision_key,
                payload,
            ) {
                Ok(value) => value,
                Err(_) => return audit_unknown(&audit_id),
            };
            let encoded = match serde_json::to_vec(
                &ApiResponse::success(signed_response)
                    .with_trace_id(signed.authorization.request.request_id.clone()),
            ) {
                Ok(value) if value.len() <= MAX_UNIFIED_SDK_READ_RESPONSE_BYTES => value,
                _ => return audit_unknown(&audit_id),
            };
            if !observation.is_current() {
                return audit_unknown(&audit_id);
            }
            let Ok(header) = audit_id.parse() else {
                return status(StatusCode::SERVICE_UNAVAILABLE);
            };
            let mut response = Response::new(Body::from(encoded));
            response.headers_mut().insert(
                CONTENT_TYPE,
                "application/json".parse().expect("static header"),
            );
            response
                .headers_mut()
                .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
            response
                .headers_mut()
                .insert("x-authorization-audit-id", header);
            if !observation.is_current() {
                return audit_unknown(&audit_id);
            }
            let (validity, deadline) = observation.into_response_guard();
            super::guarded_response::hold_buffered_response(response, validity, deadline)
                .unwrap_or_else(|_| audit_unknown(&audit_id))
        }
        Err(UnifiedSdkBusinessReadError::Decision(decision)) => {
            let response = super::sdk_denial_http::response(
                &decision,
                &api.decision_key_id,
                &api.decision_key,
                UNIFIED_SDK_READ_EXECUTION_PATH,
                &body,
                gateway_deadline,
            );
            if Instant::now() >= gateway_deadline {
                status(StatusCode::SERVICE_UNAVAILABLE)
            } else {
                response
            }
        }
        Err(UnifiedSdkBusinessReadError::AuditUnknown(id)) => audit_unknown(&id.to_string()),
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn status(code: StatusCode) -> Response {
    let mut response = code.into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, "no-store".parse().expect("static header"));
    response
}
fn audit_unknown(audit_id: &str) -> Response {
    let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
    if let Ok(value) = audit_id.parse() {
        response
            .headers_mut()
            .insert("x-authorization-audit-id", value);
    }
    response
}
