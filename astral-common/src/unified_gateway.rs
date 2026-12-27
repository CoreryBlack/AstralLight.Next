//! Candidate signed Gateway context for the unified dual-card model.
//!
//! The bootstrap self-context route uses this protocol between Gateway and
//! TrustGraph. Other business routes and governance writes are not migrated.
//! A valid MAC proves neither an active session nor an authorization decision;
//! the receiving service re-reads session authority and uses PolicyEngine.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;
const DOMAIN: &[u8] = b"astrallight/gateway-unified-context/1\0";
const MAX_CLOCK_SKEW_MS: u64 = 60_000;
const MAX_BODY_BYTES: usize = 1024 * 1024 * 1024;

/// Exact initial unified self-context route and its registered policy action.
pub const UNIFIED_SELF_CONTEXT_PATH: &str = "/main/api/v1/users/me/authorization-contexts/current";
pub const UNIFIED_SELF_CONTEXT_RESOURCE: &str = "user_profile";
/// Reserved candidate path for request-bound governance batches; it is not
/// registered until same-transaction admission and publication are complete.
pub const UNIFIED_GOVERNANCE_BATCH_PATH: &str = "/main/api/v1/authorization-batches";
/// Exact owner-only reconciliation of one original signed governance batch.
pub const UNIFIED_GOVERNANCE_RECONCILE_PATH: &str = "/main/api/v1/authorization-batches/reconcile";
/// A new, initially unbound user card for an existing identity in this tenant.
pub const UNIFIED_USER_CARD_ISSUANCE_PATH: &str = "/main/api/v1/user-card-issuances";
/// Read-only reconciliation of the exact original card issuance request.
pub const UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH: &str =
    "/main/api/v1/user-card-issuances/reconcile";
/// Tenant-scoped, policy-protected user-card metadata.
pub const UNIFIED_USER_CARD_DETAIL_ROUTE: &str = "/main/api/v1/user-cards/{id}";
/// Canonical Identity collection path; creating an identity grants no card.
pub const UNIFIED_USER_CREATION_PATH: &str = "/api/v1/auth/users";
/// Read-only reconciliation of the exact original identity creation request.
pub const UNIFIED_USER_CREATION_RECONCILE_PATH: &str = "/api/v1/auth/user-creations/reconcile";
pub const UNIFIED_USER_CREATION_MAX_BODY: usize = 4096;

#[derive(Debug, thiserror::Error)]
#[error("invalid unified identity creation configuration")]
pub struct UnifiedIdentityCreationConfigError;

/// Gateway and Identity must use the same explicit creation-route selection.
pub fn unified_identity_creation_enabled_from_env(
) -> Result<bool, UnifiedIdentityCreationConfigError> {
    match std::env::var("ASTRAL_UNIFIED_IDENTITY_CREATION_ENABLED") {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "true" => Ok(true),
        Ok(value) if value == "false" => Ok(false),
        _ => Err(UnifiedIdentityCreationConfigError),
    }
}
/// Existing canonical collection path, reserved for unified rule-set creation.
pub const MAX_RULE_SET_CREATION_BODY: usize = 2 * 1024 * 1024 + 65536;
pub const UNIFIED_RULE_SET_CREATION_PATH: &str = "/main/api/v1/rule-sets";
/// Read-only reconciliation of an exact original rule-set creation request.
pub const UNIFIED_RULE_SET_CREATION_RECONCILE_PATH: &str =
    "/main/api/v1/rule-set-creations/reconcile";
/// Explicitly governed SDK application, subject and tenant mapping changes.
pub const UNIFIED_SDK_MAPPING_CHANGE_PATH: &str = "/main/api/v1/sdk-mapping-changes";
/// Owner-only reconciliation using the exact original mapping command.
pub const UNIFIED_SDK_MAPPING_RECONCILE_PATH: &str = "/main/api/v1/sdk-mapping-changes/reconcile";
/// Reserved, owner-only SDK business outcome observation.
pub use astral_sdk_contracts::UNIFIED_SDK_BUSINESS_RECOVERY_PATH;
/// Shared bound for the exact Gateway and TrustGraph mapping request bytes.
pub const UNIFIED_SDK_MAPPING_CHANGE_MAX_BODY: usize = 8 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("invalid unified SDK mapping route selection")]
pub struct UnifiedSdkMappingConfigError;

fn parse_sdk_mapping_enabled(value: Option<&str>) -> Result<bool, UnifiedSdkMappingConfigError> {
    match value {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(UnifiedSdkMappingConfigError),
    }
}

/// Read once at service startup. Gateway and TrustGraph must use the same
/// deployment-owned value; it does not replace the preflight or PolicyEngine.
pub fn unified_sdk_mapping_enabled_from_env() -> Result<bool, UnifiedSdkMappingConfigError> {
    match std::env::var("ASTRAL_UNIFIED_SDK_MAPPING_ENABLED") {
        Ok(value) => parse_sdk_mapping_enabled(Some(&value)),
        Err(std::env::VarError::NotPresent) => parse_sdk_mapping_enabled(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(UnifiedSdkMappingConfigError),
    }
}
/// Canonical detail route; the literal request path is signed separately.
pub const UNIFIED_RULE_SET_DETAIL_ROUTE: &str = "/main/api/v1/rule-sets/{id}";

mod decision_http;
mod governance;
pub mod guarded_response;
mod request;
mod rule_set_route;
mod token;
mod user_card_route;
mod wire;
pub use governance::{
    bind_governance_receipt, bind_unified_governance_request, BoundUnifiedGovernanceAction,
    BoundUnifiedGovernanceRequest, EditResolution, UnifiedGovernanceRequestError, WholeRuleSetEdit,
    MAX_UNIFIED_GOVERNANCE_BODY_BYTES,
};
pub use request::{
    bind_verified_unified_sdk_request, prepare_unified_authorization_request,
    prepare_unified_sdk_recovery_request, verify_unified_sdk_read_execution,
    verify_unified_sdk_write_execution, BoundUnifiedRequest, UnifiedAuthorizationRequestError,
    UnifiedSdkEnvelopeInput, UnifiedSdkMappedTarget, UnifiedTargetCandidate,
    VerifiedUnifiedSdkEnvelope, VerifiedUnifiedSdkWriteEnvelope, VerifiedUnifiedSdkWriteExecution,
};
pub use rule_set_route::{
    parse_rule_set_review, parse_unified_rule_set_collection_path,
    parse_unified_rule_set_detail_path,
};
pub use token::{
    HistoricalUnifiedRefresh, UnifiedAccessClaims, UnifiedAccessVerifier, UnifiedRefreshClaims,
    UnifiedRefreshVerifier, UnifiedTokenError, VerifiedUnifiedAccess, VerifiedUnifiedRefresh,
    UNIFIED_ACCESS_TYP, UNIFIED_REFRESH_TYP,
};
pub use user_card_route::parse_unified_user_card_detail_path;
pub use wire::{
    encode_unified_gateway_headers, verify_unified_gateway_headers, HostedGatewayContext,
};

/// Facts that a Gateway intends to sign after validating the user's session.
/// Their source remains the Identity/session authority, not client headers.
#[derive(Clone, PartialEq, Eq)]
pub struct UnifiedGatewayContext {
    pub identity: CandidateIdentity,
    pub session_id: AuthorizationId,
    pub session_generation: NonZeroU64,
    pub session_epoch: NonZeroU64,
    pub token_id: AuthorizationId,
    pub family_id: AuthorizationId,
    /// Exclusive expiration of the verified access token, in Unix seconds.
    pub token_expires_at: i64,
    /// Sensitive digest of the exact access token; do not log this context.
    pub token_digest: [u8; 32],
    pub audience: String,
    pub method: String,
    /// The exact forwarded path and query, without normalization or fragment.
    pub path_and_query: String,
    pub body_digest: [u8; 32],
    /// Sensitive write handlers must separately require a stable operation ID.
    pub operation_id: Option<AuthorizationId>,
    pub issued_at_ms: i64,
}

/// Actual request bytes observed independently by the receiving service.
pub struct ObservedGatewayRequest<'a> {
    pub audience: &'a str,
    pub method: &'a str,
    pub path_and_query: &'a str,
    pub body: &'a [u8],
    pub operation_id: Option<AuthorizationId>,
}

/// The MAC and request binding have been checked. Session validity, sender
/// network identity, replay protection and access are still unproven.
#[derive(Clone)]
pub struct VerifiedUnifiedGatewayContext(UnifiedGatewayContext, Option<Instant>);

impl VerifiedUnifiedGatewayContext {
    pub fn context(&self) -> &UnifiedGatewayContext {
        &self.0
    }

    /// Deadline captured by local verification; supplied-time verification
    /// intentionally has no local deadline and cannot provide this evidence.
    pub fn local_transport_deadline(&self) -> Option<Instant> {
        self.1
    }

    /// Derive a conservative local deadline from the trusted wall-clock
    /// sample used for verification. Capture `started` before that sample.
    /// This transport deadline is not session or authorization evidence.
    pub fn transport_deadline(
        &self,
        started: Instant,
        verified_at_ms: i64,
        max_clock_skew_ms: u64,
    ) -> Result<Instant, UnifiedGatewayError> {
        if verified_at_ms <= 0
            || max_clock_skew_ms == 0
            || max_clock_skew_ms > MAX_CLOCK_SKEW_MS
            || verified_at_ms.abs_diff(self.0.issued_at_ms) > max_clock_skew_ms
        {
            return Err(UnifiedGatewayError::InvalidTime);
        }
        let skew =
            i64::try_from(max_clock_skew_ms).map_err(|_| UnifiedGatewayError::InvalidTime)?;
        let remaining: u64 = self
            .0
            .issued_at_ms
            .checked_add(skew)
            .and_then(|end| end.checked_sub(verified_at_ms))
            .and_then(|value| value.checked_sub(1))
            .and_then(|value| value.try_into().ok())
            .filter(|value: &u64| *value > 0)
            .ok_or(UnifiedGatewayError::InvalidTime)?;
        let deadline = started
            .checked_add(Duration::from_millis(remaining))
            .ok_or(UnifiedGatewayError::InvalidTime)?;
        let deadline = self.1.map_or(deadline, |first| deadline.min(first));
        if Instant::now() >= deadline {
            return Err(UnifiedGatewayError::InvalidTime);
        }
        Ok(deadline)
    }

    /// Transport-bound values only; a session-owner read is still required.
    pub fn candidate_token_session(&self) -> policy_engine::unified_rules::CandidateTokenSession {
        policy_engine::unified_rules::CandidateTokenSession {
            binding: policy_engine::unified_rules::CandidateSessionBinding {
                session_id: self.0.session_id,
                token_id: self.0.token_id,
                family_id: self.0.family_id,
                generation: self.0.session_generation,
                epoch: self.0.session_epoch,
            },
            token_expires_at: self.0.token_expires_at,
            token_digest: self.0.token_digest,
        }
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedGatewayError {
    #[error("gateway context headers are missing, duplicated, mixed or malformed")]
    InvalidHeaders,
    #[error("gateway signing key has an invalid length")]
    InvalidKey,
    #[error("gateway context has invalid identity, session or request fields")]
    InvalidContext,
    #[error("gateway context timestamp is outside its allowed window")]
    InvalidTime,
    #[error("observed request exceeds its configured size limit")]
    BodyTooLarge,
    #[error("gateway context does not bind the observed request")]
    RequestMismatch,
    #[error("gateway signature is invalid")]
    InvalidSignature,
}

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn validate_context(context: &UnifiedGatewayContext) -> Result<(), UnifiedGatewayError> {
    let ids = [
        context.identity.user_id,
        context.identity.identity_card_id,
        context.identity.user_card_id,
        context.identity.tenant_id,
        context.session_id,
        context.token_id,
        context.family_id,
    ];
    if ids.into_iter().any(|id| !nonzero(id))
        || context.operation_id.is_some_and(|id| !nonzero(id))
        || context.session_generation.get() == u64::MAX
        || context.session_epoch.get() == u64::MAX
        || context.token_expires_at <= 0
        || context
            .token_expires_at
            .checked_mul(1_000)
            .is_none_or(|expiry| context.issued_at_ms >= expiry)
        || context.issued_at_ms <= 0
        || context.audience.is_empty()
        || context.audience.len() > 128
        || !context.audience.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
        || context.method.is_empty()
        || context.method.len() > 32
        || !context.method.bytes().all(|byte| byte.is_ascii_uppercase())
        || !context.path_and_query.starts_with('/')
        || context.path_and_query.len() > 8192
        || !context
            .path_and_query
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'#')
    {
        return Err(UnifiedGatewayError::InvalidContext);
    }
    Ok(())
}

fn update(mac: &mut HmacSha256, value: &[u8]) {
    mac.update(&(value.len() as u64).to_be_bytes());
    mac.update(value);
}

fn signed_mac(
    secret: &[u8],
    context: &UnifiedGatewayContext,
) -> Result<HmacSha256, UnifiedGatewayError> {
    if !(32..=1024).contains(&secret.len()) {
        return Err(UnifiedGatewayError::InvalidKey);
    }
    validate_context(context)?;
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| UnifiedGatewayError::InvalidKey)?;
    mac.update(DOMAIN);
    for id in [
        context.identity.user_id,
        context.identity.identity_card_id,
        context.identity.user_card_id,
        context.identity.tenant_id,
        context.session_id,
        context.token_id,
        context.family_id,
    ] {
        update(&mut mac, id.as_bytes());
    }
    update(&mut mac, &context.session_generation.get().to_be_bytes());
    update(&mut mac, &context.session_epoch.get().to_be_bytes());
    update(&mut mac, &context.token_expires_at.to_be_bytes());
    update(&mut mac, &context.token_digest);
    update(&mut mac, context.audience.as_bytes());
    update(&mut mac, context.method.as_bytes());
    update(&mut mac, context.path_and_query.as_bytes());
    update(&mut mac, &context.body_digest);
    match context.operation_id {
        None => update(&mut mac, &[0]),
        Some(id) => {
            update(&mut mac, &[1]);
            update(&mut mac, id.as_bytes());
        }
    }
    update(&mut mac, &context.issued_at_ms.to_be_bytes());
    Ok(mac)
}

/// Hash the exact body bytes; the caller applies route-specific size limits.
pub fn unified_gateway_body_digest(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

/// Create a MAC for a validated context. This does not authenticate a session.
pub fn sign_unified_gateway_context(
    secret: &[u8],
    context: &UnifiedGatewayContext,
) -> Result<[u8; 32], UnifiedGatewayError> {
    Ok(signed_mac(secret, context)?.finalize().into_bytes().into())
}

/// Verify the exact request at its receiving service. `max_body_bytes` must be
/// set by the route owner and is capped; it is checked before hashing the body.
/// This prevents modifying query or body after signing but is not replay defense.
pub fn verify_unified_gateway_context(
    secret: &[u8],
    context: UnifiedGatewayContext,
    signature: &[u8],
    actual: &ObservedGatewayRequest<'_>,
    now_ms: i64,
    max_clock_skew_ms: u64,
    max_body_bytes: usize,
) -> Result<VerifiedUnifiedGatewayContext, UnifiedGatewayError> {
    if max_body_bytes == 0 || max_body_bytes > MAX_BODY_BYTES || actual.body.len() > max_body_bytes
    {
        return Err(UnifiedGatewayError::BodyTooLarge);
    }
    if now_ms <= 0
        || max_clock_skew_ms == 0
        || max_clock_skew_ms > MAX_CLOCK_SKEW_MS
        || now_ms.abs_diff(context.issued_at_ms) > max_clock_skew_ms
        || context
            .token_expires_at
            .checked_mul(1_000)
            .is_none_or(|expiry| now_ms >= expiry)
    {
        return Err(UnifiedGatewayError::InvalidTime);
    }
    let mac = signed_mac(secret, &context)?;
    mac.verify_slice(signature)
        .map_err(|_| UnifiedGatewayError::InvalidSignature)?;
    if context.audience != actual.audience
        || context.method != actual.method
        || context.path_and_query != actual.path_and_query
        || context.operation_id != actual.operation_id
        || context.body_digest != unified_gateway_body_digest(actual.body)
    {
        return Err(UnifiedGatewayError::RequestMismatch);
    }
    Ok(VerifiedUnifiedGatewayContext(context, None))
}

/// Verify using this process's clock samples and retain the conservative
/// monotonic transport deadline in the resulting context and its clones.
pub fn verify_unified_gateway_headers_local(
    secret: &[u8],
    headers: &axum::http::HeaderMap,
    actual: &ObservedGatewayRequest<'_>,
    max_clock_skew_ms: u64,
    max_body_bytes: usize,
) -> Result<VerifiedUnifiedGatewayContext, UnifiedGatewayError> {
    let started = Instant::now();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| UnifiedGatewayError::InvalidTime)?
        .as_millis()
        .try_into()
        .map_err(|_| UnifiedGatewayError::InvalidTime)?;
    let mut verified = verify_unified_gateway_headers(
        secret,
        headers,
        actual,
        now_ms,
        max_clock_skew_ms,
        max_body_bytes,
    )?;
    verified.1 = Some(verified.transport_deadline(started, now_ms, max_clock_skew_ms)?);
    Ok(verified)
}

#[cfg(test)]
mod tests;

/// In-process response extension only. No wire encoding or bearer secret.
#[derive(Clone)]
pub struct LocalSessionNotice(
    pub astral_types::unified_authorization::CandidateIdentity,
    pub policy_engine::unified_rules::CandidateTokenSession,
    pub Option<policy_engine::unified_request_fence::LocalFenceObservation>,
);
