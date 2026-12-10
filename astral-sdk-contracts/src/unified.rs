//! Wire candidates for the unified distributed authorization edition.
//!
//! A signature binds these bytes; it does not establish the app's ownership,
//! mappings, session, replay status, policy evidence, or business commit.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{
    signing::digest_hex,
    types::{invalid, validate_method, validate_positive_target_id},
    validation::{
        bounded_identifier, opaque_identifier, validate_digest, validate_path, validate_revision,
    },
    ContractError, DecisionOutcome, ExternalSubject, ResourceOperation, AUTHORIZATION_HTTP_METHOD,
    AUTHORIZATION_PATH, MAX_CLOCK_SKEW_MS, MAX_DECISION_REASON_BYTES, MAX_DECISION_TTL_MS,
    MAX_REQUEST_BODY_BYTES,
};

pub const UNIFIED_AUTHORIZATION_SCHEMA_VERSION: u8 = 2;
/// Read-only recovery observation; it is not a business commit permit.
pub const UNIFIED_SDK_BUSINESS_RECOVERY_PATH: &str =
    "/main/api/v1/sdk-business-operations/reconcile";
/// Candidate same-writer business read transport; never a standalone ALLOW.
pub const UNIFIED_SDK_READ_EXECUTION_PATH: &str = "/main/api/v1/sdk-business-reads";
pub const MAX_UNIFIED_SDK_READ_OUTPUT_BYTES: usize = 1024 * 1024;
pub const MAX_UNIFIED_SDK_READ_RESPONSE_BYTES: usize = 1_500_000;
const REQUEST_DOMAIN: &str = "astral-sdk-unified-authorization-request-v2";
const DECISION_DOMAIN: &str = "astral-sdk-unified-authorization-decision-v2";

/// A separate app signature authorizes use of the business-read transport.
/// An ordinary signed decision request alone cannot be substituted here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedUnifiedSdkBusinessReadRequest {
    pub authorization: SignedUnifiedAuthorizationRequest,
    pub execution_signature: String,
}

fn business_read_request_signing_bytes(
    authorization: &SignedUnifiedAuthorizationRequest,
) -> Result<Vec<u8>, ContractError> {
    authorization.request.validate()?;
    if !matches!(authorization.request.method.as_str(), "GET" | "HEAD") {
        return Err(invalid("business_read", "read method required"));
    }
    let encoded = encode(authorization)?;
    if encoded.len() > MAX_REQUEST_BODY_BYTES {
        return Err(ContractError::PayloadTooLarge);
    }
    #[derive(Serialize)]
    struct SignaturePayload<'a> {
        domain: &'static str,
        http_method: &'static str,
        http_path: &'static str,
        app_id: &'a str,
        key_id: &'a str,
        authorization_sha256: String,
    }
    encode(&SignaturePayload {
        domain: "astral-sdk-unified-business-read-request-v1",
        http_method: "POST",
        http_path: UNIFIED_SDK_READ_EXECUTION_PATH,
        app_id: &authorization.request.app_id,
        key_id: &authorization.request.key_id,
        authorization_sha256: digest_hex(&encoded),
    })
}

impl SignedUnifiedSdkBusinessReadRequest {
    pub fn sign(
        key: &SigningKey,
        request: UnifiedAuthorizationRequest,
    ) -> Result<Self, ContractError> {
        if key.to_bytes() == [0; 32] || key.verifying_key().is_weak() {
            return Err(ContractError::InvalidSignature);
        }
        let authorization = SignedUnifiedAuthorizationRequest::sign(key, request)?;
        let execution_signature = URL_SAFE_NO_PAD.encode(
            key.sign(&business_read_request_signing_bytes(&authorization)?)
                .to_bytes(),
        );
        let result = Self {
            authorization,
            execution_signature,
        };
        if encode(&result)?.len() > MAX_REQUEST_BODY_BYTES {
            return Err(ContractError::PayloadTooLarge);
        }
        Ok(result)
    }

    /// Both signatures are checked against the same deployment-pinned key.
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), ContractError> {
        if key.is_weak() || encode(self)?.len() > MAX_REQUEST_BODY_BYTES {
            return Err(ContractError::InvalidSignature);
        }
        self.authorization.verify(key)?;
        verify_signature(
            key,
            &business_read_request_signing_bytes(&self.authorization)?,
            &self.execution_signature,
        )
    }
}

/// Exact output of the original read after its sensitive audit is reconciled.
/// The response does not prove future authorization or successful delivery.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnifiedSdkBusinessReadResponse {
    app_id: String,
    request_id: String,
    operation_id: String,
    request_digest: String,
    audit_id: String,
    valid_until: i64,
    body_base64: String,
}

impl std::fmt::Debug for UnifiedSdkBusinessReadResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnifiedSdkBusinessReadResponse")
            .finish_non_exhaustive()
    }
}

fn canonical_read_audit_id(value: &str) -> bool {
    value.len() == 36
        && value != "00000000-0000-0000-0000-000000000000"
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

impl UnifiedSdkBusinessReadResponse {
    pub fn new(
        request: &UnifiedAuthorizationRequest,
        audit_id: &str,
        valid_until: i64,
        body: &[u8],
    ) -> Result<Self, ContractError> {
        request.validate()?;
        if !matches!(request.method.as_str(), "GET" | "HEAD")
            || !canonical_read_audit_id(audit_id)
            || valid_until <= 0
            || body.len() > MAX_UNIFIED_SDK_READ_OUTPUT_BYTES
            || (request.method == "HEAD" && !body.is_empty())
        {
            return Err(invalid(
                "business_read",
                "invalid read output or audit identity",
            ));
        }
        Ok(Self {
            app_id: request.app_id.clone(),
            request_id: request.request_id.clone(),
            operation_id: request.operation_id.clone(),
            request_digest: request.digest()?,
            audit_id: audit_id.to_owned(),
            valid_until,
            body_base64: URL_SAFE_NO_PAD.encode(body),
        })
    }

    pub fn audit_id(&self) -> &str {
        &self.audit_id
    }

    /// Callers must bound the raw JSON before deserialization. This validates
    /// response correlation and encoding but does not itself authenticate TLS.
    pub fn decode_for(
        &self,
        request: &UnifiedAuthorizationRequest,
        now_ms: u64,
    ) -> Result<Vec<u8>, ContractError> {
        self.ensure_fresh_for(request, now_ms)?;
        let body = URL_SAFE_NO_PAD
            .decode(&self.body_base64)
            .map_err(|_| invalid("business_read", "invalid base64url"))?;
        if body.len() > MAX_UNIFIED_SDK_READ_OUTPUT_BYTES
            || URL_SAFE_NO_PAD.encode(&body) != self.body_base64
            || (request.method == "HEAD" && !body.is_empty())
        {
            return Err(invalid("business_read", "noncanonical or invalid output"));
        }
        Ok(body)
    }

    /// This checks correlation and time only; signature verification remains
    /// mandatory before returning any decoded business bytes.
    pub fn ensure_fresh_for(
        &self,
        request: &UnifiedAuthorizationRequest,
        now_ms: u64,
    ) -> Result<(), ContractError> {
        request.validate_at(now_ms)?;
        let expiry = u64::try_from(self.valid_until)
            .ok()
            .and_then(|value| value.checked_mul(1_000))
            .ok_or_else(|| invalid("business_read", "invalid expiry"))?;
        if !matches!(request.method.as_str(), "GET" | "HEAD")
            || self.app_id != request.app_id
            || self.request_id != request.request_id
            || self.operation_id != request.operation_id
            || self.request_digest != request.digest()?
            || now_ms >= expiry
            || expiry > now_ms.saturating_add(MAX_DECISION_TTL_MS + 1_000)
            || !canonical_read_audit_id(&self.audit_id)
            || self.body_base64.len() > (MAX_UNIFIED_SDK_READ_OUTPUT_BYTES * 4).div_ceil(3)
        {
            return Err(invalid(
                "business_read",
                "request or audit identity mismatch",
            ));
        }
        Ok(())
    }
}

/// Authority signature over the entire bounded response and its exact route.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedUnifiedSdkBusinessReadResponse {
    pub key_id: String,
    pub response: UnifiedSdkBusinessReadResponse,
    pub signature: String,
}

impl std::fmt::Debug for SignedUnifiedSdkBusinessReadResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedUnifiedSdkBusinessReadResponse")
            .finish_non_exhaustive()
    }
}

fn read_response_signing_bytes(
    key_id: &str,
    response: &UnifiedSdkBusinessReadResponse,
) -> Result<Vec<u8>, ContractError> {
    bounded_identifier(key_id, "key_id", 64)?;
    if response.body_base64.len() > (MAX_UNIFIED_SDK_READ_OUTPUT_BYTES * 4).div_ceil(3)
        || !canonical_read_audit_id(&response.audit_id)
    {
        return Err(invalid("business_read", "invalid response shape"));
    }
    let payload = encode(response)?;
    if payload.len() > MAX_UNIFIED_SDK_READ_RESPONSE_BYTES {
        return Err(ContractError::PayloadTooLarge);
    }
    #[derive(Serialize)]
    struct SignaturePayload<'a> {
        domain: &'static str,
        http_path: &'static str,
        key_id: &'a str,
        response_sha256: String,
    }
    encode(&SignaturePayload {
        domain: "astral-sdk-unified-business-read-response-v1",
        http_path: UNIFIED_SDK_READ_EXECUTION_PATH,
        key_id,
        response_sha256: digest_hex(&payload),
    })
}

impl SignedUnifiedSdkBusinessReadResponse {
    pub fn sign(
        key_id: impl Into<String>,
        key: &SigningKey,
        response: UnifiedSdkBusinessReadResponse,
    ) -> Result<Self, ContractError> {
        let key_id = key_id.into();
        if key.to_bytes() == [0; 32] || key.verifying_key().is_weak() {
            return Err(ContractError::InvalidSignature);
        }
        let signature = URL_SAFE_NO_PAD.encode(
            key.sign(&read_response_signing_bytes(&key_id, &response)?)
                .to_bytes(),
        );
        Ok(Self {
            key_id,
            response,
            signature,
        })
    }

    /// Inspect against an explicit clock sample; applications should use
    /// `verify_current` when preparing a response to their own caller.
    pub fn verify(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        request: &UnifiedAuthorizationRequest,
        now_ms: u64,
    ) -> Result<Vec<u8>, ContractError> {
        if key.is_weak() || self.key_id != expected_key_id {
            return Err(ContractError::KeyIdMismatch);
        }
        self.response.ensure_fresh_for(request, now_ms)?;
        verify_signature(
            key,
            &read_response_signing_bytes(&self.key_id, &self.response)?,
            &self.signature,
        )?;
        self.response.decode_for(request, now_ms)
    }

    pub fn verify_current(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        request: &UnifiedAuthorizationRequest,
    ) -> Result<Vec<u8>, ContractError> {
        let started = Instant::now();
        let now = current_unix_millis()?;
        let expiry = u64::try_from(self.response.valid_until)
            .ok()
            .and_then(|v| v.checked_mul(1_000))
            .ok_or(ContractError::DecisionExpired)?;
        let remaining = expiry
            .checked_sub(now)
            .and_then(|v| v.checked_sub(1))
            .ok_or(ContractError::DecisionExpired)?;
        let deadline = started
            .checked_add(Duration::from_millis(remaining))
            .ok_or(ContractError::DecisionExpired)?;
        let body = self.verify(key, expected_key_id, request, now)?;
        self.response
            .ensure_fresh_for(request, current_unix_millis()?)?;
        if Instant::now() >= deadline {
            return Err(ContractError::DecisionExpired);
        }
        Ok(body)
    }
}

/// Stable selector for a previously persisted recovery ticket. Gateway and
/// authority independently authenticate the current original actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnifiedSdkBusinessRecoveryLookup {
    pub app_id: String,
    pub operation_id: String,
}

impl UnifiedSdkBusinessRecoveryLookup {
    pub fn validate(&self) -> Result<(), ContractError> {
        bounded_identifier(&self.app_id, "app_id", 64)?;
        bounded_identifier(&self.operation_id, "operation_id", 64)
    }
}

/// Historical source/audit observation, not a current authorization decision
/// or proof of the original COMMIT timestamp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnifiedSdkBusinessRecoveryObservation {
    pub app_id: String,
    pub operation_id: String,
    pub recorded_at: i64,
    pub observed_at: i64,
}

impl UnifiedSdkBusinessRecoveryObservation {
    pub fn validate_for(
        &self,
        request: &UnifiedSdkBusinessRecoveryLookup,
    ) -> Result<(), ContractError> {
        request.validate()?;
        if self.app_id != request.app_id
            || self.operation_id != request.operation_id
            || self.recorded_at <= 0
            || self.observed_at < self.recorded_at
        {
            return Err(invalid(
                "recovery_observation",
                "request or observation mismatch",
            ));
        }
        Ok(())
    }
}

mod observation;
mod owner;
mod write_intent;
pub use observation::{
    SignedUnifiedSdkBusinessDenial, SignedUnifiedSdkBusinessObservation,
    UnifiedSdkBusinessRecoveryRequest,
};
pub use owner::{
    SignedUnifiedTargetChallenge, SignedUnifiedTargetObservation, UnifiedTargetChallenge,
    UnifiedTargetObservation, VerifiedUnifiedTargetChallenge, VerifiedUnifiedTargetObservation,
    MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS, MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS,
};
pub use write_intent::{
    SignedUnifiedWriteBundle, SignedUnifiedWriteIntent, UnifiedSdkWriteExecution,
    UnifiedWriteContext, UnifiedWriteIntent, UnifiedWriteVerification,
    MAX_UNIFIED_WRITE_BODY_BYTES, MAX_UNIFIED_WRITE_BUNDLE_BYTES, MAX_UNIFIED_WRITE_METADATA_BYTES,
    MAX_UNIFIED_WRITE_TRANSPORT_BYTES, UNIFIED_SDK_WRITE_EXECUTION_PATH,
};

/// Candidate business facts from an application. The server must establish
/// that the registered owner supplied and independently revalidated them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedResourceFacts {
    pub resource_type: String,
    /// Positive decimal identifier in the application's own namespace.
    pub target_id: String,
    /// External identifier requiring a trusted mapping to a unified tenant.
    pub external_tenant_id: String,
    /// Optional external owner requiring a trusted mapping to a unified user.
    pub owner: Option<ExternalSubject>,
    /// Nonzero, non-exhausted owner-maintained resource generation.
    pub revision: u64,
    pub operation: ResourceOperation,
}

impl UnifiedResourceFacts {
    pub fn validate(&self) -> Result<(), ContractError> {
        bounded_identifier(&self.resource_type, "resource_type", 64)?;
        validate_positive_target_id(&self.target_id)?;
        opaque_identifier(&self.external_tenant_id)
            .map_err(|_| invalid("external_tenant_id", "invalid identifier"))?;
        if self.revision == 0 || self.revision == u64::MAX {
            return Err(invalid("facts.revision", "invalid resource generation"));
        }
        if let Some(owner) = &self.owner {
            if self.operation == ResourceOperation::ScopedCollection {
                return Err(invalid(
                    "facts.owner",
                    "collection cannot have an object owner",
                ));
            }
            owner.validate()?;
        }
        Ok(())
    }
}

/// The Gateway-derived session is checked independently against `session_token_id`;
/// neither this signed body nor the external subject supplies a platform identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedAuthorizationRequest {
    pub schema_version: u8,
    pub app_id: String,
    pub key_id: String,
    pub manifest_digest: String,
    pub manifest_revision: String,
    pub request_id: String,
    /// Unpadded base64url nonce generated with at least 128 bits of entropy.
    pub nonce: String,
    pub timestamp_ms: u64,
    pub session_token_id: String,
    pub subject: ExternalSubject,
    pub method: String,
    pub path: String,
    pub action: String,
    pub operation_id: String,
    pub facts: UnifiedResourceFacts,
}

impl UnifiedAuthorizationRequest {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != UNIFIED_AUTHORIZATION_SCHEMA_VERSION {
            return Err(invalid("schema_version", "unsupported unified edition"));
        }
        bounded_identifier(&self.app_id, "app_id", 64)?;
        bounded_identifier(&self.key_id, "key_id", 64)?;
        validate_digest(&self.manifest_digest, "manifest_digest")?;
        validate_revision(&self.manifest_revision, "manifest_revision")?;
        bounded_identifier(&self.request_id, "request_id", 64)?;
        validate_nonce(&self.nonce, "nonce")?;
        if self.timestamp_ms == 0 {
            return Err(invalid("timestamp_ms", "must be positive"));
        }
        opaque_identifier(&self.session_token_id)
            .map_err(|_| invalid("session_token_id", "invalid identifier"))?;
        self.subject.validate()?;
        validate_method(&self.method)?;
        validate_path(&self.path, true)?;
        bounded_identifier(&self.action, "action", 64)?;
        bounded_identifier(&self.operation_id, "operation_id", 64)?;
        self.facts.validate()?;
        if encode(self)?.len() > MAX_REQUEST_BODY_BYTES {
            return Err(ContractError::PayloadTooLarge);
        }
        Ok(())
    }

    pub fn validate_at(&self, now_ms: u64) -> Result<(), ContractError> {
        self.validate()?;
        if self.timestamp_ms.abs_diff(now_ms) > MAX_CLOCK_SKEW_MS {
            return Err(invalid(
                "timestamp_ms",
                "outside the accepted clock-skew window",
            ));
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String, ContractError> {
        self.validate()?;
        Ok(digest_hex(&encode(self)?))
    }

    pub fn facts_digest(&self) -> Result<String, ContractError> {
        self.facts.validate()?;
        Ok(digest_hex(&encode(&self.facts)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUnifiedAuthorizationRequest {
    pub request: UnifiedAuthorizationRequest,
    pub signature: String,
}

impl SignedUnifiedAuthorizationRequest {
    pub fn sign(
        key: &SigningKey,
        request: UnifiedAuthorizationRequest,
    ) -> Result<Self, ContractError> {
        let signature = key.sign(&request_signing_bytes(&request)?);
        Ok(Self {
            request,
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }

    /// The key must be selected from the trusted app registration, not the request.
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), ContractError> {
        verify_signature(key, &request_signing_bytes(&self.request)?, &self.signature)
    }
}

fn request_signing_bytes(request: &UnifiedAuthorizationRequest) -> Result<Vec<u8>, ContractError> {
    request.validate()?;
    encode(&RequestSignaturePayload {
        domain: REQUEST_DOMAIN,
        http_method: AUTHORIZATION_HTTP_METHOD,
        http_path: AUTHORIZATION_PATH,
        body_sha256: &digest_hex(&encode(request)?),
    })
}

#[derive(Serialize)]
struct RequestSignaturePayload<'a> {
    domain: &'static str,
    http_method: &'static str,
    http_path: &'static str,
    body_sha256: &'a str,
}

/// The result scope repeats the owner facts so the consumer can recheck the
/// exact target and generation against its own authoritative business state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedDecisionScope {
    pub app_id: String,
    pub subject: ExternalSubject,
    pub action: String,
    pub operation_id: String,
    pub facts: UnifiedResourceFacts,
}

impl UnifiedDecisionScope {
    fn from_request(request: &UnifiedAuthorizationRequest) -> Self {
        Self {
            app_id: request.app_id.clone(),
            subject: request.subject.clone(),
            action: request.action.clone(),
            operation_id: request.operation_id.clone(),
            facts: request.facts.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedAuthorizationDecision {
    pub schema_version: u8,
    pub request_digest: String,
    pub facts_digest: String,
    pub request_id: String,
    pub scope: UnifiedDecisionScope,
    pub mapping_revision: String,
    pub outcome: DecisionOutcome,
    pub reason: Option<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl UnifiedAuthorizationDecision {
    /// The authority supplies the earliest applicable deadline; the short TTL
    /// is an upper bound and does not itself prove revocation or commit safety.
    pub fn bound_to(
        request: &UnifiedAuthorizationRequest,
        mapping_revision: impl Into<String>,
        outcome: DecisionOutcome,
        reason: Option<String>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, ContractError> {
        request.validate_at(issued_at_ms)?;
        let decision = Self {
            schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
            request_digest: request.digest()?,
            facts_digest: request.facts_digest()?,
            request_id: request.request_id.clone(),
            scope: UnifiedDecisionScope::from_request(request),
            mapping_revision: mapping_revision.into(),
            outcome,
            reason,
            issued_at_ms,
            expires_at_ms,
        };
        decision.validate_for(request, issued_at_ms)?;
        Ok(decision)
    }

    fn validate_shape(&self) -> Result<(), ContractError> {
        if self.schema_version != UNIFIED_AUTHORIZATION_SCHEMA_VERSION {
            return Err(invalid("schema_version", "unsupported unified edition"));
        }
        validate_digest(&self.request_digest, "decision.request_digest")?;
        validate_digest(&self.facts_digest, "decision.facts_digest")?;
        bounded_identifier(&self.request_id, "decision.request_id", 64)?;
        bounded_identifier(&self.scope.app_id, "scope.app_id", 64)?;
        self.scope.subject.validate()?;
        bounded_identifier(&self.scope.action, "scope.action", 64)?;
        bounded_identifier(&self.scope.operation_id, "scope.operation_id", 64)?;
        self.scope.facts.validate()?;
        validate_revision(&self.mapping_revision, "mapping_revision")?;
        if self.reason.as_ref().is_some_and(|reason| {
            reason.len() > MAX_DECISION_REASON_BYTES || reason.chars().any(char::is_control)
        }) {
            return Err(invalid("reason", "too long or contains control characters"));
        }
        if self.issued_at_ms == 0
            || self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > MAX_DECISION_TTL_MS
        {
            return Err(ContractError::DecisionExpired);
        }
        Ok(())
    }

    fn validate_for(
        &self,
        request: &UnifiedAuthorizationRequest,
        now_ms: u64,
    ) -> Result<(), ContractError> {
        request.validate_at(self.issued_at_ms)?;
        self.validate_shape()?;
        if self.request_digest != request.digest()?
            || self.facts_digest != request.facts_digest()?
            || self.request_id != request.request_id
            || self.scope != UnifiedDecisionScope::from_request(request)
        {
            return Err(ContractError::BindingMismatch);
        }
        if self.issued_at_ms > now_ms || now_ms >= self.expires_at_ms {
            return Err(ContractError::DecisionExpired);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUnifiedAuthorizationDecision {
    pub key_id: String,
    pub decision: UnifiedAuthorizationDecision,
    pub signature: String,
}

impl SignedUnifiedAuthorizationDecision {
    pub fn sign(
        key_id: impl Into<String>,
        key: &SigningKey,
        decision: UnifiedAuthorizationDecision,
    ) -> Result<Self, ContractError> {
        let key_id = key_id.into();
        let signature = key.sign(&decision_signing_bytes(&key_id, &decision)?);
        Ok(Self {
            key_id,
            decision,
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }

    /// Verify against a caller-supplied time for contract inspection.
    ///
    /// A result from this method cannot be consumed by the local read guard:
    /// the caller's time may have been sampled before an arbitrary delay.
    pub fn verify(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        request: &UnifiedAuthorizationRequest,
        now_ms: u64,
    ) -> Result<VerifiedUnifiedAuthorizationDecision, ContractError> {
        self.verify_observed(
            key,
            expected_key_id,
            request,
            VerificationClock {
                now_ms,
                started: Instant::now(),
                locally_sampled: false,
            },
        )
    }

    /// Verify using a local wall-clock sample bounded by a monotonic start.
    pub fn verify_current(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        request: &UnifiedAuthorizationRequest,
    ) -> Result<VerifiedUnifiedAuthorizationDecision, ContractError> {
        let started = Instant::now();
        let now_ms = current_unix_millis()?;
        self.verify_observed(
            key,
            expected_key_id,
            request,
            VerificationClock {
                now_ms,
                started,
                locally_sampled: true,
            },
        )
    }

    fn verify_observed(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        request: &UnifiedAuthorizationRequest,
        clock: VerificationClock,
    ) -> Result<VerifiedUnifiedAuthorizationDecision, ContractError> {
        if self.key_id != expected_key_id {
            return Err(ContractError::KeyIdMismatch);
        }
        self.decision.validate_for(request, clock.now_ms)?;
        verify_signature(
            key,
            &decision_signing_bytes(&self.key_id, &self.decision)?,
            &self.signature,
        )?;
        let remaining = self
            .decision
            .expires_at_ms
            .checked_sub(clock.now_ms)
            // The wall-clock sample was truncated to milliseconds.
            .and_then(|remaining| remaining.checked_sub(1))
            .ok_or(ContractError::DecisionExpired)?;
        let deadline = clock
            .started
            .checked_add(Duration::from_millis(remaining))
            .filter(|deadline| *deadline > Instant::now())
            .ok_or(ContractError::DecisionExpired)?;
        Ok(VerifiedUnifiedAuthorizationDecision {
            decision: self.decision.clone(),
            deadline,
            locally_sampled: clock.locally_sampled,
        })
    }
}

struct VerificationClock {
    now_ms: u64,
    started: Instant,
    locally_sampled: bool,
}

fn current_unix_millis() -> Result<u64, ContractError> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("clock", "system clock precedes Unix epoch"))?
            .as_millis(),
    )
    .map_err(|_| invalid("clock", "system clock is outside supported range"))
}

fn decision_signing_bytes(
    key_id: &str,
    decision: &UnifiedAuthorizationDecision,
) -> Result<Vec<u8>, ContractError> {
    bounded_identifier(key_id, "key_id", 64)?;
    decision.validate_shape()?;
    encode(&DecisionSignaturePayload {
        domain: DECISION_DOMAIN,
        key_id,
        decision,
    })
}

#[derive(Serialize)]
struct DecisionSignaturePayload<'a> {
    domain: &'static str,
    key_id: &'a str,
    decision: &'a UnifiedAuthorizationDecision,
}

/// A verified transport result, not a business commit acknowledgment.
#[derive(Debug)]
pub struct VerifiedUnifiedAuthorizationDecision {
    decision: UnifiedAuthorizationDecision,
    deadline: Instant,
    locally_sampled: bool,
}

impl VerifiedUnifiedAuthorizationDecision {
    pub fn scope(&self) -> &UnifiedDecisionScope {
        &self.decision.scope
    }

    pub fn outcome(&self) -> &DecisionOutcome {
        &self.decision.outcome
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.decision.expires_at_ms
    }

    /// Local time and exact request checks do not replace owner or commit guards.
    pub fn require_allow_current(
        &self,
        request: &UnifiedAuthorizationRequest,
    ) -> Result<(), ContractError> {
        if !self.locally_sampled {
            return Err(invalid(
                "clock",
                "decision lacks a local verification sample",
            ));
        }
        self.require_allow_at(request, current_unix_millis()?)
    }

    fn require_allow_at(
        &self,
        request: &UnifiedAuthorizationRequest,
        now_ms: u64,
    ) -> Result<(), ContractError> {
        if Instant::now() >= self.deadline {
            return Err(ContractError::DecisionExpired);
        }
        self.decision.validate_for(request, now_ms)?;
        if self.decision.outcome != DecisionOutcome::Allow {
            return Err(ContractError::DecisionNotAllowed);
        }
        Ok(())
    }
}

fn verify_signature(key: &VerifyingKey, message: &[u8], value: &str) -> Result<(), ContractError> {
    if value.len() != 86 {
        return Err(ContractError::InvalidSignature);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ContractError::InvalidSignature)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| ContractError::InvalidSignature)?;
    key.verify_strict(message, &signature)
        .map_err(|_| ContractError::InvalidSignature)
}

fn validate_nonce(value: &str, field: &'static str) -> Result<(), ContractError> {
    if !(22..=128).contains(&value.len())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(invalid(
            field,
            "must be 22..=128 unpadded base64url characters",
        ));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| invalid(field, "invalid base64url encoding"))?;
    if bytes.len() < 16 || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(invalid(field, "must encode at least 16 bytes canonically"));
    }
    Ok(())
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, ContractError> {
    serde_json::to_vec(value).map_err(|error| ContractError::Serialization(error.to_string()))
}

#[cfg(test)]
mod tests;
