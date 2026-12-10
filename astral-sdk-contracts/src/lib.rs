//! Strict public wire contracts and Ed25519 signatures for AstralLight SDKs.
//!
//! The SDK authorization endpoint is fixed to `POST AUTHORIZATION_PATH`. The
//! signed request additionally binds the app's business method/path and the
//! entire actor/resource-facts body. Unknown fields are rejected on all wire
//! contract structs.

mod manifest;
mod signing;
mod types;
mod unified;
mod validation;

pub use manifest::{ApplicationManifest, ManifestRoute, ResourceResolver};
pub use signing::{sign_decision, verify_decision, verify_request};
pub use types::{
    ApiResponseEnvelope, AuthorizationDecision, AuthorizationRequest, ContractError,
    DecisionOutcome, DecisionScope, ExternalSubject, ResourceFacts, ResourceOperation,
    SignedAuthorizationDecision, SignedAuthorizationRequest, VerifiedAuthorizationDecision,
};
pub use unified::{
    SignedUnifiedAuthorizationDecision, SignedUnifiedAuthorizationRequest,
    SignedUnifiedSdkBusinessDenial, SignedUnifiedSdkBusinessObservation,
    SignedUnifiedSdkBusinessReadRequest, SignedUnifiedSdkBusinessReadResponse,
    SignedUnifiedTargetChallenge, SignedUnifiedTargetObservation, SignedUnifiedWriteBundle,
    SignedUnifiedWriteIntent, UnifiedAuthorizationDecision, UnifiedAuthorizationRequest,
    UnifiedDecisionScope, UnifiedResourceFacts, UnifiedSdkBusinessReadResponse,
    UnifiedSdkBusinessRecoveryLookup, UnifiedSdkBusinessRecoveryObservation,
    UnifiedSdkBusinessRecoveryRequest, UnifiedSdkWriteExecution, UnifiedTargetChallenge,
    UnifiedTargetObservation, UnifiedWriteContext, UnifiedWriteIntent, UnifiedWriteVerification,
    VerifiedUnifiedAuthorizationDecision, VerifiedUnifiedTargetChallenge,
    VerifiedUnifiedTargetObservation, MAX_UNIFIED_SDK_READ_OUTPUT_BYTES,
    MAX_UNIFIED_SDK_READ_RESPONSE_BYTES, MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS,
    MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS, MAX_UNIFIED_WRITE_BODY_BYTES,
    MAX_UNIFIED_WRITE_BUNDLE_BYTES, MAX_UNIFIED_WRITE_METADATA_BYTES,
    MAX_UNIFIED_WRITE_TRANSPORT_BYTES, UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
    UNIFIED_SDK_BUSINESS_RECOVERY_PATH, UNIFIED_SDK_READ_EXECUTION_PATH,
    UNIFIED_SDK_WRITE_EXECUTION_PATH,
};
pub use validation::{identifier, opaque_identifier};

pub const AUTHORIZATION_PATH: &str = "/main/api/v1/integrations/authorization-decisions";
pub const AUTHORIZATION_DECISIONS_PATH: &str = AUTHORIZATION_PATH;
pub const AUTHORIZATION_HTTP_METHOD: &str = "POST";
/// Fixed internal resource-owner observation endpoint.
pub const UNIFIED_TARGET_OBSERVATION_PATH: &str =
    "/internal/api/v1/authorization-target-observations";
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
pub const MAX_WIRE_BYTES: usize = MAX_REQUEST_BODY_BYTES;
pub const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 32 * 1024;
pub const MAX_MANIFEST_ROUTES: usize = 128;
pub const MAX_DECISION_REASON_BYTES: usize = 512;
pub const MAX_DECISION_TTL_MS: u64 = 5_000;
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;
pub const MAX_REQUEST_CLOCK_SKEW_MS: u64 = MAX_CLOCK_SKEW_MS;

#[cfg(test)]
mod tests;
