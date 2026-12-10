//! Bind a verified SDK request to the ordinary unified policy candidate.
//!
//! This is only request binding. The caller must independently establish its
//! app/owner pins, current subject and tenant mappings, replay state, session,
//! publication and target freshness on every actual authority capture.

use std::{
    num::NonZeroU64,
    time::{SystemTime, UNIX_EPOCH},
};

use astral_sdk_contracts::{
    ApplicationManifest, ResourceOperation, SignedUnifiedAuthorizationRequest,
    SignedUnifiedSdkBusinessReadRequest, SignedUnifiedWriteBundle, UnifiedSdkWriteExecution,
    VerifiedUnifiedTargetObservation, AUTHORIZATION_PATH, MAX_REQUEST_BODY_BYTES,
    MAX_REQUEST_CLOCK_SKEW_MS, MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS,
    MAX_UNIFIED_WRITE_BUNDLE_BYTES, MAX_UNIFIED_WRITE_TRANSPORT_BYTES,
    UNIFIED_SDK_READ_EXECUTION_PATH, UNIFIED_SDK_WRITE_EXECUTION_PATH,
};
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use super::{
    part, prepare_unified_authorization_request, AuthorizationId, BoundUnifiedRequest,
    TenantRelation, UnifiedAuthorizationRequestError, UnifiedRequestKind, UnifiedTargetCandidate,
    VerifiedUnifiedGatewayContext,
};
use crate::unified_gateway::unified_gateway_body_digest;

const _: () = assert!(
    MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS <= policy_engine::MAX_UNIFIED_FRESH_TARGET_OBSERVATION_MS
);

/// Candidate mapping results. Supplying these fields does not prove a mapping;
/// the authority must revalidate the exact external tenant and owner before
/// every capture and again at any eventual business commit boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedSdkMappedTarget {
    /// The externally named actor mapped to the current physical identity.
    pub subject_user: AuthorizationId,
    pub subject_identity_card: AuthorizationId,
    pub tenant: AuthorizationId,
    pub owner: Option<AuthorizationId>,
    pub relation: TenantRelation,
    /// Nonzero commitment to every actor, tenant and owner mapping identity,
    /// generation and state, independently recomputed by the authority.
    pub mapping_digest: [u8; 32],
    /// Exclusive trusted mapping validity boundary, in Unix seconds.
    pub valid_until: i64,
}

/// Pins must be selected from deployment-owned registration, never from the
/// request. `observation` must have been verified using the registered owner.
pub struct UnifiedSdkRequestInput<'a> {
    pub gateway: &'a VerifiedUnifiedGatewayContext,
    pub body: &'a [u8],
    pub manifest: &'a ApplicationManifest,
    pub app_key_id: &'a str,
    pub app_key: &'a VerifyingKey,
    pub observation: &'a VerifiedUnifiedTargetObservation,
    pub mapping: UnifiedSdkMappedTarget,
}

/// Pins must be selected from trusted registration, not the request.
pub struct UnifiedSdkEnvelopeInput<'a> {
    pub gateway: &'a VerifiedUnifiedGatewayContext,
    pub body: &'a [u8],
    pub manifest: &'a ApplicationManifest,
    pub app_key_id: &'a str,
    pub app_key: &'a VerifyingKey,
}

/// Verified request bytes, session-token binding, application signature and
/// manifest. This does not prove active session, mappings or authorization.
pub struct VerifiedUnifiedSdkEnvelope {
    gateway: VerifiedUnifiedGatewayContext,
    signed: SignedUnifiedAuthorizationRequest,
}

/// A signed write commitment coupled to the exact authenticated Gateway body.
/// This proves neither that the business owner received those bytes nor that
/// a nonce, policy decision, business mutation or audit has been committed.
pub struct VerifiedUnifiedSdkWriteEnvelope {
    envelope: VerifiedUnifiedSdkEnvelope,
    bundle: SignedUnifiedWriteBundle,
}

/// Verified transport and its exact decoded inputs, not a business permit.
pub struct VerifiedUnifiedSdkWriteExecution {
    envelope: VerifiedUnifiedSdkWriteEnvelope,
    body: Vec<u8>,
    metadata: Vec<u8>,
}

impl VerifiedUnifiedSdkWriteExecution {
    pub fn into_parts(self) -> (VerifiedUnifiedSdkWriteEnvelope, Vec<u8>, Vec<u8>) {
        (self.envelope, self.body, self.metadata)
    }
}

impl VerifiedUnifiedSdkWriteEnvelope {
    /// Existing replay and target-binding paths must use this exact envelope;
    /// its Gateway body digest covers the entire signed write bundle.
    pub fn authorization_envelope(&self) -> &VerifiedUnifiedSdkEnvelope {
        &self.envelope
    }

    pub fn bundle(&self) -> &SignedUnifiedWriteBundle {
        &self.bundle
    }

    pub fn into_parts(self) -> (VerifiedUnifiedSdkEnvelope, SignedUnifiedWriteBundle) {
        (self.envelope, self.bundle)
    }
}

impl VerifiedUnifiedSdkEnvelope {
    pub fn gateway(&self) -> &VerifiedUnifiedGatewayContext {
        &self.gateway
    }

    pub fn signed_request(&self) -> &SignedUnifiedAuthorizationRequest {
        &self.signed
    }
}

fn now_ms() -> Result<u64, UnifiedAuthorizationRequestError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .ok_or(UnifiedAuthorizationRequestError::Expired)
}

fn check_time(
    gateway: &VerifiedUnifiedGatewayContext,
    signed: &SignedUnifiedAuthorizationRequest,
) -> Result<u64, UnifiedAuthorizationRequestError> {
    let now = now_ms()?;
    let signed_now = i64::try_from(now).map_err(|_| UnifiedAuthorizationRequestError::Expired)?;
    if gateway
        .context()
        .token_expires_at
        .checked_mul(1_000)
        .is_none_or(|expires_at| signed_now >= expires_at)
        || signed.request.validate_at(now).is_err()
    {
        return Err(UnifiedAuthorizationRequestError::Expired);
    }
    Ok(now)
}

/// Check all request/application bindings before any owner network call.
pub fn verify_unified_sdk_envelope(
    input: UnifiedSdkEnvelopeInput<'_>,
) -> Result<VerifiedUnifiedSdkEnvelope, UnifiedAuthorizationRequestError> {
    verify_sdk_envelope_at_path(input, AUTHORIZATION_PATH)
}

/// Only GET/HEAD may be carried on the fixed protected business-read path.
pub fn verify_unified_sdk_read_execution(
    input: UnifiedSdkEnvelopeInput<'_>,
) -> Result<VerifiedUnifiedSdkEnvelope, UnifiedAuthorizationRequestError> {
    let context = input.gateway.context();
    if context.audience != "trustgraph"
        || context.method != "POST"
        || context.path_and_query != UNIFIED_SDK_READ_EXECUTION_PATH
        || context.operation_id.is_some()
        || input.body.is_empty()
        || input.body.len() > MAX_REQUEST_BODY_BYTES
        || context.body_digest != unified_gateway_body_digest(input.body)
        || input.app_key.is_weak()
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    let signed: SignedUnifiedSdkBusinessReadRequest = serde_json::from_slice(input.body)
        .map_err(|_| UnifiedAuthorizationRequestError::Invalid)?;
    check_time(input.gateway, &signed.authorization)?;
    let request = &signed.authorization.request;
    if request.key_id != input.app_key_id
        || request.session_token_id != context.token_id.to_string()
        || !input.manifest.permits_unified_request(request)
        || signed.verify(input.app_key).is_err()
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    Ok(VerifiedUnifiedSdkEnvelope {
        gateway: input.gateway.clone(),
        signed: signed.authorization,
    })
}

fn verify_sdk_envelope_at_path(
    input: UnifiedSdkEnvelopeInput<'_>,
    expected_path: &str,
) -> Result<VerifiedUnifiedSdkEnvelope, UnifiedAuthorizationRequestError> {
    let context = input.gateway.context();
    if context.audience != "trustgraph"
        || context.method != "POST"
        || context.path_and_query != expected_path
        || context.operation_id.is_some()
        || input.body.is_empty()
        || input.body.len() > MAX_REQUEST_BODY_BYTES
        || context.body_digest != unified_gateway_body_digest(input.body)
        || input.app_key.is_weak()
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    let signed: SignedUnifiedAuthorizationRequest = serde_json::from_slice(input.body)
        .map_err(|_| UnifiedAuthorizationRequestError::Invalid)?;
    check_time(input.gateway, &signed)?;
    if signed.request.key_id != input.app_key_id
        || signed.request.session_token_id != context.token_id.to_string()
        || signed.verify(input.app_key).is_err()
        || !input.manifest.permits_unified_request(&signed.request)
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    Ok(VerifiedUnifiedSdkEnvelope {
        gateway: input.gateway.clone(),
        signed,
    })
}

/// Authenticate a write bundle with deployment-owned registration pins. The
/// business owner must separately check actual request bytes and local facts.
/// Like the ordinary envelope this is not an authorization or replay receipt.
pub fn verify_unified_sdk_write_envelope(
    input: UnifiedSdkEnvelopeInput<'_>,
) -> Result<VerifiedUnifiedSdkWriteEnvelope, UnifiedAuthorizationRequestError> {
    let context = input.gateway.context();
    if context.audience != "trustgraph"
        || context.method != "POST"
        || context.path_and_query != AUTHORIZATION_PATH
        || context.operation_id.is_some()
        || input.body.is_empty()
        || input.body.len() > MAX_UNIFIED_WRITE_BUNDLE_BYTES
        || context.body_digest != unified_gateway_body_digest(input.body)
        || input.app_key.is_weak()
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    let bundle: SignedUnifiedWriteBundle = serde_json::from_slice(input.body)
        .map_err(|_| UnifiedAuthorizationRequestError::Invalid)?;
    let now = check_time(input.gateway, &bundle.authorization)?;
    if bundle.authorization.request.session_token_id != context.token_id.to_string()
        || bundle
            .verify_envelope(input.app_key, input.app_key_id, input.manifest, now)
            .is_err()
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    Ok(VerifiedUnifiedSdkWriteEnvelope {
        envelope: VerifiedUnifiedSdkEnvelope {
            gateway: input.gateway.clone(),
            signed: bundle.authorization.clone(),
        },
        bundle,
    })
}

/// Verify the Gateway MAC-bound execution body and both app signatures.
/// Replay, mapping, owner, policy and business commit remain separate.
pub fn verify_unified_sdk_write_execution(
    input: UnifiedSdkEnvelopeInput<'_>,
) -> Result<VerifiedUnifiedSdkWriteExecution, UnifiedAuthorizationRequestError> {
    let context = input.gateway.context();
    if context.audience != "trustgraph"
        || context.method != "POST"
        || context.path_and_query != UNIFIED_SDK_WRITE_EXECUTION_PATH
        || context.operation_id.is_some()
        || input.body.is_empty()
        || input.body.len() > MAX_UNIFIED_WRITE_TRANSPORT_BYTES
        || context.body_digest != unified_gateway_body_digest(input.body)
        || input.app_key.is_weak()
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    let execution: UnifiedSdkWriteExecution = serde_json::from_slice(input.body)
        .map_err(|_| UnifiedAuthorizationRequestError::Invalid)?;
    let (body, metadata) = execution
        .decode_inputs()
        .map_err(|_| UnifiedAuthorizationRequestError::Invalid)?;
    let bundle = execution.bundle;
    let now = check_time(input.gateway, &bundle.authorization)?;
    if bundle.authorization.request.session_token_id != context.token_id.to_string()
        || bundle
            .verify_envelope(input.app_key, input.app_key_id, input.manifest, now)
            .is_err()
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    Ok(VerifiedUnifiedSdkWriteExecution {
        envelope: VerifiedUnifiedSdkWriteEnvelope {
            envelope: VerifiedUnifiedSdkEnvelope {
                gateway: input.gateway.clone(),
                signed: bundle.authorization.clone(),
            },
            bundle,
        },
        body,
        metadata,
    })
}

/// Bind the signed business method and target into an ordinary request. It
/// cannot mint an authority proof or establish the candidate mapping.
pub fn prepare_unified_sdk_authorization_request(
    input: UnifiedSdkRequestInput<'_>,
) -> Result<BoundUnifiedRequest, UnifiedAuthorizationRequestError> {
    let envelope = verify_unified_sdk_envelope(UnifiedSdkEnvelopeInput {
        gateway: input.gateway,
        body: input.body,
        manifest: input.manifest,
        app_key_id: input.app_key_id,
        app_key: input.app_key,
    })?;
    bind_verified_unified_sdk_request(&envelope, input.observation, input.mapping)
}

/// Recheck expiration after the owner lookup, then bind the exact owner
/// observation and candidate mapping to the previously authenticated request.
pub fn bind_verified_unified_sdk_request(
    envelope: &VerifiedUnifiedSdkEnvelope,
    observation: &VerifiedUnifiedTargetObservation,
    mapping: UnifiedSdkMappedTarget,
) -> Result<BoundUnifiedRequest, UnifiedAuthorizationRequestError> {
    let signed = &envelope.signed;
    let context = envelope.gateway.context();
    let now_ms = check_time(&envelope.gateway, signed)?;
    if observation
        .challenge()
        .validate_for(&signed.request)
        .is_err()
        || observation.facts() != &signed.request.facts
        || observation.observed_at_ms() > now_ms
        || observation.expires_at_ms() <= now_ms
        || signed.request.facts.owner.is_some() != mapping.owner.is_some()
        || mapping.subject_user != context.identity.user_id
        || mapping.subject_identity_card != context.identity.identity_card_id
        || mapping.mapping_digest == [0; 32]
    {
        return Err(UnifiedAuthorizationRequestError::Invalid);
    }
    let observation_until = i64::try_from(observation.expires_at_ms() / 1_000)
        .map_err(|_| UnifiedAuthorizationRequestError::Expired)?;
    // The request and mapping cap the whole evaluation. The independent
    // short-lived owner proof is refreshed and bound to every engine capture.
    let request_until = signed
        .request
        .timestamp_ms
        .checked_add(MAX_REQUEST_CLOCK_SKEW_MS)
        .and_then(|value| value.checked_sub(1_000))
        .and_then(|value| i64::try_from(value / 1_000).ok())
        .ok_or(UnifiedAuthorizationRequestError::Expired)?;
    let valid_until = request_until.min(mapping.valid_until);
    let now_seconds =
        i64::try_from(now_ms / 1_000).map_err(|_| UnifiedAuthorizationRequestError::Expired)?;
    if observation_until <= now_seconds || valid_until <= now_seconds {
        return Err(UnifiedAuthorizationRequestError::Expired);
    }
    let facts = &signed.request.facts;
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/target-key/1\0");
    for value in [
        signed.request.app_id.as_bytes(),
        facts.resource_type.as_bytes(),
        facts.target_id.as_bytes(),
        match facts.operation {
            ResourceOperation::Object => b"object".as_slice(),
            ResourceOperation::ScopedCollection => b"scoped-collection".as_slice(),
        },
    ] {
        part(&mut hash, value);
    }
    let object_key = hash.finalize().to_vec();
    let revision =
        NonZeroU64::new(facts.revision).ok_or(UnifiedAuthorizationRequestError::Invalid)?;
    let target = if let Some(owner) = mapping.owner {
        UnifiedTargetCandidate::Object {
            object_key,
            owner,
            tenant: mapping.tenant,
            relation: mapping.relation,
            revision,
            valid_until: Some(valid_until),
        }
    } else {
        UnifiedTargetCandidate::TenantObject {
            object_key,
            tenant: mapping.tenant,
            relation: mapping.relation,
            revision,
            valid_until: Some(valid_until),
        }
    };
    let mut bound = prepare_unified_authorization_request(
        &envelope.gateway,
        &facts.resource_type,
        &signed.request.action,
        target,
    )?;
    bound.kind = match signed.request.method.as_str() {
        "GET" | "HEAD" => UnifiedRequestKind::Read,
        _ => UnifiedRequestKind::Mutation,
    };
    bound.require_fresh_target_observation = true;
    // The new domain makes the business classification explicit in addition
    // to the original MAC-protected complete request and target digest.
    let mut digest = Sha256::new();
    digest.update(b"astrallight/unified-sdk/bound-request/2\0");
    part(&mut digest, bound.digest());
    part(&mut digest, signed.request.method.as_bytes());
    part(&mut digest, &mapping.mapping_digest);
    bound.digest = digest.finalize().into();
    Ok(bound)
}

#[cfg(test)]
mod tests;
