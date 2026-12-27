//! Exact business-write input binding. This is not an authorization or commit receipt.
use super::{
    encode, invalid, verify_signature, ContractError, SignedUnifiedAuthorizationRequest,
    UnifiedAuthorizationRequest, UnifiedResourceFacts,
};
use crate::{
    signing::digest_hex, validation::validate_digest, ApplicationManifest, ExternalSubject,
    MAX_REQUEST_BODY_BYTES,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const MAX_UNIFIED_WRITE_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_UNIFIED_WRITE_METADATA_BYTES: usize = 8 * 1024;
pub const MAX_UNIFIED_WRITE_BUNDLE_BYTES: usize = MAX_REQUEST_BODY_BYTES;
/// Upper bound for JSON carrying a bundle and base64url business inputs.
pub const MAX_UNIFIED_WRITE_TRANSPORT_BYTES: usize = 1_500_000;
pub const UNIFIED_SDK_WRITE_EXECUTION_PATH: &str = "/main/api/v1/sdk-business-operations";
const DOMAIN: &str = "astral-sdk-unified-business-write-intent-v1";
const OPERATION_DOMAIN: &str = "astral-sdk-unified-business-write-operation-v1";

/// Values reconstructed by the business owner from the actual request and its
/// authenticated context. Target facts must come from its own locked state.
#[derive(Clone, Copy)]
pub struct UnifiedWriteContext<'a> {
    pub app_id: &'a str,
    pub subject: &'a ExternalSubject,
    pub session_token_id: &'a str,
    pub method: &'a str,
    pub path_and_query: &'a str,
    pub action: &'a str,
    pub operation_id: &'a str,
    pub facts: &'a UnifiedResourceFacts,
}

impl UnifiedWriteContext<'_> {
    fn check_request(&self, request: &UnifiedAuthorizationRequest) -> Result<(), ContractError> {
        if self.app_id != request.app_id
            || self.subject != &request.subject
            || self.session_token_id != request.session_token_id
            || self.method != request.method
            || self.path_and_query != request.path
            || self.action != request.action
            || self.operation_id != request.operation_id
            || self.facts != &request.facts
        {
            return Err(invalid("write_intent", "actual business request differs"));
        }
        Ok(())
    }
}

/// Metadata is a deterministic representation of every request header and
/// precondition that changes the operation, supplied by the business owner.
/// No bearer token, business body, or metadata bytes are retained here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedWriteIntent {
    pub schema_version: u8,
    pub request: UnifiedAuthorizationRequest,
    pub body_length: u64,
    pub body_sha256: String,
    pub metadata_length: u64,
    pub metadata_sha256: String,
}

impl UnifiedWriteIntent {
    /// Bind the trusted local context before hashing the actual input once.
    /// Independent receivers must still call matches_actual.
    pub fn from_bound_request(
        request: UnifiedAuthorizationRequest,
        context: &UnifiedWriteContext<'_>,
        body: &[u8],
        metadata: &[u8],
    ) -> Result<Self, ContractError> {
        context.check_request(&request)?;
        Self::from_actual(request, body, metadata)
    }

    pub fn from_actual(
        request: UnifiedAuthorizationRequest,
        body: &[u8],
        metadata: &[u8],
    ) -> Result<Self, ContractError> {
        if body.len() > MAX_UNIFIED_WRITE_BODY_BYTES
            || metadata.len() > MAX_UNIFIED_WRITE_METADATA_BYTES
        {
            return Err(ContractError::PayloadTooLarge);
        }
        let intent = Self {
            schema_version: 1,
            request,
            body_length: body.len() as u64,
            body_sha256: digest_hex(body),
            metadata_length: metadata.len() as u64,
            metadata_sha256: digest_hex(metadata),
        };
        intent.validate()?;
        Ok(intent)
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != 1 {
            return Err(invalid(
                "schema_version",
                "unsupported write intent edition",
            ));
        }
        self.request.validate()?;
        if !matches!(
            self.request.method.as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return Err(invalid("method", "write method required"));
        }
        if self.body_length > MAX_UNIFIED_WRITE_BODY_BYTES as u64
            || self.metadata_length > MAX_UNIFIED_WRITE_METADATA_BYTES as u64
        {
            return Err(ContractError::PayloadTooLarge);
        }
        validate_digest(&self.body_sha256, "body_sha256")?;
        validate_digest(&self.metadata_sha256, "metadata_sha256")?;
        Ok(())
    }

    /// The owner must supply bytes from the actual incoming business request.
    pub fn matches_actual(
        &self,
        context: &UnifiedWriteContext<'_>,
        body: &[u8],
        metadata: &[u8],
    ) -> Result<(), ContractError> {
        self.validate()?;
        if body.len() > MAX_UNIFIED_WRITE_BODY_BYTES
            || metadata.len() > MAX_UNIFIED_WRITE_METADATA_BYTES
        {
            return Err(ContractError::PayloadTooLarge);
        }
        context.check_request(&self.request)?;
        if self.body_length != body.len() as u64
            || self.metadata_length != metadata.len() as u64
            || self.body_sha256 != digest_hex(body)
            || self.metadata_sha256 != digest_hex(metadata)
        {
            return Err(invalid("write_intent", "actual business request differs"));
        }
        Ok(())
    }

    /// Correlates this exact signed attempt; nonce or timestamp changes alter it.
    /// This is never a policy decision, idempotency key or durable proof.
    pub fn digest(&self) -> Result<String, ContractError> {
        self.validate()?;
        Ok(digest_hex(&encode(self)?))
    }

    /// Fingerprint the immutable business operation across signature attempts.
    /// The original session and observed target generation remain bound: a new
    /// session or changed target is not automatically an equivalent operation.
    /// This alone does not authenticate, deduplicate, authorize or prove commit.
    pub fn operation_digest(&self) -> Result<String, ContractError> {
        self.validate()?;
        #[derive(Serialize)]
        struct Operation<'a> {
            domain: &'static str,
            app_id: &'a str,
            manifest_digest: &'a str,
            manifest_revision: &'a str,
            session_token_id: &'a str,
            subject: &'a ExternalSubject,
            method: &'a str,
            path: &'a str,
            action: &'a str,
            operation_id: &'a str,
            facts: &'a UnifiedResourceFacts,
            body_length: u64,
            body_sha256: &'a str,
            metadata_length: u64,
            metadata_sha256: &'a str,
        }
        let request = &self.request;
        Ok(digest_hex(&encode(&Operation {
            domain: OPERATION_DOMAIN,
            app_id: &request.app_id,
            manifest_digest: &request.manifest_digest,
            manifest_revision: &request.manifest_revision,
            session_token_id: &request.session_token_id,
            subject: &request.subject,
            method: &request.method,
            path: &request.path,
            action: &request.action,
            operation_id: &request.operation_id,
            facts: &request.facts,
            body_length: self.body_length,
            body_sha256: &self.body_sha256,
            metadata_length: self.metadata_length,
            metadata_sha256: &self.metadata_sha256,
        })?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUnifiedWriteIntent {
    pub intent: UnifiedWriteIntent,
    pub signature: String,
}

impl SignedUnifiedWriteIntent {
    pub fn sign(key: &SigningKey, intent: UnifiedWriteIntent) -> Result<Self, ContractError> {
        let signature = key.sign(&signing_bytes(&intent)?);
        Ok(Self {
            intent,
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }

    /// Verify the signed commitment without claiming the owner saw its bytes.
    pub fn verify(&self, key: &VerifyingKey, now_ms: u64) -> Result<(), ContractError> {
        self.intent.request.validate_at(now_ms)?;
        verify_signature(key, &signing_bytes(&self.intent)?, &self.signature)
    }

    /// Key selection, durable replay protection, policy evaluation and the
    /// atomic business commit are independent owner responsibilities.
    pub fn verify_actual(
        &self,
        key: &VerifyingKey,
        context: &UnifiedWriteContext<'_>,
        body: &[u8],
        metadata: &[u8],
        now_ms: u64,
    ) -> Result<(), ContractError> {
        self.verify(key, now_ms)?;
        self.intent.matches_actual(context, body, metadata)?;
        Ok(())
    }
}

/// One V2 authorization envelope and one separately signed exact write input.
/// Verification checks their equality; neither signature is an ALLOW or a
/// transaction receipt. The caller must enforce nonce and commit protocols.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUnifiedWriteBundle {
    pub authorization: SignedUnifiedAuthorizationRequest,
    pub write: SignedUnifiedWriteIntent,
}

/// Actual business bytes and their signed intent, carried together. The host
/// must obtain them from the same authenticated request. This is not an ALLOW.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnifiedSdkWriteExecution {
    pub bundle: SignedUnifiedWriteBundle,
    body_base64: String,
    metadata_base64: String,
}

impl std::fmt::Debug for UnifiedSdkWriteExecution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnifiedSdkWriteExecution")
            .finish_non_exhaustive()
    }
}

impl UnifiedSdkWriteExecution {
    pub fn new(
        bundle: SignedUnifiedWriteBundle,
        body: &[u8],
        metadata: &[u8],
    ) -> Result<Self, ContractError> {
        if body.len() > MAX_UNIFIED_WRITE_BODY_BYTES
            || metadata.len() > MAX_UNIFIED_WRITE_METADATA_BYTES
        {
            return Err(ContractError::PayloadTooLarge);
        }
        let value = Self {
            bundle,
            body_base64: URL_SAFE_NO_PAD.encode(body),
            metadata_base64: URL_SAFE_NO_PAD.encode(metadata),
        };
        value.decode_inputs()?;
        Ok(value)
    }

    /// Verify canonical encoding and binding to both signed requests; the
    /// owner must separately verify keys, session, policy and real target.
    pub fn decode_inputs(&self) -> Result<(Vec<u8>, Vec<u8>), ContractError> {
        fn decode(value: &str, max: usize) -> Result<Vec<u8>, ContractError> {
            if value.len() > (max * 4).div_ceil(3) {
                return Err(ContractError::PayloadTooLarge);
            }
            let bytes = URL_SAFE_NO_PAD
                .decode(value)
                .map_err(|_| invalid("write_execution", "invalid base64url"))?;
            if bytes.len() > max || URL_SAFE_NO_PAD.encode(&bytes) != value {
                return Err(invalid("write_execution", "noncanonical input"));
            }
            Ok(bytes)
        }
        // Reject oversized strings before serializing the complete object.
        if self.body_base64.len() > (MAX_UNIFIED_WRITE_BODY_BYTES * 4).div_ceil(3)
            || self.metadata_base64.len() > (MAX_UNIFIED_WRITE_METADATA_BYTES * 4).div_ceil(3)
        {
            return Err(ContractError::PayloadTooLarge);
        }
        self.bundle.validate_size()?;
        if self.bundle.authorization.request != self.bundle.write.intent.request
            || encode(self)?.len() > MAX_UNIFIED_WRITE_TRANSPORT_BYTES
        {
            return Err(invalid("write_execution", "bundle or size mismatch"));
        }
        let body = decode(&self.body_base64, MAX_UNIFIED_WRITE_BODY_BYTES)?;
        let metadata = decode(&self.metadata_base64, MAX_UNIFIED_WRITE_METADATA_BYTES)?;
        let request = &self.bundle.authorization.request;
        self.bundle.write.intent.matches_actual(
            &UnifiedWriteContext {
                app_id: &request.app_id,
                subject: &request.subject,
                session_token_id: &request.session_token_id,
                method: &request.method,
                path_and_query: &request.path,
                action: &request.action,
                operation_id: &request.operation_id,
                facts: &request.facts,
            },
            &body,
            &metadata,
        )?;
        Ok((body, metadata))
    }
}

/// Inputs reconstructed from trusted registration and the actual owner request.
pub struct UnifiedWriteVerification<'a> {
    pub key: &'a VerifyingKey,
    pub key_id: &'a str,
    pub manifest: &'a ApplicationManifest,
    pub context: &'a UnifiedWriteContext<'a>,
    pub body: &'a [u8],
    pub metadata: &'a [u8],
    pub now_ms: u64,
}

impl SignedUnifiedWriteBundle {
    pub fn sign(key: &SigningKey, intent: UnifiedWriteIntent) -> Result<Self, ContractError> {
        if key.verifying_key().is_weak() {
            return Err(ContractError::InvalidSignature);
        }
        let authorization = SignedUnifiedAuthorizationRequest::sign(key, intent.request.clone())?;
        let write = SignedUnifiedWriteIntent::sign(key, intent)?;
        let bundle = Self {
            authorization,
            write,
        };
        bundle.validate_size()?;
        Ok(bundle)
    }

    /// Verify both signatures and the pinned registration without asserting
    /// that the business owner has observed its actual request bytes.
    pub fn verify_envelope(
        &self,
        key: &VerifyingKey,
        key_id: &str,
        manifest: &ApplicationManifest,
        now_ms: u64,
    ) -> Result<(), ContractError> {
        self.validate_size()?;
        if key.is_weak()
            || self.authorization.request != self.write.intent.request
            || self.authorization.request.key_id != key_id
            || !manifest.permits_unified_request(&self.authorization.request)
        {
            return Err(invalid("write_bundle", "registration or request differs"));
        }
        self.authorization.request.validate_at(now_ms)?;
        self.authorization.verify(key)?;
        self.write.verify(key, now_ms)
    }

    /// Trusted registration and actual owner inputs are both required. This
    /// does not reserve a nonce or authorize/commit a mutation.
    pub fn verify_actual(&self, input: UnifiedWriteVerification<'_>) -> Result<(), ContractError> {
        self.verify_envelope(input.key, input.key_id, input.manifest, input.now_ms)?;
        self.write
            .intent
            .matches_actual(input.context, input.body, input.metadata)
    }

    fn validate_size(&self) -> Result<(), ContractError> {
        if encode(self)?.len() > MAX_UNIFIED_WRITE_BUNDLE_BYTES {
            return Err(ContractError::PayloadTooLarge);
        }
        Ok(())
    }
}

fn signing_bytes(intent: &UnifiedWriteIntent) -> Result<Vec<u8>, ContractError> {
    intent.validate()?;
    #[derive(Serialize)]
    struct Payload<'a> {
        domain: &'static str,
        intent_sha256: &'a str,
    }
    let digest = intent.digest()?;
    encode(&Payload {
        domain: DOMAIN,
        intent_sha256: &digest,
    })
}
