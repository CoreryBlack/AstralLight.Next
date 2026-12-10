//! Challenge-bound target observations from a registered business owner.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::{
    encode, invalid, validate_nonce, verify_signature, ContractError, UnifiedAuthorizationRequest,
    UnifiedResourceFacts, UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
};
use crate::{
    types::validate_positive_target_id,
    validation::{bounded_identifier, opaque_identifier, validate_digest},
    ResourceOperation,
};

pub const MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS: u64 = 5_000;
pub const MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS: u64 = 5_000;
const CHALLENGE_DOMAIN: &str = "astral-sdk-unified-target-challenge-v2";
const OWNER_DOMAIN: &str = "astral-sdk-unified-target-observation-v2";

/// The platform generates a fresh random challenge for each owner observation.
/// The owner resolves the target from its own state, rather than from request facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedTargetChallenge {
    pub schema_version: u8,
    pub app_id: String,
    pub request_digest: String,
    pub resource_type: String,
    pub target_id: String,
    /// Selector only; the owner must independently confirm its tenant mapping.
    pub external_tenant_id: String,
    pub operation: ResourceOperation,
    pub nonce: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl UnifiedTargetChallenge {
    pub fn new(
        request: &UnifiedAuthorizationRequest,
        nonce: impl Into<String>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, ContractError> {
        let challenge = Self {
            schema_version: UNIFIED_AUTHORIZATION_SCHEMA_VERSION,
            app_id: request.app_id.clone(),
            request_digest: request.digest()?,
            resource_type: request.facts.resource_type.clone(),
            target_id: request.facts.target_id.clone(),
            external_tenant_id: request.facts.external_tenant_id.clone(),
            operation: request.facts.operation,
            nonce: nonce.into(),
            issued_at_ms,
            expires_at_ms,
        };
        challenge.validate_for(request)?;
        Ok(challenge)
    }

    /// Shape validation alone does not establish the platform's identity or
    /// nonce entropy. The transport and issuer must prove those separately.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != UNIFIED_AUTHORIZATION_SCHEMA_VERSION {
            return Err(invalid("schema_version", "unsupported unified edition"));
        }
        bounded_identifier(&self.app_id, "challenge.app_id", 64)?;
        validate_digest(&self.request_digest, "challenge.request_digest")?;
        bounded_identifier(&self.resource_type, "challenge.resource_type", 64)?;
        validate_positive_target_id(&self.target_id)?;
        opaque_identifier(&self.external_tenant_id)
            .map_err(|_| invalid("challenge.external_tenant_id", "invalid identifier"))?;
        validate_nonce(&self.nonce, "challenge.nonce")?;
        if self.issued_at_ms == 0
            || self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS
        {
            return Err(invalid("challenge", "invalid validity window"));
        }
        Ok(())
    }

    pub fn validate_for(&self, request: &UnifiedAuthorizationRequest) -> Result<(), ContractError> {
        self.validate()?;
        request.validate_at(self.issued_at_ms)?;
        if self.app_id != request.app_id
            || self.request_digest != request.digest()?
            || self.resource_type != request.facts.resource_type
            || self.target_id != request.facts.target_id
            || self.external_tenant_id != request.facts.external_tenant_id
            || self.operation != request.facts.operation
            || self.nonce == request.nonce
        {
            return Err(ContractError::BindingMismatch);
        }
        Ok(())
    }
}

/// The owner verifies a platform signature before resolving any target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUnifiedTargetChallenge {
    pub key_id: String,
    pub challenge: UnifiedTargetChallenge,
    pub signature: String,
}

impl SignedUnifiedTargetChallenge {
    pub fn sign(
        key_id: impl Into<String>,
        key: &SigningKey,
        challenge: UnifiedTargetChallenge,
    ) -> Result<Self, ContractError> {
        let key_id = key_id.into();
        let signature = key.sign(&challenge_signing_bytes(&key_id, &challenge)?);
        Ok(Self {
            key_id,
            challenge,
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }

    pub fn verify(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        now_ms: u64,
    ) -> Result<VerifiedUnifiedTargetChallenge, ContractError> {
        if self.key_id != expected_key_id {
            return Err(ContractError::KeyIdMismatch);
        }
        self.challenge.validate()?;
        if self.challenge.issued_at_ms > now_ms || now_ms >= self.challenge.expires_at_ms {
            return Err(invalid("challenge", "outside its validity window"));
        }
        verify_signature(
            key,
            &challenge_signing_bytes(&self.key_id, &self.challenge)?,
            &self.signature,
        )?;
        Ok(VerifiedUnifiedTargetChallenge {
            challenge: self.challenge.clone(),
        })
    }
}

fn challenge_signing_bytes(
    key_id: &str,
    challenge: &UnifiedTargetChallenge,
) -> Result<Vec<u8>, ContractError> {
    bounded_identifier(key_id, "challenge.key_id", 64)?;
    challenge.validate()?;
    encode(&ChallengeSignaturePayload {
        domain: CHALLENGE_DOMAIN,
        key_id,
        challenge,
    })
}

#[derive(Serialize)]
struct ChallengeSignaturePayload<'a> {
    domain: &'static str,
    key_id: &'a str,
    challenge: &'a UnifiedTargetChallenge,
}

/// A platform-authenticated challenge; it does not prove the target exists.
#[derive(Debug)]
pub struct VerifiedUnifiedTargetChallenge {
    challenge: UnifiedTargetChallenge,
}

impl VerifiedUnifiedTargetChallenge {
    pub fn challenge(&self) -> &UnifiedTargetChallenge {
        &self.challenge
    }
}

/// A short-lived observation, not a lease or a business-commit authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedTargetObservation {
    pub challenge: UnifiedTargetChallenge,
    pub facts: UnifiedResourceFacts,
    pub observed_at_ms: u64,
    pub expires_at_ms: u64,
}

impl UnifiedTargetObservation {
    fn validate_shape(&self) -> Result<(), ContractError> {
        self.challenge.validate()?;
        self.facts.validate()?;
        if self.facts.resource_type != self.challenge.resource_type
            || self.facts.target_id != self.challenge.target_id
            || self.facts.external_tenant_id != self.challenge.external_tenant_id
            || self.facts.operation != self.challenge.operation
        {
            return Err(ContractError::BindingMismatch);
        }
        if self.observed_at_ms == 0
            || self.expires_at_ms <= self.observed_at_ms
            || self.expires_at_ms - self.observed_at_ms > MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS
            || self.observed_at_ms < self.challenge.issued_at_ms
            || self.observed_at_ms >= self.challenge.expires_at_ms
            || self.expires_at_ms > self.challenge.expires_at_ms
        {
            return Err(invalid("owner_observation", "invalid validity window"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUnifiedTargetObservation {
    pub key_id: String,
    pub observation: UnifiedTargetObservation,
    pub signature: String,
}

impl SignedUnifiedTargetObservation {
    /// Only the registered resource owner may sign, after independently reading
    /// its authoritative target. A caller-supplied row is not sufficient.
    pub fn sign(
        key_id: impl Into<String>,
        key: &SigningKey,
        challenge: &VerifiedUnifiedTargetChallenge,
        facts: UnifiedResourceFacts,
        observed_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, ContractError> {
        let key_id = key_id.into();
        let observation = UnifiedTargetObservation {
            challenge: challenge.challenge.clone(),
            facts,
            observed_at_ms,
            expires_at_ms,
        };
        let signature = key.sign(&signing_bytes(&key_id, &observation)?);
        Ok(Self {
            key_id,
            observation,
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }

    /// The expected key and challenge must come from platform-owned state.
    pub fn verify(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        challenge: &UnifiedTargetChallenge,
        request: &UnifiedAuthorizationRequest,
        now_ms: u64,
    ) -> Result<VerifiedUnifiedTargetObservation, ContractError> {
        if self.key_id != expected_key_id {
            return Err(ContractError::KeyIdMismatch);
        }
        request.validate_at(now_ms)?;
        challenge.validate_for(request)?;
        self.observation.validate_shape()?;
        if self.observation.challenge != *challenge || self.observation.facts != request.facts {
            return Err(ContractError::BindingMismatch);
        }
        if self.observation.observed_at_ms > now_ms || now_ms >= self.observation.expires_at_ms {
            return Err(invalid("owner_observation", "outside its validity window"));
        }
        verify_signature(
            key,
            &signing_bytes(&self.key_id, &self.observation)?,
            &self.signature,
        )?;
        Ok(VerifiedUnifiedTargetObservation {
            observation: self.observation.clone(),
        })
    }
}

fn signing_bytes(
    key_id: &str,
    observation: &UnifiedTargetObservation,
) -> Result<Vec<u8>, ContractError> {
    bounded_identifier(key_id, "owner.key_id", 64)?;
    observation.validate_shape()?;
    encode(&SignaturePayload {
        domain: OWNER_DOMAIN,
        key_id,
        observation,
    })
}

#[derive(Serialize)]
struct SignaturePayload<'a> {
    domain: &'static str,
    key_id: &'a str,
    observation: &'a UnifiedTargetObservation,
}

/// Authentication of one exact target observation; this is not an ALLOW.
#[derive(Debug)]
pub struct VerifiedUnifiedTargetObservation {
    observation: UnifiedTargetObservation,
}

impl VerifiedUnifiedTargetObservation {
    /// The exact request and nonce challenged by the registered platform.
    pub fn challenge(&self) -> &UnifiedTargetChallenge {
        &self.observation.challenge
    }

    pub fn facts(&self) -> &UnifiedResourceFacts {
        &self.observation.facts
    }

    pub fn observed_at_ms(&self) -> u64 {
        self.observation.observed_at_ms
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.observation.expires_at_ms
    }
}
