//! Canonical, domain-separated mapping and governance admission material.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::UnifiedDatabaseAuthority;

const MAX_RECORD_BYTES: usize = 2_048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkMappingKind {
    Application,
    Subject,
    Tenant,
}

impl SdkMappingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Application => "APPLICATION",
            Self::Subject => "SUBJECT",
            Self::Tenant => "TENANT",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkMappingState {
    Active,
    Disabled,
    Revoked,
}

impl SdkMappingState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Disabled => "DISABLED",
            Self::Revoked => "REVOKED",
        }
    }
}

/// A subject mapping is scoped to one application and internal tenant.
/// This mapping establishes identity only; it never creates a user-card grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SdkMappingValue {
    Application {
        registration_digest: [u8; 32],
    },
    Subject {
        scope_tenant_id: AuthorizationId,
        issuer: String,
        subject: String,
        user_id: AuthorizationId,
        identity_card_id: AuthorizationId,
    },
    Tenant {
        external_tenant_id: String,
        tenant_id: AuthorizationId,
    },
}

impl SdkMappingValue {
    pub fn kind(&self) -> SdkMappingKind {
        match self {
            Self::Application { .. } => SdkMappingKind::Application,
            Self::Subject { .. } => SdkMappingKind::Subject,
            Self::Tenant { .. } => SdkMappingKind::Tenant,
        }
    }

    /// Resource names are fixed by the service, never by the SDK client.
    pub fn governance_resource(&self) -> &'static str {
        match self {
            Self::Application { .. } => "sdk_application",
            Self::Subject { .. } => "sdk_subject_mapping",
            Self::Tenant { .. } => "sdk_tenant_mapping",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdkMappingRecord {
    pub app_id: String,
    pub generation: NonZeroU64,
    pub state: SdkMappingState,
    /// Exclusive Unix-second validity boundary from the mapping owner.
    pub valid_until: i64,
    pub operation_id: AuthorizationId,
    pub value: SdkMappingValue,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SdkMappingAdmissionError {
    #[error("mapping material or configured signer is invalid")]
    Invalid,
    #[error("mapping source, scope, signature or audit binding conflicts")]
    Conflict,
    #[error("mapping is inactive or outside its validity period")]
    Inactive,
}

fn part(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u64).to_be_bytes());
    output.extend_from_slice(value);
}

fn valid_id(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn valid_app(app_id: &str) -> bool {
    app_id.len() <= 64 && astral_sdk_contracts::identifier(app_id).is_ok()
}

fn valid_external(value: &str) -> bool {
    astral_sdk_contracts::opaque_identifier(value).is_ok()
}

impl SdkMappingRecord {
    pub fn validate(&self) -> Result<(), SdkMappingAdmissionError> {
        if !valid_app(&self.app_id)
            || self.generation.get() == u64::MAX
            || self.valid_until <= 0
            || !valid_id(self.operation_id)
        {
            return Err(SdkMappingAdmissionError::Invalid);
        }
        let valid_value = match &self.value {
            SdkMappingValue::Application {
                registration_digest,
            } => *registration_digest != [0; 32],
            SdkMappingValue::Subject {
                scope_tenant_id,
                issuer,
                subject,
                user_id,
                identity_card_id,
            } => {
                valid_id(*scope_tenant_id)
                    && valid_external(issuer)
                    && valid_external(subject)
                    && valid_id(*user_id)
                    && valid_id(*identity_card_id)
            }
            SdkMappingValue::Tenant {
                external_tenant_id,
                tenant_id,
            } => valid_external(external_tenant_id) && valid_id(*tenant_id),
        };
        valid_value
            .then_some(())
            .ok_or(SdkMappingAdmissionError::Invalid)
    }

    /// Stable bytes stored with the audit ledger, independent of JSON order or
    /// MySQL collation. They do not themselves establish authorization.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, SdkMappingAdmissionError> {
        self.validate()?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"astrallight/unified-sdk/mapping-record/1\0");
        part(&mut bytes, self.app_id.as_bytes());
        part(&mut bytes, self.value.kind().as_str().as_bytes());
        part(&mut bytes, self.state.as_str().as_bytes());
        part(&mut bytes, &self.generation.get().to_be_bytes());
        part(&mut bytes, &self.valid_until.to_be_bytes());
        part(&mut bytes, self.operation_id.as_bytes());
        match &self.value {
            SdkMappingValue::Application {
                registration_digest,
            } => {
                part(&mut bytes, registration_digest);
            }
            SdkMappingValue::Subject {
                scope_tenant_id,
                issuer,
                subject,
                user_id,
                identity_card_id,
            } => {
                part(&mut bytes, scope_tenant_id.as_bytes());
                part(&mut bytes, issuer.as_bytes());
                part(&mut bytes, subject.as_bytes());
                part(&mut bytes, user_id.as_bytes());
                part(&mut bytes, identity_card_id.as_bytes());
            }
            SdkMappingValue::Tenant {
                external_tenant_id,
                tenant_id,
            } => {
                part(&mut bytes, external_tenant_id.as_bytes());
                part(&mut bytes, tenant_id.as_bytes());
            }
        }
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(SdkMappingAdmissionError::Invalid);
        }
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<[u8; 32], SdkMappingAdmissionError> {
        Ok(Sha256::digest(self.canonical_bytes()?).into())
    }

    /// Identifies the immutable, byte-exact source key across versions. It is
    /// deliberately independent of the current value, state and operation.
    pub fn key_digest(&self) -> Result<[u8; 32], SdkMappingAdmissionError> {
        self.validate()?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"astrallight/unified-sdk/mapping-key/1\0");
        part(&mut bytes, self.app_id.as_bytes());
        part(&mut bytes, self.value.kind().as_str().as_bytes());
        match &self.value {
            SdkMappingValue::Application { .. } => {}
            SdkMappingValue::Subject {
                scope_tenant_id,
                issuer,
                subject,
                ..
            } => {
                part(&mut bytes, scope_tenant_id.as_bytes());
                part(&mut bytes, issuer.as_bytes());
                part(&mut bytes, subject.as_bytes());
            }
            SdkMappingValue::Tenant {
                external_tenant_id, ..
            } => part(&mut bytes, external_tenant_id.as_bytes()),
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        (digest != [0; 32])
            .then_some(digest)
            .ok_or(SdkMappingAdmissionError::Invalid)
    }
}

/// Produced by the management owner only after PolicyEngine admission and a
/// same-transaction locked scope recheck. A signature is not a commit proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdkMappingAdmission {
    pub record: SdkMappingRecord,
    pub actor: CandidateIdentity,
    pub target_tenant_id: AuthorizationId,
    pub scope_id: AuthorizationId,
    pub database_fingerprint: [u8; 32],
    pub scope_digest: [u8; 32],
    pub request_digest: [u8; 32],
    pub decisions_digest: [u8; 32],
    pub issued_at: i64,
    pub valid_until: i64,
    /// Writer-observed time, sampled before COMMIT; not an exact commit time.
    pub recorded_at: i64,
}

impl SdkMappingAdmission {
    pub fn validate(&self) -> Result<(), SdkMappingAdmissionError> {
        self.record.validate()?;
        if [
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.target_tenant_id,
            self.scope_id,
        ]
        .into_iter()
        .any(|id| !valid_id(id))
            || [
                self.database_fingerprint,
                self.scope_digest,
                self.request_digest,
                self.decisions_digest,
            ]
            .contains(&[0; 32])
            || self.issued_at <= 0
            || self.recorded_at < self.issued_at
            || self.recorded_at >= self.valid_until
            || self.recorded_at >= self.record.valid_until
        {
            return Err(SdkMappingAdmissionError::Invalid);
        }
        let scope_matches = match &self.record.value {
            SdkMappingValue::Application { .. } => self.target_tenant_id == self.actor.tenant_id,
            SdkMappingValue::Subject {
                scope_tenant_id, ..
            } => self.target_tenant_id == *scope_tenant_id,
            SdkMappingValue::Tenant { tenant_id, .. } => self.target_tenant_id == *tenant_id,
        };
        scope_matches
            .then_some(())
            .ok_or(SdkMappingAdmissionError::Conflict)
    }

    /// The caller must not sign before all required engine decisions and
    /// held-scope rechecks have actually succeeded.
    pub fn signature_message(&self) -> Result<[u8; 32], SdkMappingAdmissionError> {
        self.validate()?;
        let record = self.record.canonical_bytes()?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-sdk/mapping-admission/1\0");
        hash.update((record.len() as u64).to_be_bytes());
        hash.update(Sha256::digest(&record));
        for id in [
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.target_tenant_id,
            self.scope_id,
        ] {
            hash.update(id.as_bytes());
        }
        hash.update(self.database_fingerprint);
        hash.update(self.scope_digest);
        hash.update(self.request_digest);
        hash.update(self.decisions_digest);
        hash.update(self.issued_at.to_be_bytes());
        hash.update(self.valid_until.to_be_bytes());
        hash.update(self.recorded_at.to_be_bytes());
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSdkMappingAdmission {
    pub material: SdkMappingAdmission,
    pub signature: [u8; 64],
}

/// Only deployment-owned configuration may select this key and database.
pub type ReplicaProvider = std::sync::Arc<
    dyn Fn(
            &astral_common::unified_gateway::VerifiedUnifiedGatewayContext,
        ) -> Option<
            std::sync::Arc<crate::unified_rollback_request_guard::replica::PublishedReplica>,
        > + Send
        + Sync,
>;
pub struct SdkMappingAdmissionVerifier {
    pub(super) replica: Option<ReplicaProvider>,
    authority: UnifiedDatabaseAuthority,
    key: VerifyingKey,
}

/// A signature-checked record at one supplied time. Durable row/audit and
/// current snapshot coverage remain separate requirements.
pub struct VerifiedSdkMapping {
    record: SdkMappingRecord,
    record_digest: [u8; 32],
    admission_digest: [u8; 32],
    actor: CandidateIdentity,
    request_digest: [u8; 32],
}

impl VerifiedSdkMapping {
    pub fn record(&self) -> &SdkMappingRecord {
        &self.record
    }
    pub fn record_digest(&self) -> &[u8; 32] {
        &self.record_digest
    }
    pub fn admission_digest(&self) -> &[u8; 32] {
        &self.admission_digest
    }
    pub(super) fn actor(&self) -> CandidateIdentity {
        self.actor
    }
    pub(super) fn request_digest(&self) -> [u8; 32] {
        self.request_digest
    }
}

impl SdkMappingAdmissionVerifier {
    pub fn with_replica(mut self, provider: ReplicaProvider) -> Self {
        self.replica = Some(provider);
        self
    }
    pub(super) fn authority(&self) -> &UnifiedDatabaseAuthority {
        &self.authority
    }

    pub(super) fn signer_public_key(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    pub fn new(
        authority: UnifiedDatabaseAuthority,
        pinned_key: [u8; 32],
    ) -> Result<Self, SdkMappingAdmissionError> {
        let key =
            VerifyingKey::from_bytes(&pinned_key).map_err(|_| SdkMappingAdmissionError::Invalid)?;
        if key.is_weak() {
            return Err(SdkMappingAdmissionError::Invalid);
        }
        Ok(Self {
            authority,
            key,
            replica: None,
        })
    }

    pub fn verify(
        &self,
        signed: &SignedSdkMappingAdmission,
        observed_at: i64,
    ) -> Result<VerifiedSdkMapping, SdkMappingAdmissionError> {
        let verified = self.verify_committed(signed, observed_at)?;
        if verified.record.state != SdkMappingState::Active
            || observed_at >= verified.record.valid_until
        {
            return Err(SdkMappingAdmissionError::Inactive);
        }
        Ok(verified)
    }

    /// Verify a before-image including disabled or expired mappings. This does
    /// not permit use of the record for SDK authorization; it lets a locked
    /// governance operation inspect the last signed committed value.
    pub(super) fn verify_committed(
        &self,
        signed: &SignedSdkMappingAdmission,
        observed_at: i64,
    ) -> Result<VerifiedSdkMapping, SdkMappingAdmissionError> {
        let material = &signed.material;
        let message = material.signature_message()?;
        if material.database_fingerprint != self.authority.fingerprint() {
            return Err(SdkMappingAdmissionError::Conflict);
        }
        self.key
            .verify_strict(&message, &Signature::from_bytes(&signed.signature))
            .map_err(|_| SdkMappingAdmissionError::Conflict)?;
        if observed_at <= 0 || material.recorded_at > observed_at {
            return Err(SdkMappingAdmissionError::Inactive);
        }
        Ok(VerifiedSdkMapping {
            record: material.record.clone(),
            record_digest: material.record.digest()?,
            admission_digest: message,
            actor: material.actor,
            request_digest: material.request_digest,
        })
    }
}

#[cfg(test)]
mod tests;
