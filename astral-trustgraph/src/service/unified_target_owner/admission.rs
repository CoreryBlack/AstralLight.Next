//! Order Gateway verification, durable replay claim and owner observation.
//!
//! This request-bound candidate is not a policy decision: mapped identities,
//! publication, active session, fresh owner reads and write-commit fencing
//! still require their respective authorities before an endpoint can open.

use astral_common::unified_gateway::{
    BoundUnifiedRequest, ObservedGatewayRequest, UnifiedSdkMappedTarget, VerifiedUnifiedSdkEnvelope,
};
use astral_db::{
    unified_candidate::LockedAuthenticatedActorPolicyScope,
    unified_sdk_mapping::{LockedSdkMappingSources, SdkMappingCaptureInput, SdkMappingStore},
    unified_sdk_replay::{
        LockedUnifiedSdkReplay, UnifiedSdkReplayError, UnifiedSdkReplayIntent,
        UnifiedSdkReplayReceipt, UnifiedSdkReplayStore,
    },
};
use astral_sdk_contracts::{
    SignedUnifiedAuthorizationRequest, SignedUnifiedWriteBundle,
    MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use axum::http::HeaderMap;
use policy_engine::{unified_rules::CandidateTokenSession, UnifiedCaptureNonce};
use sqlx::{MySql, Transaction};
use std::time::{Duration, Instant};
use uuid::Uuid;

use super::{now_ms, UnifiedTargetOwnerClient, UnifiedTargetOwnerClientError};

mod local_write;
mod locked_read;
mod target_lock;
pub use local_write::UnifiedSdkLocalWrite;
pub use locked_read::{
    UnifiedSdkReadMappingLock, UnifiedSdkReadReplayLock, UnifiedSdkReadTargetLock,
};
pub use target_lock::{
    UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalStageError, UnifiedSdkLocalTargetError,
    UnifiedSdkLocalTargetLock, UnifiedSdkLocalTargetOwner,
};

#[derive(Debug, thiserror::Error)]
pub enum UnifiedSdkAdmissionError {
    #[error("invalid SDK admission configuration or request")]
    Invalid,
    #[error("SDK request nonce was already claimed")]
    Replay,
    #[error("SDK admission dependency is unavailable")]
    Unavailable,
    /// The original intent must be retained for explicit reconciliation.
    #[error("SDK replay claim outcome is unknown")]
    Unknown(Box<UnifiedSdkReplayIntent>),
}

/// Service-owned pins and a schema-checked durable replay store. Construction
/// does not register any HTTP route or start a listener.
pub struct UnifiedSdkAdmission {
    owner: UnifiedTargetOwnerClient,
    replay: UnifiedSdkReplayStore,
    gateway_secret: Vec<u8>,
    max_gateway_skew_ms: u64,
    instance_id: [u8; 16],
}

/// One claimed request. Holding this value proves neither authorization nor
/// that an external actor/tenant mapping has been established or remains live.
pub struct UnifiedSdkAdmittedRequest {
    bound: BoundUnifiedRequest,
    envelope: VerifiedUnifiedSdkEnvelope,
    mapping: UnifiedSdkMappedTarget,
    replay_receipt: UnifiedSdkReplayReceipt,
    instance_id: [u8; 16],
}

/// A replay-claimed write input and its bound candidate. This is not an ALLOW
/// or a business commit permit; the owner still checks its own actual bytes.
pub struct UnifiedSdkAdmittedWrite {
    request: UnifiedSdkAdmittedRequest,
    bundle: SignedUnifiedWriteBundle,
}

/// A mapping lock obtained from the original authenticated actor scope.
/// Neither this value nor its contained locks authorizes a business write.
pub struct UnifiedSdkWriteMappingLock<'a, 'db, 'r> {
    mappings: LockedSdkMappingSources<'a, 'db>,
    write: &'r UnifiedSdkAdmittedWrite,
    actor: CandidateIdentity,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    instance_id: [u8; 16],
}

/// A nonce guard obtained only through this admission's matching mapping lock.
/// It is a transaction-bound candidate, not a policy decision or commit permit.
pub struct UnifiedSdkWriteReplayLock<'a, 'db, 'r> {
    replay: LockedUnifiedSdkReplay<'a, 'db, 'r>,
    write: &'r UnifiedSdkAdmittedWrite,
    instance_id: [u8; 16],
    actor: CandidateIdentity,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
}

impl<'db> UnifiedSdkWriteReplayLock<'_, 'db, '_> {
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.replay.transaction()
    }

    pub fn write(&self) -> &UnifiedSdkAdmittedWrite {
        self.write
    }

    pub(crate) fn actor(&self) -> CandidateIdentity {
        self.actor
    }

    pub(crate) fn token(&self) -> CandidateTokenSession {
        self.token
    }

    pub(crate) fn rule_sets(&self) -> &[AuthorizationId] {
        &self.rule_sets
    }

    pub async fn recheck(&mut self) -> Result<(), UnifiedSdkAdmissionError> {
        if self.write.request.instance_id != self.instance_id
            || !self.write.request.is_current()
            || self.write.request.bound.identity() != self.actor
            || self.write.request.bound.token() != self.token
        {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        self.replay
            .recheck()
            .await
            .map_err(|_| UnifiedSdkAdmissionError::Unavailable)?;
        if !self.write.request.is_current() {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        Ok(())
    }

    pub(crate) fn observed_at(&self) -> i64 {
        self.replay.observed_at()
    }
}

impl UnifiedSdkAdmittedWrite {
    pub fn request(&self) -> &UnifiedSdkAdmittedRequest {
        &self.request
    }

    pub fn bundle(&self) -> &SignedUnifiedWriteBundle {
        &self.bundle
    }
}

impl UnifiedSdkAdmittedRequest {
    pub fn bound(&self) -> &BoundUnifiedRequest {
        &self.bound
    }

    pub fn signed_request(&self) -> &SignedUnifiedAuthorizationRequest {
        self.envelope.signed_request()
    }

    /// The original local Gateway verification deadline, never reconstructed
    /// from a later wall-clock sample.
    pub(crate) fn gateway_deadline(&self) -> Option<Instant> {
        self.envelope.gateway().local_transport_deadline()
    }

    fn is_current(&self) -> bool {
        self.gateway_deadline()
            .is_some_and(|deadline| Instant::now() < deadline)
            && bound_is_current(&self.bound)
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn mapping_digest(&self) -> [u8; 32] {
        self.mapping.mapping_digest
    }
}

/// Detect the same secret used as both an HMAC key and an Ed25519 seed.
fn gateway_secret_public_key(secret: &[u8]) -> Option<[u8; 32]> {
    let mut seed: [u8; 32] = secret.try_into().ok()?;
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    seed.fill(0);
    Some(public)
}

impl UnifiedSdkAdmission {
    pub fn new(
        owner: UnifiedTargetOwnerClient,
        replay: UnifiedSdkReplayStore,
        gateway_secret: Vec<u8>,
        max_gateway_skew_ms: u64,
    ) -> Result<Self, UnifiedSdkAdmissionError> {
        let derived_gateway_key = gateway_secret_public_key(&gateway_secret);
        if !(32..=1024).contains(&gateway_secret.len())
            || !(1..=60_000).contains(&max_gateway_skew_ms)
            || gateway_secret.as_slice() == owner.config.platform_key.to_bytes()
            || gateway_secret.as_slice() == owner.config.app_key.as_bytes()
            || gateway_secret.as_slice() == owner.config.owner_key.as_bytes()
            || derived_gateway_key.is_some_and(|key| {
                key == owner.config.app_key.to_bytes()
                    || key == owner.config.owner_key.to_bytes()
                    || key == owner.config.platform_key.verifying_key().to_bytes()
            })
        {
            return Err(UnifiedSdkAdmissionError::Invalid);
        }
        Ok(Self {
            owner,
            replay,
            gateway_secret,
            max_gateway_skew_ms,
            instance_id: *Uuid::new_v4().as_bytes(),
        })
    }

    /// Reserve a unique nonce before contacting the owner. The caller must
    /// supply a mapping candidate derived from the authoritative source and
    /// revalidate it during every subsequent policy evidence capture.
    pub async fn begin(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        mapping: UnifiedSdkMappedTarget,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        let envelope = self
            .owner
            .verify_gateway_http_request(
                &self.gateway_secret,
                headers,
                actual,
                self.max_gateway_skew_ms,
            )
            .map_err(owner_error)?;
        self.owner
            .validate_mapping(&envelope, &mapping)
            .map_err(owner_error)?;
        let intent = UnifiedSdkReplayIntent::new(&envelope).map_err(replay_error)?;
        let receipt = self.replay.claim(intent).await.map_err(replay_error)?;
        self.finish(envelope, mapping, receipt).await
    }

    /// Reconcile only the original UNKNOWN claim and exact authenticated
    /// Gateway request. The intent is returned intact if binding cannot be
    /// established; this does not blindly issue another INSERT.
    pub async fn reconcile_unknown(
        &self,
        intent: Box<UnifiedSdkReplayIntent>,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        mapping: UnifiedSdkMappedTarget,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        let envelope = match self.owner.verify_gateway_http_request(
            &self.gateway_secret,
            headers,
            actual,
            self.max_gateway_skew_ms,
        ) {
            Ok(envelope) => envelope,
            Err(_) => return Err(UnifiedSdkAdmissionError::Unknown(intent)),
        };
        if !intent.matches_envelope(&envelope)
            || self.owner.validate_mapping(&envelope, &mapping).is_err()
        {
            return Err(UnifiedSdkAdmissionError::Unknown(intent));
        }
        let receipt = self.replay.reconcile(*intent).await.map_err(replay_error)?;
        self.finish(envelope, mapping, receipt).await
    }

    async fn finish(
        &self,
        envelope: VerifiedUnifiedSdkEnvelope,
        mapping: UnifiedSdkMappedTarget,
        receipt: UnifiedSdkReplayReceipt,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        let bound = self
            .owner
            .bind_verified_request(&envelope, mapping)
            .await
            .map_err(owner_error)?;
        let replay_receipt = self.replay.recheck(receipt).await.map_err(replay_error)?;
        if replay_receipt.remaining().is_none()
            || !bound_is_current(&bound)
            || envelope
                .gateway()
                .local_transport_deadline()
                .is_none_or(|deadline| Instant::now() >= deadline)
        {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        Ok(UnifiedSdkAdmittedRequest {
            bound,
            envelope,
            mapping,
            replay_receipt,
            instance_id: self.instance_id,
        })
    }

    /// Recheck the exact committed replay claim before using a candidate.
    /// Policy evidence and the owner/mapping freshness must be checked again
    /// independently; this method cannot turn the candidate into ALLOW.
    pub async fn recheck(
        &self,
        request: UnifiedSdkAdmittedRequest,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        if request.instance_id != self.instance_id {
            return Err(UnifiedSdkAdmissionError::Invalid);
        }
        let deadline = request
            .gateway_deadline()
            .ok_or(UnifiedSdkAdmissionError::Unavailable)?;
        let receipt = self
            .replay
            .recheck(request.replay_receipt)
            .await
            .map_err(replay_error)?;
        if receipt.remaining().is_none()
            || Instant::now() >= deadline
            || !bound_is_current(&request.bound)
        {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        Ok(UnifiedSdkAdmittedRequest {
            bound: request.bound,
            envelope: request.envelope,
            mapping: request.mapping,
            replay_receipt: receipt,
            instance_id: request.instance_id,
        })
    }
}

/// Candidate admission with mappings read from the same configured writer as
/// replay. It still does not register a route or produce a policy decision.
pub struct UnifiedSdkMappedAdmission {
    inner: UnifiedSdkAdmission,
    mappings: SdkMappingStore,
}

pub(crate) struct FreshSdkTargetObservation {
    pub(crate) valid_until: i64,
    pub(crate) started_offset_ms: u64,
    pub(crate) valid_for_ms: u64,
}

impl UnifiedSdkMappedAdmission {
    pub(crate) fn application_id(&self) -> &str {
        &self.inner.owner.config.manifest.app_id
    }

    pub(crate) fn manifest(&self) -> &astral_sdk_contracts::ApplicationManifest {
        &self.inner.owner.config.manifest
    }

    /// Public key identities only, for validating cross-application role
    /// separation before a deployment makes a registry available.
    pub(crate) fn application_key_roles(&self) -> [[u8; 32]; 3] {
        [
            self.inner.owner.config.app_key.to_bytes(),
            self.inner.owner.config.owner_key.to_bytes(),
            self.inner
                .owner
                .config
                .platform_key
                .verifying_key()
                .to_bytes(),
        ]
    }

    /// The deployment-pinned app, manifest and owner configuration digest.
    /// Possession of this digest does not authenticate an owner implementation.
    pub fn registration_digest(&self) -> [u8; 32] {
        self.inner.owner.registration_digest()
    }
    pub fn new(
        inner: UnifiedSdkAdmission,
        mappings: SdkMappingStore,
    ) -> Result<Self, UnifiedSdkAdmissionError> {
        let mapping_signer = mappings.signer_public_key();
        if inner.replay.database_fingerprint() != mappings.database_fingerprint()
            || mapping_signer == inner.owner.config.app_key.to_bytes()
            || mapping_signer == inner.owner.config.owner_key.to_bytes()
            || mapping_signer == inner.owner.config.platform_key.verifying_key().to_bytes()
            || mapping_signer.as_slice() == inner.gateway_secret.as_slice()
            || gateway_secret_public_key(&inner.gateway_secret) == Some(mapping_signer)
        {
            return Err(UnifiedSdkAdmissionError::Invalid);
        }
        Ok(Self { inner, mappings })
    }

    /// Join only components configured for the same authority. This does not
    /// prove writer fencing or that mapping changes were actually approved.
    pub(crate) fn matches_policy_pins(
        &self,
        database_fingerprint: [u8; 32],
        gateway_secret: &[u8],
        governance_key: [u8; 32],
    ) -> bool {
        self.mappings.database_fingerprint() == database_fingerprint
            && self.inner.gateway_secret.as_slice() == gateway_secret
            && self.mappings.signer_public_key() == governance_key
    }

    pub(crate) fn has_independent_decision_key(&self, key: &ed25519_dalek::SigningKey) -> bool {
        let public = key.verifying_key();
        if key.to_bytes() == [0; 32]
            || public.is_weak()
            || public == self.inner.owner.config.app_key
            || public == self.inner.owner.config.owner_key
            || public == self.inner.owner.config.platform_key.verifying_key()
            || public.to_bytes() == self.mappings.signer_public_key()
            || self.inner.gateway_secret.as_slice() == key.to_bytes()
        {
            return false;
        }
        if gateway_secret_public_key(&self.inner.gateway_secret) == Some(public.to_bytes()) {
            return false;
        }
        true
    }

    /// Refresh the already committed replay claim and challenge the pinned
    /// target owner outside the policy snapshot transaction.
    pub(crate) async fn refresh_for_policy(
        &self,
        request: &UnifiedSdkAdmittedRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<FreshSdkTargetObservation, UnifiedSdkAdmissionError> {
        self.check_replay_for_policy(request).await?;
        let started_offset_ms = u64::try_from(nonce.elapsed().as_millis())
            .map_err(|_| UnifiedSdkAdmissionError::Unavailable)?;
        let started = Instant::now();
        let observation = self
            .inner
            .owner
            .observe(request.envelope.signed_request())
            .await
            .map_err(owner_error)?;
        let (valid_until, ttl_ms) = conservative_owner_window(
            observation.challenge().issued_at_ms,
            observation.expires_at_ms(),
            started.elapsed(),
        )
        .ok_or(UnifiedSdkAdmissionError::Unavailable)?;
        if observation.facts() != &request.envelope.signed_request().request.facts
            || !request.is_current()
        {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        Ok(FreshSdkTargetObservation {
            valid_until,
            started_offset_ms,
            valid_for_ms: ttl_ms,
        })
    }

    pub(crate) async fn check_replay_for_policy(
        &self,
        request: &UnifiedSdkAdmittedRequest,
    ) -> Result<(), UnifiedSdkAdmissionError> {
        if request.instance_id != self.inner.instance_id || !request.is_current() {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        self.inner
            .replay
            .check_receipt(&request.replay_receipt)
            .await
            .map_err(|_| UnifiedSdkAdmissionError::Unavailable)?;
        if !request.is_current() {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        Ok(())
    }

    /// Authenticate and reserve the nonce before reading mappings or asking
    /// the owner. A failed mapping lookup does not release the claimed nonce.
    pub async fn begin(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        let envelope = self
            .inner
            .owner
            .verify_gateway_http_request(
                &self.inner.gateway_secret,
                headers,
                actual,
                self.inner.max_gateway_skew_ms,
            )
            .map_err(owner_error)?;
        let intent = UnifiedSdkReplayIntent::new(&envelope).map_err(replay_error)?;
        let receipt = self
            .inner
            .replay
            .claim(intent)
            .await
            .map_err(replay_error)?;
        self.finish(envelope, receipt).await
    }

    /// Verify the fixed read-execution path and reserve its original nonce
    /// before mapping or owner observation. This does not grant a read.
    pub async fn begin_read_execution(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        let envelope = self
            .inner
            .owner
            .verify_gateway_http_read_execution_request(
                &self.inner.gateway_secret,
                headers,
                actual,
                self.inner.max_gateway_skew_ms,
            )
            .map_err(owner_error)?;
        let intent = UnifiedSdkReplayIntent::new(&envelope).map_err(replay_error)?;
        let receipt = self
            .inner
            .replay
            .claim(intent)
            .await
            .map_err(replay_error)?;
        self.finish(envelope, receipt).await
    }

    /// Resolve only the original uncertain nonce claim; no new reservation.
    pub async fn reconcile_unknown_read_execution(
        &self,
        intent: Box<UnifiedSdkReplayIntent>,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        let envelope = match self.inner.owner.verify_gateway_http_read_execution_request(
            &self.inner.gateway_secret,
            headers,
            actual,
            self.inner.max_gateway_skew_ms,
        ) {
            Ok(value) => value,
            Err(_) => return Err(UnifiedSdkAdmissionError::Unknown(intent)),
        };
        if !intent.matches_envelope(&envelope) {
            return Err(UnifiedSdkAdmissionError::Unknown(intent));
        }
        let receipt = self
            .inner
            .replay
            .reconcile(*intent)
            .await
            .map_err(replay_error)?;
        self.finish(envelope, receipt).await
    }

    /// Authenticate the exact write envelope and reserve its nonce before
    /// reading mappings or contacting the owner. This does not authorize it.
    pub async fn begin_write(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<UnifiedSdkAdmittedWrite, UnifiedSdkAdmissionError> {
        let verified = self
            .inner
            .owner
            .verify_gateway_http_write_request(
                &self.inner.gateway_secret,
                headers,
                actual,
                self.inner.max_gateway_skew_ms,
            )
            .map_err(owner_error)?;
        let (envelope, bundle) = verified.into_parts();
        let intent = UnifiedSdkReplayIntent::new(&envelope).map_err(replay_error)?;
        let receipt = self
            .inner
            .replay
            .claim(intent)
            .await
            .map_err(replay_error)?;
        let request = self.finish(envelope, receipt).await?;
        Ok(UnifiedSdkAdmittedWrite { request, bundle })
    }

    /// Authenticate the signed execution and claim its original nonce before
    /// mapping or owner observation. Decoded bytes are not an authorization.
    pub async fn begin_write_execution(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(UnifiedSdkAdmittedWrite, Vec<u8>, Vec<u8>), UnifiedSdkAdmissionError> {
        let verified = self
            .inner
            .owner
            .verify_gateway_http_write_execution_request(
                &self.inner.gateway_secret,
                headers,
                actual,
                self.inner.max_gateway_skew_ms,
            )
            .map_err(owner_error)?;
        let (verified, body, metadata) = verified.into_parts();
        let (envelope, bundle) = verified.into_parts();
        let intent = UnifiedSdkReplayIntent::new(&envelope).map_err(replay_error)?;
        let receipt = self
            .inner
            .replay
            .claim(intent)
            .await
            .map_err(replay_error)?;
        let request = self.finish(envelope, receipt).await?;
        Ok((UnifiedSdkAdmittedWrite { request, bundle }, body, metadata))
    }

    /// Only reconcile the original uncertain claim against the identical
    /// authenticated transport; never insert another nonce reservation.
    pub async fn reconcile_unknown_write_execution(
        &self,
        intent: Box<UnifiedSdkReplayIntent>,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<(UnifiedSdkAdmittedWrite, Vec<u8>, Vec<u8>), UnifiedSdkAdmissionError> {
        let verified = match self
            .inner
            .owner
            .verify_gateway_http_write_execution_request(
                &self.inner.gateway_secret,
                headers,
                actual,
                self.inner.max_gateway_skew_ms,
            ) {
            Ok(value) => value,
            Err(_) => return Err(UnifiedSdkAdmissionError::Unknown(intent)),
        };
        let (verified, body, metadata) = verified.into_parts();
        let (envelope, bundle) = verified.into_parts();
        if !intent.matches_envelope(&envelope) {
            return Err(UnifiedSdkAdmissionError::Unknown(intent));
        }
        let receipt = self
            .inner
            .replay
            .reconcile(*intent)
            .await
            .map_err(replay_error)?;
        let request = self.finish(envelope, receipt).await?;
        Ok((UnifiedSdkAdmittedWrite { request, bundle }, body, metadata))
    }

    /// Reconcile the original UNKNOWN nonce claim with its exact authenticated
    /// bundle and Gateway context. No new claim is inserted by this method.
    pub async fn reconcile_unknown_write(
        &self,
        intent: Box<UnifiedSdkReplayIntent>,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<UnifiedSdkAdmittedWrite, UnifiedSdkAdmissionError> {
        let verified = match self.inner.owner.verify_gateway_http_write_request(
            &self.inner.gateway_secret,
            headers,
            actual,
            self.inner.max_gateway_skew_ms,
        ) {
            Ok(verified) => verified,
            Err(_) => return Err(UnifiedSdkAdmissionError::Unknown(intent)),
        };
        let (envelope, bundle) = verified.into_parts();
        if !intent.matches_envelope(&envelope) {
            return Err(UnifiedSdkAdmissionError::Unknown(intent));
        }
        let receipt = self
            .inner
            .replay
            .reconcile(*intent)
            .await
            .map_err(replay_error)?;
        let request = self.finish(envelope, receipt).await?;
        Ok(UnifiedSdkAdmittedWrite { request, bundle })
    }

    /// Recheck the original nonce claim while preserving the exact write
    /// commitment. Policy, mapping and owner freshness are separate checks.
    pub async fn recheck_write(
        &self,
        write: UnifiedSdkAdmittedWrite,
    ) -> Result<UnifiedSdkAdmittedWrite, UnifiedSdkAdmissionError> {
        let request = self.inner.recheck(write.request).await?;
        Ok(UnifiedSdkAdmittedWrite {
            request,
            bundle: write.bundle,
        })
    }

    /// Extend the authenticated actor's transaction with mapping source,
    /// observed identity and tenant-tree head locks. This does not lock the
    /// business target, prove tenant-writer coverage or authorize the write.
    pub async fn lock_write_mapping_sources<'a, 'db, 'r>(
        &'r self,
        write: &'r UnifiedSdkAdmittedWrite,
        actor: &'a mut LockedAuthenticatedActorPolicyScope<'_, 'db>,
    ) -> Result<UnifiedSdkWriteMappingLock<'a, 'db, 'r>, UnifiedSdkAdmissionError> {
        let request = &write.request;
        if request.instance_id != self.inner.instance_id
            || !request.is_current()
            || request.bound.identity() != actor.actor()
            || request.bound.token() != actor.token()
        {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        let identity = actor.actor();
        let token = actor.token();
        let rule_sets = actor.rule_sets().to_vec();
        let mappings = self
            .mappings
            .lock_sources_in_transaction(
                actor.transaction(),
                SdkMappingCaptureInput {
                    envelope: &request.envelope,
                    registration_digest: self.inner.owner.registration_digest(),
                },
                request.mapping,
            )
            .await
            .map_err(|_| UnifiedSdkAdmissionError::Unavailable)?;
        Ok(UnifiedSdkWriteMappingLock {
            mappings,
            write,
            actor: identity,
            token,
            rule_sets,
            instance_id: self.inner.instance_id,
        })
    }

    /// Hold the original nonce claim in the same transaction as the exact
    /// mapping sources. This is not a business commit or policy decision.
    pub async fn lock_write_replay<'a, 'db, 'r>(
        &'r self,
        write: &'r UnifiedSdkAdmittedWrite,
        mappings: &'a mut UnifiedSdkWriteMappingLock<'_, 'db, '_>,
    ) -> Result<UnifiedSdkWriteReplayLock<'a, 'db, 'r>, UnifiedSdkAdmissionError> {
        let request = &write.request;
        if request.instance_id != self.inner.instance_id
            || mappings.instance_id != self.inner.instance_id
            || !std::ptr::eq(mappings.write, write)
            || !request.is_current()
            || mappings.actor != request.bound.identity()
            || mappings.token != request.bound.token()
            || mappings.mappings.candidate() != request.mapping
            || !mappings.mappings.matches_envelope(&request.envelope)
        {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        let actor = mappings.actor;
        let token = mappings.token;
        let rule_sets = mappings.rule_sets.clone();
        let replay = self
            .inner
            .replay
            .lock_receipt_in_transaction(mappings.mappings.transaction(), &request.replay_receipt)
            .await
            .map_err(|_| UnifiedSdkAdmissionError::Unavailable)?;
        Ok(UnifiedSdkWriteReplayLock {
            replay,
            write,
            instance_id: self.inner.instance_id,
            actor,
            token,
            rule_sets,
        })
    }

    /// Revalidate the original mapping locks and time for this exact write.
    pub async fn recheck_write_mapping_sources(
        &self,
        write: &UnifiedSdkAdmittedWrite,
        mappings: &mut UnifiedSdkWriteMappingLock<'_, '_, '_>,
    ) -> Result<(), UnifiedSdkAdmissionError> {
        let request = &write.request;
        if request.instance_id != self.inner.instance_id
            || mappings.instance_id != self.inner.instance_id
            || !std::ptr::eq(mappings.write, write)
            || !request.is_current()
            || mappings.actor != request.bound.identity()
            || mappings.token != request.bound.token()
            || mappings.mappings.candidate() != request.mapping
            || !mappings.mappings.matches_envelope(&request.envelope)
        {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        self.mappings
            .recheck_locked_sources(
                &mut mappings.mappings,
                SdkMappingCaptureInput {
                    envelope: &request.envelope,
                    registration_digest: self.inner.owner.registration_digest(),
                },
            )
            .await
            .map_err(|_| UnifiedSdkAdmissionError::Unavailable)
    }

    /// An unknown claim is reconciled only with its original intent and exact
    /// authenticated Gateway context; it is never blindly inserted again.
    pub async fn reconcile_unknown(
        &self,
        intent: Box<UnifiedSdkReplayIntent>,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        let envelope = match self.inner.owner.verify_gateway_http_request(
            &self.inner.gateway_secret,
            headers,
            actual,
            self.inner.max_gateway_skew_ms,
        ) {
            Ok(envelope) => envelope,
            Err(_) => return Err(UnifiedSdkAdmissionError::Unknown(intent)),
        };
        if !intent.matches_envelope(&envelope) {
            return Err(UnifiedSdkAdmissionError::Unknown(intent));
        }
        let receipt = self
            .inner
            .replay
            .reconcile(*intent)
            .await
            .map_err(replay_error)?;
        self.finish(envelope, receipt).await
    }

    async fn finish(
        &self,
        envelope: VerifiedUnifiedSdkEnvelope,
        receipt: UnifiedSdkReplayReceipt,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        let capture = self
            .mappings
            .capture(SdkMappingCaptureInput {
                envelope: &envelope,
                registration_digest: self.inner.owner.registration_digest(),
            })
            .await
            .map_err(|_| UnifiedSdkAdmissionError::Unavailable)?;
        self.inner
            .finish(envelope, capture.candidate(), receipt)
            .await
    }

    /// Compare mappings with the policy snapshot in the caller's same bounded,
    /// consistent transaction. Owner observations must be refreshed separately
    /// outside the transaction and the engine still decides the request.
    pub async fn recheck_mappings_in_transaction(
        &self,
        request: &UnifiedSdkAdmittedRequest,
        tx: &mut Transaction<'_, MySql>,
    ) -> Result<(), UnifiedSdkAdmissionError> {
        if request.instance_id != self.inner.instance_id || !request.is_current() {
            return Err(UnifiedSdkAdmissionError::Invalid);
        }
        let capture = self
            .mappings
            .capture_in_transaction(
                tx,
                SdkMappingCaptureInput {
                    envelope: &request.envelope,
                    registration_digest: self.inner.owner.registration_digest(),
                },
            )
            .await
            .map_err(|_| UnifiedSdkAdmissionError::Unavailable)?;
        if capture.candidate() != request.mapping || !request.is_current() {
            return Err(UnifiedSdkAdmissionError::Unavailable);
        }
        Ok(())
    }

    /// This checks replay only; callers must also refresh mappings, owner,
    /// session and policy evidence before returning a decision.
    pub async fn recheck_replay(
        &self,
        request: UnifiedSdkAdmittedRequest,
    ) -> Result<UnifiedSdkAdmittedRequest, UnifiedSdkAdmissionError> {
        self.inner.recheck(request).await
    }
}

/// Keep the monotonic deadline no later than the exclusive integer-second
/// deadline that the engine exposes to downstream decision consumers.
fn conservative_owner_window(
    issued_at_ms: u64,
    expires_at_ms: u64,
    elapsed: Duration,
) -> Option<(i64, u64)> {
    let original_ttl = expires_at_ms.checked_sub(issued_at_ms)?;
    if original_ttl == 0 || original_ttl > MAX_UNIFIED_TARGET_OBSERVATION_TTL_MS {
        return None;
    }
    let expiry_second = expires_at_ms / 1_000;
    let valid_until = i64::try_from(expiry_second)
        .ok()
        .filter(|value| *value > 0)?;
    // Challenge timestamps truncate sub-millisecond wall time. Reserving one
    // extra millisecond keeps the monotonic deadline before the second edge.
    let ttl_ms = expiry_second
        .checked_mul(1_000)?
        .checked_sub(issued_at_ms)?
        .checked_sub(1)?;
    let elapsed_ms = elapsed.as_nanos().checked_add(999_999)? / 1_000_000;
    (u128::from(ttl_ms) > elapsed_ms).then_some((valid_until, ttl_ms))
}

fn bound_is_current(bound: &BoundUnifiedRequest) -> bool {
    now_ms()
        .and_then(|now| i64::try_from(now / 1_000).ok())
        .is_some_and(|now| bound.candidate_request(now).is_ok())
}

fn owner_error(error: UnifiedTargetOwnerClientError) -> UnifiedSdkAdmissionError {
    match error {
        UnifiedTargetOwnerClientError::Configuration
        | UnifiedTargetOwnerClientError::InvalidRequest => UnifiedSdkAdmissionError::Invalid,
        UnifiedTargetOwnerClientError::Unavailable
        | UnifiedTargetOwnerClientError::InvalidObservation => {
            UnifiedSdkAdmissionError::Unavailable
        }
    }
}

fn replay_error(error: UnifiedSdkReplayError) -> UnifiedSdkAdmissionError {
    match error {
        UnifiedSdkReplayError::Invalid => UnifiedSdkAdmissionError::Invalid,
        UnifiedSdkReplayError::Duplicate => UnifiedSdkAdmissionError::Replay,
        UnifiedSdkReplayError::SchemaUnavailable
        | UnifiedSdkReplayError::Expired
        | UnifiedSdkReplayError::Capacity => UnifiedSdkAdmissionError::Unavailable,
        UnifiedSdkReplayError::Unknown(intent) => UnifiedSdkAdmissionError::Unknown(intent),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_secret_seed_detects_derived_public_key() {
        let seed = [41; 32];
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        assert_eq!(gateway_secret_public_key(&seed), Some(public));
        assert_ne!(gateway_secret_public_key(&[42; 32]), Some(public));
        assert_eq!(gateway_secret_public_key(&[41; 33]), None);
    }

    #[test]
    fn owner_window_is_exclusive_and_floored_before_signing() {
        assert_eq!(
            conservative_owner_window(10_900, 15_900, Duration::from_millis(4_098)),
            Some((15, 4_099))
        );
        assert_eq!(
            conservative_owner_window(10_900, 15_900, Duration::from_millis(4_099)),
            None
        );
        assert_eq!(
            conservative_owner_window(10_900, 11_000, Duration::from_millis(100)),
            None
        );
        assert_eq!(
            conservative_owner_window(10_900, 16_001, Duration::ZERO),
            None
        );
        assert_eq!(
            conservative_owner_window(10_900, 10_901, Duration::ZERO),
            None
        );
    }
}
