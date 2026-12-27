//! Same-writer, target-locked SDK read policy candidates; no data response.
use super::UnifiedBootstrapSelfAuthority;

mod stage;
use crate::service::unified_target_owner::UnifiedSdkReadTargetLock;
use astral_common::unified_gateway::BoundUnifiedRequest;

use astral_types::unified_authorization::AuthorizationId;
use ed25519_dalek::Signer;
use policy_engine::RequestOwner;
use policy_engine::{
    unified_authority_attestation_message, unified_rules::TargetDependency, UnifiedAuthorityProof,
    UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedLockedRead,
    UnifiedLockedReadProbe, UnifiedPolicyDecision, UnifiedPolicyEvidence, UnifiedPolicyRepository,
    UnifiedPolicyRepositoryError, UnifiedPolicyRequest, UnifiedRequestKind,
};
use sha2::{Digest, Sha256};
pub use stage::{
    UnifiedSdkLocalBusinessReadError, UnifiedSdkLocalBusinessReader, UnifiedSdkStagedRead,
    MAX_UNIFIED_SDK_READ_OUTPUT_BYTES,
};
use std::time::{Duration, Instant};
use uuid::Uuid;

const TARGET_WINDOW_MS: u64 = 4_000;
const TARGET_WINDOW_SECONDS: i64 = 4;

#[derive(Debug, thiserror::Error)]
pub enum UnifiedSdkLockedReadError {
    #[error("invalid locked SDK read input")]
    Invalid,
    #[error("locked SDK read evidence is unavailable or changed")]
    Unavailable,
    #[error("the SDK read was denied or remains pending")]
    Decision(Box<UnifiedPolicyDecision>),
    #[error("SDK read audit outcome is unknown")]
    AuditUnknown(AuthorizationId),
}

/// Borrowing this object retains the original transaction and target locks.
/// The caller must still perform the actual read and applicable durable audit.
pub struct UnifiedSdkLockedReadPolicy<'g, 'a, 'db, 'r, 'o> {
    authority: &'g UnifiedBootstrapSelfAuthority,
    target: &'g mut UnifiedSdkReadTargetLock<'a, 'db, 'r, 'o>,
    bound: BoundUnifiedRequest,
    read: UnifiedLockedRead,
    authority_digest: [u8; 32],
}

struct ReadRepository<'g, 'a, 'db, 'r, 'o> {
    authority: &'g UnifiedBootstrapSelfAuthority,
    target: RequestOwner<&'g mut UnifiedSdkReadTargetLock<'a, 'db, 'r, 'o>>,
    bound: &'g BoundUnifiedRequest,
    authority_digest: [u8; 32],
}

impl UnifiedBootstrapSelfAuthority {
    /// Evaluate only the original read while its exact target and authorization
    /// dependencies are locked. No data is read or returned by this method.
    pub async fn evaluate_locked_sdk_read<'g, 'a, 'db, 'r, 'o>(
        &'g self,
        target: &'g mut UnifiedSdkReadTargetLock<'a, 'db, 'r, 'o>,
    ) -> Result<UnifiedSdkLockedReadPolicy<'g, 'a, 'db, 'r, 'o>, UnifiedSdkLockedReadError> {
        self.evaluate_locked_sdk_read_with_audit_id(
            target,
            AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
        )
        .await
    }

    pub(super) async fn evaluate_locked_sdk_read_with_audit_id<'g, 'a, 'db, 'r, 'o>(
        &'g self,
        target: &'g mut UnifiedSdkReadTargetLock<'a, 'db, 'r, 'o>,
        audit_id: AuthorizationId,
    ) -> Result<UnifiedSdkLockedReadPolicy<'g, 'a, 'db, 'r, 'o>, UnifiedSdkLockedReadError> {
        use UnifiedSdkLockedReadError as Error;
        let bound = target.request().bound().clone();
        let actor = target.actor();
        if bound.kind() != UnifiedRequestKind::Read
            || !bound.requires_fresh_target_observation()
            || bound.target_dependency() == TargetDependency::TypeOnly
            || bound.target_valid_until().is_none()
            || bound.gateway().context().audience != self.route.audience
            || bound.identity() != actor
            || bound.token() != target.token()
            || target.rule_sets().len() + 1 > self.limits.max_scopes
            || !target.admission().matches_policy_pins(
                self.sdk_database().fingerprint(),
                &self.gateway_secret,
                self.signer.verifying_key().to_bytes(),
            )
        {
            return Err(Error::Invalid);
        }

        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-sdk/locked-read-policy/1\0");
        hash.update(self.authority_digest);
        hash.update(Uuid::new_v4().as_bytes());
        hash.update(bound.digest());
        let authority_digest: [u8; 32] = hash.finalize().into();
        let request = bound
            .policy_request(audit_id, self.limits.timeout)
            .and_then(|request| request.with_sdk_fence(target.admission().application_id()))
            .map_err(|_| Error::Invalid)?;
        let engine = self.policy_engine().map_err(|_| Error::Unavailable)?;
        let repository = ReadRepository {
            authority: self,
            target: RequestOwner::new(&mut *target),
            bound: &bound,
            authority_digest,
        };
        let probe = UnifiedLockedReadProbe::new(&request).map_err(|_| Error::Invalid)?;
        let read = engine
            .evaluate(&probe, &repository)
            .await
            .map_err(Error::Decision)?;
        if read.validity().remaining().is_none() {
            return Err(Error::Unavailable);
        }
        drop(repository);
        Ok(UnifiedSdkLockedReadPolicy {
            authority: self,
            target,
            bound,
            read,
            authority_digest,
        })
    }
}

impl UnifiedSdkLockedReadPolicy<'_, '_, '_, '_, '_> {
    pub fn request_digest(&self) -> &[u8; 32] {
        self.read.request().request_digest()
    }
    pub fn remaining(&self) -> Option<Duration> {
        self.read.validity().remaining()
    }

    /// Revalidate signed metadata and target while retaining the original locks.
    /// The original deadline remains in force.
    pub async fn recheck(&mut self) -> Result<(), UnifiedSdkLockedReadError> {
        use UnifiedSdkLockedReadError as Error;
        if self.read.validity().remaining().is_none() {
            return Err(Error::Unavailable);
        }
        let engine = self
            .authority
            .policy_engine()
            .map_err(|_| Error::Unavailable)?;
        let repository = ReadRepository {
            authority: self.authority,
            target: RequestOwner::new(&mut *self.target),
            bound: &self.bound,
            authority_digest: self.authority_digest,
        };
        let started = Instant::now();
        let result = engine.evaluate(&self.read, &repository).await;
        let outcome = if result.is_ok() {
            "unchanged"
        } else {
            "pending"
        };
        metrics::histogram!("astral_unified_sdk_locked_read_recheck_seconds", "outcome" => outcome)
            .record(started.elapsed().as_secs_f64());
        result.map_err(|_| Error::Unavailable)
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for ReadRepository<'_, '_, '_, '_, '_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let started = Instant::now();
        let target = self.target.take()?;
        let evidence = if self.authority.replica_stage.get().is_some() {
            self.authority
                .sdk_evidence(self.bound, request, self.authority_digest, true)?
        } else {
            #[cfg(not(any(test, feature = "test-support")))]
            return Err(UnifiedPolicyRepositoryError);
            #[cfg(any(test, feature = "test-support"))]
            {
                let sets = target.rule_sets().to_vec();
                self.authority
                    .sdk_fixture(
                        target.transaction(),
                        self.bound,
                        request,
                        self.authority_digest,
                        &sets,
                    )
                    .await?
            }
        };
        let offset =
            u64::try_from(nonce.elapsed().as_millis()).map_err(|_| UnifiedPolicyRepositoryError)?;
        target
            .recheck()
            .await
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        let observed_at = target.observed_at();
        if observed_at < evidence.observed_at() {
            return Err(UnifiedPolicyRepositoryError);
        }
        let target_until = observed_at
            .checked_add(TARGET_WINDOW_SECONDS)
            .zip(request.target_valid_until())
            .map(|(local, request)| local.min(request))
            .ok_or(UnifiedPolicyRepositoryError)?;
        let evidence =
            evidence.with_fresh_target_observation(target_until, offset, TARGET_WINDOW_MS)?;
        let message = unified_authority_attestation_message(request, &evidence, nonce)?;
        let evidence = evidence.with_authority_proof(UnifiedAuthorityProof::from_signature(
            self.authority.signer.sign(&message).to_bytes(),
        ));
        metrics::histogram!("astral_unified_sdk_locked_read_policy_capture_seconds")
            .record(started.elapsed().as_secs_f64());
        self.target.complete(target);
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        self.authority.sdk_denial(intent).await
    }
}
