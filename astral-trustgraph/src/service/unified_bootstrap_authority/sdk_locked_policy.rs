//! Policy-engine candidates over a held same-writer SDK target transaction.
//!
//! This module does not commit a business mutation or install an HTTP route.
//! The target owner is trusted deployment code; writer coverage, actual source
//! verification, commit/reconciliation and topology remain external duties.

use std::time::{Duration, Instant};

use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_db::unified_sdk_business_operation::{
    UnifiedSdkBusinessOperation, UnifiedSdkBusinessOperationStore,
};
use astral_types::unified_authorization::AuthorizationId;
use ed25519_dalek::Signer;
use policy_engine::RequestOwner;
use policy_engine::{
    unified_authority_attestation_message, unified_rules::TargetDependency, UnifiedAuthorityProof,
    UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedMutationCandidate,
    UnifiedMutationProbe, UnifiedMutationProbeDecision, UnifiedMutationRecheck,
    UnifiedMutationRecheckDecision, UnifiedPolicyDecision, UnifiedPolicyEvidence,
    UnifiedPolicyRepository, UnifiedPolicyRepositoryError, UnifiedPolicyRequest,
    UnifiedRequestKind,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::service::unified_target_owner::{
    UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalTargetLock,
};

use super::UnifiedBootstrapSelfAuthority;

const LOCAL_TARGET_TTL_MS: u64 = 4_000;
const LOCAL_TARGET_TTL_SECONDS: i64 = 4;

#[derive(Debug, thiserror::Error)]
pub enum UnifiedSdkLockedPolicyError {
    #[error("transactional effect scope blocked")]
    Blocked,
    #[error("invalid locked SDK policy input")]
    Invalid,
    #[error("locked SDK policy evidence is unavailable or changed")]
    Unavailable,
    #[error("SDK write was denied by the policy engine")]
    Denied(Box<UnifiedPolicyDecision>),
}

/// Owns a borrow of the exact transaction/target guard and one engine-produced
/// candidate. It is not an authorization to commit or a durable receipt.
pub struct UnifiedSdkLockedPolicy<'g, 'a, 'db, 'r, 'o> {
    authority: &'g UnifiedBootstrapSelfAuthority,
    target: &'g mut UnifiedSdkLocalTargetLock<'a, 'db, 'r, 'o>,
    bound: BoundUnifiedRequest,
    request: UnifiedPolicyRequest,
    candidate: Box<UnifiedMutationCandidate>,
    authority_digest: [u8; 32],
}

/// Local uncommitted staging correlation. This value is neither a commit
/// permit nor proof that the business source or its audit were persisted.
pub struct UnifiedSdkStagedBusinessOperation<'g, 'a, 'db, 'r, 'o> {
    operation: UnifiedSdkBusinessOperation,
    policy: UnifiedSdkLockedPolicy<'g, 'a, 'db, 'r, 'o>,
}

/// Process-local bound on how long the original engine candidate remains
/// usable. This is neither a durable proof nor a cross-process deadline.
pub(super) struct SdkCommitDeadline {
    request: UnifiedPolicyRequest,
    candidate: Box<UnifiedMutationCandidate>,
}

impl SdkCommitDeadline {
    pub(super) fn observation(
        &self,
    ) -> Option<&policy_engine::unified_request_fence::LocalFenceObservation> {
        self.candidate.local_fence_observation()
    }
    pub(super) fn into_response_guard(self) -> UnifiedMutationCandidate {
        *self.candidate
    }

    pub(super) fn is_current(&self) -> bool {
        self.candidate
            .matches_request_at(&self.request, self.candidate.observed_at())
    }

    pub(super) fn is_current_at(&self, observed_at: i64) -> bool {
        self.candidate
            .matches_request_at(&self.request, observed_at)
    }

    pub(super) fn remaining(&self) -> Option<Duration> {
        if !self.is_current() {
            return None;
        }
        self.candidate.remaining()
    }
}

impl UnifiedSdkStagedBusinessOperation<'_, '_, '_, '_, '_> {
    pub fn operation(&self) -> &UnifiedSdkBusinessOperation {
        &self.operation
    }

    /// Recheck the same held nonce, actual input and candidate time after the
    /// owner mutation. This cannot prove the later COMMIT's timestamp.
    pub async fn recheck_before_commit(&mut self) -> Result<(), UnifiedSdkLockedPolicyError> {
        use UnifiedSdkLockedPolicyError as Error;
        self.policy
            .target
            .recheck_after_stage()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !self
            .policy
            .candidate
            .matches_request_at(&self.policy.request, self.policy.target.observed_at())
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    /// Release borrows only after the caller has performed its final recheck.
    /// The enclosing transaction owner must retain locks until COMMIT.
    pub(super) fn into_commit_parts(self) -> (UnifiedSdkBusinessOperation, SdkCommitDeadline) {
        let Self { operation, policy } = self;
        let UnifiedSdkLockedPolicy {
            request, candidate, ..
        } = policy;
        (operation, SdkCommitDeadline { request, candidate })
    }
}

struct LockedRepository<'g, 'a, 'db, 'r, 'o> {
    authority: &'g UnifiedBootstrapSelfAuthority,
    target: RequestOwner<&'g mut UnifiedSdkLocalTargetLock<'a, 'db, 'r, 'o>>,
    bound: &'g BoundUnifiedRequest,
    authority_digest: [u8; 32],
}

impl UnifiedBootstrapSelfAuthority {
    /// Produce and recheck an engine mutation candidate under the exact held
    /// actor/mapping/replay/target transaction. The caller must roll back on
    /// failure; no network calls or business writes are performed here.
    pub async fn probe_locked_sdk_write<'g, 'a, 'db, 'r, 'o>(
        &'g self,
        target: &'g mut UnifiedSdkLocalTargetLock<'a, 'db, 'r, 'o>,
    ) -> Result<UnifiedSdkLockedPolicy<'g, 'a, 'db, 'r, 'o>, UnifiedSdkLockedPolicyError> {
        use UnifiedSdkLockedPolicyError as Error;
        let bound = target.local().write().request().bound().clone();
        let actor = target.actor();
        if bound.kind() != UnifiedRequestKind::Mutation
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
        hash.update(b"astrallight/unified-sdk/locked-write-policy/1\0");
        hash.update(self.authority_digest);
        hash.update(Uuid::new_v4().as_bytes());
        hash.update(bound.digest());
        let authority_digest: [u8; 32] = hash.finalize().into();
        let request = bound
            .policy_request(
                AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
                self.limits.timeout,
            )
            .and_then(|request| request.with_sdk_fence(target.admission().application_id()))
            .map_err(|_| Error::Invalid)?;
        let engine = self.policy_engine().map_err(|_| Error::Unavailable)?;
        let repository = LockedRepository {
            authority: self,
            target: RequestOwner::new(&mut *target),
            bound: &bound,
            authority_digest,
        };
        let probe = UnifiedMutationProbe::new(&request).map_err(|_| Error::Invalid)?;
        let candidate = match engine.evaluate(&probe, &repository).await {
            UnifiedMutationProbeDecision::Candidate(candidate) => candidate,
            UnifiedMutationProbeDecision::Rejected(
                decision @ (UnifiedPolicyDecision::Deny { .. }
                | UnifiedPolicyDecision::WithheldDeny { .. }),
            ) => return Err(Error::Denied(Box::new(decision))),
            UnifiedMutationProbeDecision::Rejected(_) => return Err(Error::Unavailable),
        };
        let recheck =
            UnifiedMutationRecheck::new(&request, &candidate).map_err(|_| Error::Unavailable)?;
        if engine.evaluate(&recheck, &repository).await != UnifiedMutationRecheckDecision::Unchanged
        {
            return Err(Error::Unavailable);
        }
        drop(repository);
        Ok(UnifiedSdkLockedPolicy {
            authority: self,
            target,
            bound,
            request,
            candidate,
            authority_digest,
        })
    }
}

impl<'g, 'a, 'db, 'r, 'o> UnifiedSdkLockedPolicy<'g, 'a, 'db, 'r, 'o> {
    async fn order_effect(&mut self) -> Result<(), UnifiedSdkLockedPolicyError> {
        use UnifiedSdkLockedPolicyError::Unavailable;
        let Some(stage) = self.authority.replica_stage.get() else {
            if self.authority.distributed_governance_required {
                return Err(Unavailable);
            }
            #[cfg(any(test, feature = "test-support"))]
            return Ok(());
            #[cfg(not(any(test, feature = "test-support")))]
            return Err(Unavailable);
        };
        let observation = self
            .candidate
            .local_fence_observation()
            .ok_or(Unavailable)?;
        let owner = &stage.control;
        let book = owner.admitted().map_err(|_| Unavailable)?;
        book.check_effect(observation.dependencies())
            .map_err(|error| match error {
                astral_generation::Error::Pending => UnifiedSdkLockedPolicyError::Blocked,
                _ => Unavailable,
            })?;
        owner
            .owner()
            .fence()
            .recheck(observation)
            .map_err(|_| Unavailable)?;
        if self.candidate.remaining().is_none() {
            return Err(Unavailable);
        }
        Ok(())
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        self.request.request_digest()
    }

    /// Repeat the engine check while the original transaction remains held.
    /// This is still not a durable commit or a cross-database admission.
    pub async fn recheck(&mut self) -> Result<(), UnifiedSdkLockedPolicyError> {
        use UnifiedSdkLockedPolicyError as Error;
        let engine = self
            .authority
            .policy_engine()
            .map_err(|_| Error::Unavailable)?;
        let repository = LockedRepository {
            authority: self.authority,
            target: RequestOwner::new(&mut *self.target),
            bound: &self.bound,
            authority_digest: self.authority_digest,
        };
        let recheck = UnifiedMutationRecheck::new(&self.request, &self.candidate)
            .map_err(|_| Error::Unavailable)?;
        if engine.evaluate(&recheck, &repository).await != UnifiedMutationRecheckDecision::Unchanged
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    /// Recheck the original candidate, invoke one trusted local writer and
    /// record the exact operation in the same still-open transaction. Every
    /// error or cancellation requires rollback and connection disposal. This
    /// does not commit or independently verify the business postcondition.
    pub async fn stage(
        mut self,
        writer: &dyn UnifiedSdkLocalBusinessWriter,
        ledger: &UnifiedSdkBusinessOperationStore<'_>,
    ) -> Result<UnifiedSdkStagedBusinessOperation<'g, 'a, 'db, 'r, 'o>, UnifiedSdkLockedPolicyError>
    {
        use UnifiedSdkLockedPolicyError as Error;
        if ledger.writer_fingerprint() != self.authority.sdk_database().fingerprint() {
            return Err(Error::Invalid);
        }
        self.order_effect().await?;
        self.recheck().await?;
        let signed = &self.target.local().write().bundle().write.intent;
        let app_id = signed.request.app_id.clone();
        let operation_id = signed.request.operation_id.clone();
        let operation_digest: [u8; 32] =
            hex::decode(signed.operation_digest().map_err(|_| Error::Invalid)?)
                .map_err(|_| Error::Invalid)?
                .try_into()
                .map_err(|_| Error::Invalid)?;
        let actor = self.target.actor();
        let request_digest = *self.request.request_digest();
        let result_digest = self
            .target
            .stage_business(writer)
            .await
            .map_err(|_| Error::Unavailable)?;
        self.target
            .recheck_after_stage()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !self
            .candidate
            .matches_request_at(&self.request, self.target.observed_at())
        {
            return Err(Error::Unavailable);
        }
        let operation = UnifiedSdkBusinessOperation::new(
            app_id,
            operation_id,
            actor,
            operation_digest,
            request_digest,
            result_digest,
        )
        .map_err(|_| Error::Invalid)?;
        ledger
            .record_in_transaction(self.target.transaction(), &operation)
            .await
            .map_err(|_| Error::Unavailable)?;
        self.target
            .recheck_after_stage()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !self
            .candidate
            .matches_request_at(&self.request, self.target.observed_at())
        {
            return Err(Error::Unavailable);
        }
        Ok(UnifiedSdkStagedBusinessOperation {
            operation,
            policy: self,
        })
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for LockedRepository<'_, '_, '_, '_, '_> {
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
        // Start the short target window only after the source snapshot. The
        // owner must use this transaction and must not perform RPC here.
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
            .checked_add(LOCAL_TARGET_TTL_SECONDS)
            .zip(request.target_valid_until())
            .map(|(local, request)| local.min(request))
            .ok_or(UnifiedPolicyRepositoryError)?;
        let evidence =
            evidence.with_fresh_target_observation(target_until, offset, LOCAL_TARGET_TTL_MS)?;
        let message = unified_authority_attestation_message(request, &evidence, nonce)?;
        let evidence = evidence.with_authority_proof(UnifiedAuthorityProof::from_signature(
            self.authority.signer.sign(&message).to_bytes(),
        ));
        metrics::histogram!("astral_unified_sdk_locked_policy_capture_seconds")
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
