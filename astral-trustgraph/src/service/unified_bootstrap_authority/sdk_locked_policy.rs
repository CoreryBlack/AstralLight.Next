//! Policy-engine candidates over a held same-writer SDK target transaction.
//!
//! This module does not commit a business mutation or install an HTTP route.
//! The target owner is trusted deployment code; writer coverage, actual source
//! verification, commit/reconciliation and topology remain external duties.

use std::time::{Duration, Instant};

use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_db::{
    unified_deny_audit::UnifiedPolicyDenyAuditStore,
    unified_policy_snapshot::UnifiedPolicySnapshotPins,
    unified_sdk_business_operation::{
        UnifiedSdkBusinessOperation, UnifiedSdkBusinessOperationStore,
    },
};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationScope, PublicationScopeKind,
};
use ed25519_dalek::Signer;
use policy_engine::{
    unified_authority_attestation_message, unified_rules::TargetDependency, UnifiedAuthorityProof,
    UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedMutationCandidate,
    UnifiedMutationProbe, UnifiedMutationProbeDecision, UnifiedMutationRecheck,
    UnifiedMutationRecheckDecision, UnifiedPolicyDecision, UnifiedPolicyEvidence,
    UnifiedPolicyRepository, UnifiedPolicyRepositoryError, UnifiedPolicyRequest,
    UnifiedRequestKind,
};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::service::unified_target_owner::{
    UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalTargetLock,
};

use super::UnifiedBootstrapSelfAuthority;

const LOCAL_TARGET_TTL_MS: u64 = 4_000;
const LOCAL_TARGET_TTL_SECONDS: i64 = 4;

#[derive(Debug, thiserror::Error)]
pub enum UnifiedSdkLockedPolicyError {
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
    card_scope: PublicationScope,
    rule_scopes: Vec<PublicationScope>,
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
    target: Mutex<&'g mut UnifiedSdkLocalTargetLock<'a, 'db, 'r, 'o>>,
    bound: &'g BoundUnifiedRequest,
    card_scope: PublicationScope,
    rule_scopes: &'g [PublicationScope],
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
                self.database.fingerprint(),
                &self.gateway_secret,
                self.signer.verifying_key().to_bytes(),
            )
        {
            return Err(Error::Invalid);
        }
        let card_scope = PublicationScope {
            tenant_id: actor.tenant_id,
            aggregate_id: actor.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        };
        let rule_scopes: Vec<_> = target
            .rule_sets()
            .iter()
            .map(|set| PublicationScope {
                tenant_id: actor.tenant_id,
                aggregate_id: *set,
                kind: PublicationScopeKind::SharedRuleSet,
            })
            .collect();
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
            .map_err(|_| Error::Invalid)?;
        let engine = self.policy_engine().map_err(|_| Error::Unavailable)?;
        let repository = LockedRepository {
            authority: self,
            target: Mutex::new(&mut *target),
            bound: &bound,
            card_scope,
            rule_scopes: &rule_scopes,
            authority_digest,
        };
        let probe = UnifiedMutationProbe::new(&request).map_err(|_| Error::Invalid)?;
        let candidate = match engine.evaluate(&probe, &repository).await {
            UnifiedMutationProbeDecision::Candidate(candidate) => candidate,
            UnifiedMutationProbeDecision::Rejected(
                decision @ UnifiedPolicyDecision::Deny { .. },
            ) => return Err(Error::Denied(Box::new(decision))),
            UnifiedMutationProbeDecision::Rejected(_) => return Err(Error::Unavailable),
        };
        let recheck =
            UnifiedMutationRecheck::new(&request, &candidate).map_err(|_| Error::Unavailable)?;
        if engine.evaluate(&recheck, &repository).await != UnifiedMutationRecheckDecision::Unchanged
        {
            return Err(Error::Unavailable);
        }
        Ok(UnifiedSdkLockedPolicy {
            authority: self,
            target,
            bound,
            request,
            candidate,
            card_scope,
            rule_scopes,
            authority_digest,
        })
    }
}

impl<'g, 'a, 'db, 'r, 'o> UnifiedSdkLockedPolicy<'g, 'a, 'db, 'r, 'o> {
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
            target: Mutex::new(&mut *self.target),
            bound: &self.bound,
            card_scope: self.card_scope,
            rule_scopes: &self.rule_scopes,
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
        if ledger.writer_fingerprint() != self.authority.database.fingerprint() {
            return Err(Error::Invalid);
        }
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
        let mut target = self.target.lock().await;
        let pins = UnifiedPolicySnapshotPins {
            database: &self.authority.database,
            governance_public_key: self.authority.signer.verifying_key().to_bytes(),
            registry_generation: self.authority.registry_generation,
            registry_hash: self.authority.registry_hash,
            anchors: &self.authority.anchors,
            limits: self.authority.limits,
            max_gateway_skew_ms: self.authority.max_gateway_skew_ms,
        };
        let (evidence, mirror_observation) = self
            .authority
            .capture_locked_candidate(
                target.transaction(),
                &pins,
                super::mirror_policy::LockedCandidateInput {
                    bound: self.bound,
                    request,
                    scopes: astral_db::unified_policy_snapshot::UnifiedPolicyScopes {
                        card: self.card_scope,
                        rule_sets: self.rule_scopes,
                    },
                    authority_digest: self.authority_digest,
                    nonce,
                },
            )
            .await?;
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
        self.authority
            .recheck_locked_candidate(&mirror_observation)?;
        let message = unified_authority_attestation_message(request, &evidence, nonce)?;
        let evidence = evidence.with_authority_proof(UnifiedAuthorityProof::from_signature(
            self.authority.signer.sign(&message).to_bytes(),
        ));
        let evidence = self
            .authority
            .attach_locked_candidate(evidence, &mirror_observation)?;
        self.authority
            .recheck_locked_candidate(&mirror_observation)?;
        metrics::histogram!("astral_unified_sdk_locked_policy_capture_seconds")
            .record(started.elapsed().as_secs_f64());
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        UnifiedPolicyDenyAuditStore::new(
            &self.authority.pool,
            &self.authority.database,
            self.authority.limits.timeout,
        )
        .map_err(|_| UnifiedPolicyRepositoryError)?
        .persist(intent)
        .await
        .map_err(|_| UnifiedPolicyRepositoryError)
    }
}
