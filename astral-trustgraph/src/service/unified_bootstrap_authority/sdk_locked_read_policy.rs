//! Same-writer, target-locked SDK read policy candidates; no data response.
use super::UnifiedBootstrapSelfAuthority;

mod stage;
use crate::service::unified_target_owner::UnifiedSdkReadTargetLock;
use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_db::{
    unified_deny_audit::UnifiedPolicyDenyAuditStore,
    unified_policy_snapshot::UnifiedPolicySnapshotPins,
};
use astral_types::unified_authorization::{
    AuthorizationId, OwnerScope, PublicationScope, PublicationScopeKind, TenantScope,
};
use ed25519_dalek::Signer;
use policy_engine::{
    unified_authority_attestation_message, unified_rules::TargetDependency, UnifiedAuthorityProof,
    UnifiedCaptureNonce, UnifiedDecisionValidity, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt,
    UnifiedPolicyDecision, UnifiedPolicyEvidence, UnifiedPolicyRepository,
    UnifiedPolicyRepositoryError, UnifiedPolicyRequest, UnifiedRequestKind,
};
use sha2::{Digest, Sha256};
pub use stage::{
    UnifiedSdkLocalBusinessReadError, UnifiedSdkLocalBusinessReader, UnifiedSdkStagedRead,
    MAX_UNIFIED_SDK_READ_OUTPUT_BYTES,
};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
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
    request: UnifiedPolicyRequest,
    validity: UnifiedDecisionValidity,
    owner_scope: OwnerScope,
    tenant_scope: TenantScope,
    card_scope: PublicationScope,
    rule_scopes: Vec<PublicationScope>,
    authority_digest: [u8; 32],
}

struct ReadRepository<'g, 'a, 'db, 'r, 'o> {
    authority: &'g UnifiedBootstrapSelfAuthority,
    target: Mutex<&'g mut UnifiedSdkReadTargetLock<'a, 'db, 'r, 'o>>,
    bound: &'g BoundUnifiedRequest,
    card_scope: PublicationScope,
    rule_scopes: &'g [PublicationScope],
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
        hash.update(b"astrallight/unified-sdk/locked-read-policy/1\0");
        hash.update(self.authority_digest);
        hash.update(Uuid::new_v4().as_bytes());
        hash.update(bound.digest());
        let authority_digest: [u8; 32] = hash.finalize().into();
        let request = bound
            .policy_request(audit_id, self.limits.timeout)
            .map_err(|_| Error::Invalid)?;
        let engine = self.policy_engine().map_err(|_| Error::Unavailable)?;
        let repository = ReadRepository {
            authority: self,
            target: Mutex::new(&mut *target),
            bound: &bound,
            card_scope,
            rule_scopes: &rule_scopes,
            authority_digest,
        };
        let decision = engine.evaluate(&request, &repository).await;
        let (validity, owner_scope, tenant_scope) = match decision {
            UnifiedPolicyDecision::Allow {
                validity,
                owner_scope,
                tenant_scope,
            } if validity.remaining().is_some() => (validity, owner_scope, tenant_scope),
            UnifiedPolicyDecision::Allow { .. } => return Err(Error::Unavailable),
            other => return Err(Error::Decision(Box::new(other))),
        };
        Ok(UnifiedSdkLockedReadPolicy {
            authority: self,
            target,
            bound,
            request,
            validity,
            owner_scope,
            tenant_scope,
            card_scope,
            rule_scopes,
            authority_digest,
        })
    }
}

impl UnifiedSdkLockedReadPolicy<'_, '_, '_, '_, '_> {
    pub fn request_digest(&self) -> &[u8; 32] {
        self.request.request_digest()
    }
    pub fn remaining(&self) -> Option<Duration> {
        self.validity.remaining()
    }

    /// Repeat the engine's complete read while all original locks remain held;
    /// neither a newer result nor this method extends the initial deadline.
    pub async fn recheck(&mut self) -> Result<(), UnifiedSdkLockedReadError> {
        use UnifiedSdkLockedReadError as Error;
        if self.validity.remaining().is_none() {
            return Err(Error::Unavailable);
        }
        let engine = self
            .authority
            .policy_engine()
            .map_err(|_| Error::Unavailable)?;
        let repository = ReadRepository {
            authority: self.authority,
            target: Mutex::new(&mut *self.target),
            bound: &self.bound,
            card_scope: self.card_scope,
            rule_scopes: &self.rule_scopes,
            authority_digest: self.authority_digest,
        };
        let decision = engine.evaluate(&self.request, &repository).await;
        match decision {
            UnifiedPolicyDecision::Allow {
                validity,
                owner_scope,
                tenant_scope,
            } if validity.remaining().is_some()
                && self.validity.remaining().is_some()
                && owner_scope == self.owner_scope
                && tenant_scope == self.tenant_scope =>
            {
                Ok(())
            }
            UnifiedPolicyDecision::Allow { .. } => Err(Error::Unavailable),
            other => Err(Error::Decision(Box::new(other))),
        }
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
        metrics::histogram!("astral_unified_sdk_locked_read_policy_capture_seconds")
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
