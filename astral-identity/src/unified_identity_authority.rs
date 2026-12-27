//! Identity-owned adapter for the distributed unified authorization path.
//!
//! This component has only the governance verification key. A fresh local
//! observation key signs challenges for its own PolicyEngine and cannot sign
//! or publish governance changes. The owner must retain all transaction
//! locks and complete a final PolicyEngine recheck before any write.

use std::{collections::BTreeMap, sync::Arc, time::Instant};

use astral_common::unified_gateway::{
    prepare_unified_authorization_request, verify_unified_gateway_headers_local,
    BoundUnifiedRequest, ObservedGatewayRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_USER_CREATION_MAX_BODY, UNIFIED_USER_CREATION_PATH,
    UNIFIED_USER_CREATION_RECONCILE_PATH,
};
use astral_db::{
    unified_bootstrap_manifest::UnifiedBootstrapManifest,
    unified_candidate::LockedIdentityCreationScope,
    unified_deny_audit::UnifiedPolicyDenyAuditStore,
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_policy_snapshot::{
        capture_pinned_policy_evidence_in_transaction, unified_policy_scope_key,
        UnifiedPolicyScopeKey, UnifiedPolicySnapshotPins,
    },
    unified_snapshot::UnifiedSnapshotLimits,
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{
    PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use axum::http::HeaderMap;
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::RequestOwner;
use policy_engine::{
    unified_authority_attestation_message, PolicyEngine, UnifiedAuthorityProof,
    UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedPolicyEvidence,
    UnifiedPolicyRepository, UnifiedPolicyRepositoryError, UnifiedPolicyRequest,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use sqlx::{MySql, MySqlPool, Transaction};
use uuid::Uuid;

#[path = "unified_identity_authority/creation.rs"]
mod creation;
#[path = "unified_identity_authority/creation_http.rs"]
mod creation_http;
#[path = "unified_identity_authority/security.rs"]
mod security;
#[path = "unified_identity_authority/startup.rs"]
pub(crate) mod startup;

const MAX_ANCHORS: usize = 4096;
const MAX_CREATION_BODY: usize = UNIFIED_USER_CREATION_MAX_BODY;

pub struct UnifiedIdentityAuthorityConfig {
    pub manifest: UnifiedBootstrapManifest,
    /// Public key used to validate TrustGraph's admitted changes.
    pub governance_public_key: [u8; 32],
    pub gateway_secret: Vec<u8>,
    pub limits: UnifiedSnapshotLimits,
    pub max_gateway_skew_ms: u64,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedIdentityAuthorityError {
    #[error("invalid unified Identity authority configuration")]
    Configuration,
    #[error("invalid or unauthenticated unified Identity request")]
    Request,
}

pub struct UnifiedIdentityAuthority {
    pool: MySqlPool,
    database: UnifiedDatabaseAuthority,
    gateway_secret: Vec<u8>,
    governance_public_key: [u8; 32],
    observation_signer: SigningKey,
    registry_generation: std::num::NonZeroU64,
    registry_hash: [u8; 32],
    anchors: BTreeMap<UnifiedPolicyScopeKey, PublicationBootstrapAnchor>,
    limits: UnifiedSnapshotLimits,
    max_gateway_skew_ms: u64,
    authority_digest: [u8; 32],
    rule_index: Arc<policy_engine::UnifiedRuleIndex>,
    security_writer: Option<security::SecurityWriter>,
    local_request_fence: Option<Arc<policy_engine::unified_request_fence::LocalRequestFence>>,
}

impl UnifiedIdentityAuthority {
    pub fn new(
        pool: MySqlPool,
        config: UnifiedIdentityAuthorityConfig,
    ) -> Result<Self, UnifiedIdentityAuthorityError> {
        let UnifiedIdentityAuthorityConfig {
            manifest,
            governance_public_key,
            gateway_secret,
            limits,
            max_gateway_skew_ms,
        } = config;
        if !(32..=1024).contains(&gateway_secret.len())
            || limits.validate().is_err()
            || !(1..=60_000).contains(&max_gateway_skew_ms)
            || manifest.registry_generation.get() == u64::MAX
            || manifest.registry_hash == [0; 32]
            || manifest.anchors.is_empty()
            || manifest.anchors.len() > MAX_ANCHORS
        {
            return Err(UnifiedIdentityAuthorityError::Configuration);
        }
        UnifiedGovernanceAdmissionVerifier::new(manifest.database.clone(), governance_public_key)
            .map_err(|_| UnifiedIdentityAuthorityError::Configuration)?;
        let mut anchors = BTreeMap::new();
        for anchor in manifest.anchors {
            if anchors
                .insert(unified_policy_scope_key(anchor.scope()), anchor)
                .is_some()
            {
                return Err(UnifiedIdentityAuthorityError::Configuration);
            }
        }
        // The challenge signer is local and ephemeral. No governance signing
        // secret is imported into Identity or accepted from a request.
        let mut seed = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut seed)
            .map_err(|_| UnifiedIdentityAuthorityError::Configuration)?;
        if seed == [0; 32] || seed.as_slice() == gateway_secret.as_slice() {
            return Err(UnifiedIdentityAuthorityError::Configuration);
        }
        let observation_signer = SigningKey::from_bytes(&seed);
        seed.fill(0);
        if observation_signer.verifying_key().to_bytes() == governance_public_key {
            return Err(UnifiedIdentityAuthorityError::Configuration);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/identity-authority/1\0");
        hash.update(manifest.database.fingerprint());
        hash.update(governance_public_key);
        hash.update(observation_signer.verifying_key().to_bytes());
        hash.update(manifest.registry_generation.get().to_be_bytes());
        hash.update(manifest.registry_hash);
        hash.update(Uuid::new_v4().as_bytes());
        for (key, anchor) in &anchors {
            hash.update([key.0]);
            hash.update(key.1.as_bytes());
            hash.update(key.2.as_bytes());
            hash.update(anchor.bootstrap_id().as_bytes());
            hash.update(anchor.boundary().artifact_hash);
            hash.update(anchor.approval_digest());
            hash.update(anchor.created_at().to_be_bytes());
            hash.update(Sha256::digest(anchor.evidence_reference()));
        }
        Ok(Self {
            pool,
            database: manifest.database,
            gateway_secret,
            governance_public_key,
            observation_signer,
            registry_generation: manifest.registry_generation,
            registry_hash: manifest.registry_hash,
            anchors,
            limits,
            max_gateway_skew_ms,
            authority_digest: hash.finalize().into(),
            rule_index: Arc::default(),
            local_request_fence: None,
            security_writer: None,
        })
    }

    pub fn policy_engine(&self) -> Result<PolicyEngine, UnifiedIdentityAuthorityError> {
        let engine = PolicyEngine::new_with_unified_authority(
            self.observation_signer.verifying_key().to_bytes(),
        )
        .map_err(|_| UnifiedIdentityAuthorityError::Configuration)?;
        let engine = engine.with_unified_rule_index(Arc::clone(&self.rule_index));
        let owner = astral_generation::request_control();
        let fence = owner
            .as_ref()
            .map(|c| c.owner().fence())
            .or(self.local_request_fence.as_ref());
        let engine = match fence {
            Some(fence) => engine.with_unified_local_fence(Arc::clone(fence)),
            None => engine,
        };
        Ok(engine)
    }

    /// Configure the local deny-only request fence. The pin itself does not
    /// prove complete deployment membership or writer coverage.
    pub fn with_distributed_request_fence(
        mut self,
        fence: Arc<policy_engine::unified_request_fence::LocalRequestFence>,
        verifier: &astral_db::unified_governance_fence::GovernanceFenceVerifier,
    ) -> Result<Self, UnifiedIdentityAuthorityError> {
        if verifier.database_fingerprint() != &self.database.fingerprint() {
            return Err(UnifiedIdentityAuthorityError::Configuration);
        }
        self.local_request_fence = Some(fence);
        Ok(self)
    }

    /// Verify request-bound Gateway identity only; session and policy are not
    /// proven until the owning service retains locks and evaluates the engine.
    pub fn bind_gateway(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<VerifiedUnifiedGatewayContext, UnifiedIdentityAuthorityError> {
        if actual.audience != "identity"
            || actual.method != "POST"
            || !matches!(
                actual.path_and_query,
                UNIFIED_USER_CREATION_PATH | UNIFIED_USER_CREATION_RECONCILE_PATH
            )
            || actual.operation_id.is_none()
            || actual.body.is_empty()
            || actual.body.len() > MAX_CREATION_BODY
        {
            return Err(UnifiedIdentityAuthorityError::Request);
        }
        verify_unified_gateway_headers_local(
            &self.gateway_secret,
            headers,
            actual,
            self.max_gateway_skew_ms,
            MAX_CREATION_BODY,
        )
        .map_err(|_| UnifiedIdentityAuthorityError::Request)
    }

    /// Bind observations to the exact service-owned target and held session.
    /// The caller must still run PolicyEngine and its final mutation recheck.
    pub fn creation_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedIdentityCreationScope<'_, 'db>,
        gateway: &VerifiedUnifiedGatewayContext,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedIdentityTransactionRepository<'a, 'db>, UnifiedIdentityAuthorityError> {
        let gateway_deadline = gateway
            .local_transport_deadline()
            .filter(|deadline| Instant::now() < *deadline)
            .ok_or(UnifiedIdentityAuthorityError::Request)?;
        let context = gateway.context();
        let expected = prepare_unified_authorization_request(
            gateway,
            "identity_users",
            "create",
            scope.target(),
        )
        .map_err(|_| UnifiedIdentityAuthorityError::Request)?;
        if context != scope.context()
            || context.audience != "identity"
            || context.method != "POST"
            || !matches!(
                context.path_and_query.as_str(),
                UNIFIED_USER_CREATION_PATH | UNIFIED_USER_CREATION_RECONCILE_PATH
            )
            || context.operation_id.is_none()
            || bound.identity() != scope.actor()
            || bound.token() != scope.token()
            || bound.digest() != expected.digest()
            || scope.rule_sets().len() + 1 > self.limits.max_scopes
        {
            return Err(UnifiedIdentityAuthorityError::Request);
        }
        let actor = scope.actor();
        let card_scope = PublicationScope {
            tenant_id: actor.tenant_id,
            aggregate_id: actor.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        };
        let rule_set_scopes = scope
            .rule_sets()
            .iter()
            .map(|id| PublicationScope {
                tenant_id: actor.tenant_id,
                aggregate_id: *id,
                kind: PublicationScopeKind::SharedRuleSet,
            })
            .collect();
        Ok(UnifiedIdentityTransactionRepository {
            authority: self,
            transaction: RequestOwner::new(scope.transaction()),
            bound,
            gateway_deadline,
            card_scope,
            rule_set_scopes,
        })
    }
}

/// Facts and signatures captured under the retained owner transaction, never a
/// grant or a committed write. The observation signer is process-local.
pub struct UnifiedIdentityTransactionRepository<'a, 'db> {
    authority: &'a UnifiedIdentityAuthority,
    transaction: RequestOwner<&'a mut Transaction<'db, MySql>>,
    bound: &'a BoundUnifiedRequest,
    gateway_deadline: Instant,
    card_scope: PublicationScope,
    rule_set_scopes: Vec<PublicationScope>,
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for UnifiedIdentityTransactionRepository<'_, '_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        if Instant::now() >= self.gateway_deadline {
            return Err(UnifiedPolicyRepositoryError);
        }
        let tx = self.transaction.take()?;
        if Instant::now() >= self.gateway_deadline {
            return Err(UnifiedPolicyRepositoryError);
        }
        let pins = UnifiedPolicySnapshotPins {
            database: &self.authority.database,
            governance_public_key: self.authority.governance_public_key,
            registry_generation: self.authority.registry_generation,
            registry_hash: self.authority.registry_hash,
            anchors: &self.authority.anchors,
            limits: self.authority.limits,
            max_gateway_skew_ms: self.authority.max_gateway_skew_ms,
        };
        let evidence = capture_pinned_policy_evidence_in_transaction(
            tx,
            &pins,
            self.bound,
            request,
            self.card_scope,
            &self.rule_set_scopes,
            self.authority.authority_digest,
        )
        .await?;
        if Instant::now() >= self.gateway_deadline {
            return Err(UnifiedPolicyRepositoryError);
        }
        let message = unified_authority_attestation_message(request, &evidence, nonce)?;
        let evidence = evidence.with_authority_proof(UnifiedAuthorityProof::from_signature(
            self.authority.observation_signer.sign(&message).to_bytes(),
        ));
        if Instant::now() >= self.gateway_deadline {
            return Err(UnifiedPolicyRepositoryError);
        }
        self.transaction.complete(tx);
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        if Instant::now() >= self.gateway_deadline {
            return Err(UnifiedPolicyRepositoryError);
        }
        let receipt = UnifiedPolicyDenyAuditStore::new(
            &self.authority.pool,
            &self.authority.database,
            self.authority.limits.timeout,
        )
        .map_err(|_| UnifiedPolicyRepositoryError)?
        .persist(intent)
        .await
        .map_err(|_| UnifiedPolicyRepositoryError)?;
        if Instant::now() >= self.gateway_deadline {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(receipt)
    }
}
