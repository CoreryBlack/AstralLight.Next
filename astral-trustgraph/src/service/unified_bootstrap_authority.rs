//! Trusted unified authority for approved and governed bootstraps.
//!
//! This owner signs bounded MySQL observations for explicitly registered
//! routes. Initial pins come from trusted deployment config; governed empty
//! anchors and later batches must be signed by the configured authority.
//! Database rows alone never prove admission or authorize a request.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{
    prepare_unified_authorization_request, verify_unified_gateway_headers_local,
    BoundUnifiedRequest, ObservedGatewayRequest, UnifiedTargetCandidate,
};
use astral_db::{
    unified_deny_audit::UnifiedPolicyDenyAuditStore,
    unified_policy_snapshot::{unified_policy_scope_key as scope_key, UnifiedPolicyScopeKey},
    unified_snapshot::{
        capture_bound_unified_snapshot_at_database_time, UnifiedSnapshotCandidate,
        UnifiedSnapshotLimits,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{
    valid_resource_action_identifiers, AuthorizationId, CandidateIdentity,
    PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use axum::http::HeaderMap;
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::{
    unified_authority_attestation_message, unified_rules::TenantRelation, PolicyEngine,
    UnifiedAuthorityProof, UnifiedCaptureNonce, UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt,
    UnifiedPolicyEvidence, UnifiedPolicyRepository, UnifiedPolicyRepositoryError,
    UnifiedPolicyRequest, UnifiedPolicyRequestError,
};
use sha2::{Digest, Sha256};
use sqlx::MySqlPool;
use uuid::Uuid;

mod card_issuance;
mod card_issuance_http;
mod commit_uncertainty;
mod dynamic_card;
mod dynamic_rule_set;
mod governance;
mod governance_advance;
mod governance_commit;
mod governance_completion;
mod governance_coordinator;
mod governance_delivery;
mod governance_fence;
mod governance_fenced_commit;
mod governance_fenced_coordinator;
mod governance_fenced_reconcile;
mod governance_http;
mod governance_preflight;
mod governance_prepare_fence;
mod governance_prepare_reconcile;
mod governance_publication_advance;
mod governance_publication_recovery;
mod governance_published;
mod governance_published_content;
mod governance_published_reconcile;
mod governance_reconcile;
mod governance_recovery;
mod governance_start;
mod guarded_response;
mod http;
mod mirror_policy;
mod publication_worker;
mod rule_set_collection;
mod rule_set_creation;
mod rule_set_creation_http;
mod rule_set_read;
mod sdk_business_read_http;
mod sdk_business_reconcile;
mod sdk_business_recovery_http;
mod sdk_business_registry;
mod sdk_denial_http;
mod sdk_locked_policy;
mod sdk_locked_read_policy;
mod sdk_locked_read_transaction;
mod sdk_mapping_governance;
mod sdk_mapping_governance_http;
mod sdk_policy;
#[cfg(feature = "test-support")]
mod sdk_read_http;
mod sdk_recovery_ticket;
mod sdk_write_execution_http;
mod sdk_write_transaction;
mod session_fence_node;
pub(crate) mod startup;
mod transaction_probe;
mod user_card_read;
pub use governance::TrustedUnifiedGovernanceRequest;
pub use governance_advance::FenceReadinessBudget;
pub use governance_commit::UnifiedGovernanceCommitError;
pub use governance_completion::{FenceCompletionObservationError, LockedPublishedAllApplied};
pub use governance_coordinator::FencePublicationCoordinatorError;
pub use governance_delivery::{
    FenceDeliveryAttempt, FenceDeliveryError, FenceDeliveryLease, FenceDeliveryState,
    FenceNoticeContext,
};
pub use governance_fenced_commit::{FencedCommitStageError, UncommittedFencedGovernance};
pub use governance_fenced_coordinator::PreparedFencedCommit;
pub use governance_fenced_reconcile::FencedCommitReconcileError;
pub use governance_preflight::{UnifiedGovernancePreflight, UnifiedGovernancePreflightError};
pub use governance_prepare_fence::{FencePrepareError, UncommittedFencePrepare};
pub use governance_prepare_reconcile::{
    FencePrepareDeliveryObservation, FencePrepareReceipt, FencePrepareReconcileError,
};
pub use governance_publication_advance::{
    FencePublicationAdvanceOutcome, FencePublicationDeliveryOutcome,
    PreparedFencePublicationAdvance, PublishedNoticeDispatch,
};
pub use governance_publication_recovery::PreparedRecoveredFencePublication;
pub use governance_published::{
    FencePublishedStageError, UncommittedFencePublished, UncommittedRecoveredFencePublished,
};
pub use governance_published_content::{
    FenceContentAppliedCandidate, FenceContentApplyError, FenceContentBounds,
};
pub use governance_published_reconcile::{
    FencePublishedReceipt, FencePublishedReconcileError, RecoveredFencePublishedReceipt,
};
pub use governance_reconcile::{PublishedGovernanceBatchReceipt, UnifiedGovernanceReconcileError};
pub use governance_recovery::{
    FencedRecoveryBoundary, FencedRecoveryComparison, LockedCandidateNodeRecovery,
    LockedRecoveryComparison,
};
pub use governance_start::{
    GovernancePrepareDispatch, StartedGovernanceAdvance, StartedGovernancePrepare,
};
pub use publication_worker::{
    UnifiedPublicationRunner, UnifiedPublicationTick, UnifiedPublicationWorker,
};
pub use sdk_business_read_http::CandidateUnifiedSdkBusinessReadApi;
pub use sdk_business_reconcile::{UnifiedSdkRecoveryError, UNIFIED_SDK_BUSINESS_RECOVERY_PATH};
pub use sdk_business_recovery_http::CandidateUnifiedSdkRecoveryApi;
pub use sdk_business_registry::{
    CandidateUnifiedSdkBusinessRegistry, UnifiedSdkBusinessRegistration,
    UnifiedSdkBusinessRegistrationConfig, UnifiedSdkDecisionSigningKey,
};
pub use sdk_locked_policy::{
    UnifiedSdkLockedPolicy, UnifiedSdkLockedPolicyError, UnifiedSdkStagedBusinessOperation,
};
pub use sdk_locked_read_policy::{
    UnifiedSdkLocalBusinessReadError, UnifiedSdkLocalBusinessReader, UnifiedSdkLockedReadError,
    UnifiedSdkLockedReadPolicy, UnifiedSdkStagedRead, MAX_UNIFIED_SDK_READ_OUTPUT_BYTES,
};
pub use sdk_locked_read_transaction::{
    UnifiedSdkBusinessReadError, UnifiedSdkBusinessReadObservation,
};
pub use sdk_mapping_governance::UnifiedSdkMappingGovernance;
pub use sdk_policy::{UnifiedSdkPolicyRepository, UnifiedSdkWriteProbe};
#[cfg(feature = "test-support")]
pub use sdk_read_http::CandidateUnifiedSdkReadApi;
pub use sdk_recovery_ticket::{UnifiedSdkRecoveryTicket, UnifiedSdkRecoveryTicketError};
pub use sdk_write_execution_http::CandidateUnifiedSdkWriteApi;
pub use sdk_write_transaction::{
    UnifiedSdkWriteAttempt, UnifiedSdkWriteAttemptError, UnifiedSdkWriteAttemptInput,
};
pub use transaction_probe::UnifiedTransactionPolicyRepository;

const MAX_ANCHORS: usize = 4096;
const MAX_GATEWAY_SKEW_MS: u64 = 60_000;

#[derive(Clone)]
pub struct UnifiedBootstrapSelfRoute {
    audience: String,
    path: String,
    resource: String,
    action: String,
}

impl UnifiedBootstrapSelfRoute {
    /// The route must return only the authenticated user's own object; resource
    /// and action are selected by service configuration, never by the client.
    pub fn new(
        audience: String,
        path: String,
        resource: String,
        action: String,
    ) -> Result<Self, UnifiedBootstrapAuthorityError> {
        let valid_audience = !audience.is_empty()
            && audience.len() <= 128
            && audience.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'_' | b'.')
            });
        let valid_path = path.starts_with("/main/api/v1/")
            && path.len() <= 1024
            && path.split('/').skip(1).all(|segment| {
                !segment.is_empty()
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            });
        if !valid_audience || !valid_path || !valid_resource_action_identifiers(&resource, &action)
        {
            return Err(UnifiedBootstrapAuthorityError::Configuration);
        }
        Ok(Self {
            audience,
            path,
            resource,
            action,
        })
    }
}

/// Secrets and pins are deployment-owned, never populated from request data.
pub struct UnifiedBootstrapAuthorityConfig {
    pub database: UnifiedDatabaseAuthority,
    pub gateway_secret: Vec<u8>,
    pub signing_seed: [u8; 32],
    pub route: UnifiedBootstrapSelfRoute,
    pub registry_generation: NonZeroU64,
    pub registry_hash: [u8; 32],
    pub anchors: Vec<PublicationBootstrapAnchor>,
    pub limits: UnifiedSnapshotLimits,
    pub max_gateway_skew_ms: u64,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedBootstrapAuthorityError {
    #[error("invalid trusted unified authority configuration")]
    Configuration,
    #[error("unified gateway request is invalid or unavailable")]
    Request,
}

type ScopeKey = UnifiedPolicyScopeKey;

/// Long-lived, deployment-owned authority. Neither keys nor signatures are
/// accepted from an HTTP client, and no generic signing method is exposed.
#[cfg_attr(
    not(feature = "test-support"),
    doc = r#"
The isolated SDK read router is unavailable in a normal service build.

```compile_fail
use astral_trustgraph::service::unified_bootstrap_authority::CandidateUnifiedSdkReadApi;
```
"#
)]
pub struct UnifiedBootstrapSelfAuthority {
    pool: MySqlPool,
    database: UnifiedDatabaseAuthority,
    gateway_secret: Vec<u8>,
    signer: SigningKey,
    route: UnifiedBootstrapSelfRoute,
    registry_generation: NonZeroU64,
    registry_hash: [u8; 32],
    anchors: BTreeMap<ScopeKey, PublicationBootstrapAnchor>,
    limits: UnifiedSnapshotLimits,
    max_gateway_skew_ms: u64,
    authority_digest: [u8; 32],
    instance_id: AuthorizationId,
    local_request_fence: Option<Arc<policy_engine::unified_request_fence::LocalRequestFence>>,
    candidate_content_mirror: Option<Arc<astral_db::unified_content_mirror::ContentMirror>>,
    snapshot_guard_domain: Option<policy_engine::UnifiedSnapshotGuardDomain>,
    governance_fence_verifier:
        Option<Arc<astral_db::unified_governance_fence::GovernanceFenceVerifier>>,
    distributed_governance_required: bool,
}

impl UnifiedBootstrapSelfAuthority {
    pub fn new(
        pool: MySqlPool,
        config: UnifiedBootstrapAuthorityConfig,
    ) -> Result<Self, UnifiedBootstrapAuthorityError> {
        if !(32..=1024).contains(&config.gateway_secret.len())
            || config.signing_seed == [0; 32]
            || config.gateway_secret.as_slice() == config.signing_seed.as_slice()
            || config.registry_generation.get() == u64::MAX
            || config.registry_hash == [0; 32]
            || config.anchors.is_empty()
            || config.anchors.len() > MAX_ANCHORS
            || !(1..=MAX_GATEWAY_SKEW_MS).contains(&config.max_gateway_skew_ms)
            || config.limits.validate().is_err()
        {
            return Err(UnifiedBootstrapAuthorityError::Configuration);
        }
        let mut anchors = BTreeMap::new();
        for anchor in config.anchors {
            if anchors.insert(scope_key(anchor.scope()), anchor).is_some() {
                return Err(UnifiedBootstrapAuthorityError::Configuration);
            }
        }
        let signer = SigningKey::from_bytes(&config.signing_seed);
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/bootstrap-self-authority/1\0");
        hash.update(config.database.fingerprint());
        hash.update(signer.verifying_key().to_bytes());
        hash.update(config.registry_generation.get().to_be_bytes());
        hash.update(config.registry_hash);
        for field in [
            &config.route.audience,
            &config.route.path,
            &config.route.resource,
            &config.route.action,
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        Ok(Self {
            pool,
            database: config.database,
            gateway_secret: config.gateway_secret,
            signer,
            route: config.route,
            registry_generation: config.registry_generation,
            registry_hash: config.registry_hash,
            anchors,
            limits: config.limits,
            max_gateway_skew_ms: config.max_gateway_skew_ms,
            authority_digest: hash.finalize().into(),
            instance_id: AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            local_request_fence: None,
            candidate_content_mirror: None,
            snapshot_guard_domain: None,
            governance_fence_verifier: None,
            distributed_governance_required: false,
        })
    }

    /// Production distributed assembly must not fall back to the local-only
    /// governance commit when distributed fencing is not yet available.
    pub(crate) fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    pub(crate) fn database(&self) -> &UnifiedDatabaseAuthority {
        &self.database
    }

    pub(crate) fn require_distributed_governance(mut self) -> Self {
        self.distributed_governance_required = true;
        self
    }

    #[cfg(feature = "test-support")]
    pub fn require_distributed_governance_for_test(self) -> Self {
        self.require_distributed_governance()
    }

    /// Attach a shared local deny-only gate before wrapping this authority in
    /// `Arc`. This does not enable a distributed fence protocol and never
    /// replaces the current database and owner freshness checks.
    pub fn with_local_request_fence(
        mut self,
        fence: Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    ) -> Self {
        self.local_request_fence = Some(fence);
        self
    }

    /// Install the deployment-owned node membership pin before creating a
    /// barrier admission. Pinning itself does not prove topology completeness.
    pub fn with_governance_fence_verifier(
        mut self,
        verifier: Arc<astral_db::unified_governance_fence::GovernanceFenceVerifier>,
    ) -> Result<Self, UnifiedBootstrapAuthorityError> {
        if verifier.database_fingerprint() != &self.database.fingerprint() {
            return Err(UnifiedBootstrapAuthorityError::Configuration);
        }
        self.governance_fence_verifier = Some(verifier);
        Ok(self)
    }

    /// Add a deny-only identity consistency check to supported snapshot
    /// attestations. This partial mirror is not the policy authority and does
    /// not replace either database read or the other request/commit checks.
    pub fn with_candidate_content_mirror(
        mut self,
        mirror: Arc<astral_db::unified_content_mirror::ContentMirror>,
    ) -> Result<Self, UnifiedBootstrapAuthorityError> {
        if self.local_request_fence.is_none() || self.governance_fence_verifier.is_none() {
            return Err(UnifiedBootstrapAuthorityError::Configuration);
        }
        self.candidate_content_mirror = Some(mirror);
        self.snapshot_guard_domain = Some(policy_engine::UnifiedSnapshotGuardDomain::new());
        Ok(self)
    }

    pub(crate) fn candidate_content_mirror(
        &self,
    ) -> Option<&Arc<astral_db::unified_content_mirror::ContentMirror>> {
        self.candidate_content_mirror.as_ref()
    }

    pub(crate) fn candidate_mirror_matches(
        &self,
        content: &astral_db::unified_content_mirror::ContentMatchObservation,
    ) -> bool {
        self.candidate_content_mirror
            .as_ref()
            .is_some_and(|mirror| content.is_current(mirror))
    }

    /// Construct the only engine that trusts this configured signer.
    pub fn policy_engine(&self) -> Result<PolicyEngine, UnifiedBootstrapAuthorityError> {
        let engine =
            PolicyEngine::new_with_unified_authority(self.signer.verifying_key().to_bytes())
                .map_err(|_| UnifiedBootstrapAuthorityError::Configuration)?;
        let engine = match &self.local_request_fence {
            Some(fence) => engine.with_unified_local_fence(Arc::clone(fence)),
            None => engine,
        };
        Ok(match &self.snapshot_guard_domain {
            Some(domain) => engine.with_unified_snapshot_guard_domain(domain.clone()),
            None => engine,
        })
    }

    /// Verify the actual request with the pinned Gateway key. The resulting
    /// target is the authenticated user's own identity, never a client ID.
    pub fn bind<'a>(
        &'a self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<UnifiedBootstrapSelfRequest<'a>, UnifiedBootstrapAuthorityError> {
        if actual.audience != self.route.audience
            || actual.method != "GET"
            || actual.path_and_query != self.route.path
            || !actual.body.is_empty()
            || actual.operation_id.is_some()
        {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        let gateway = verify_unified_gateway_headers_local(
            &self.gateway_secret,
            headers,
            actual,
            self.max_gateway_skew_ms,
            1,
        )
        .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        let identity = gateway.context().identity;
        let bound = prepare_unified_authorization_request(
            &gateway,
            &self.route.resource,
            &self.route.action,
            UnifiedTargetCandidate::Object {
                object_key: identity.user_id.as_bytes().to_vec(),
                owner: identity.user_id,
                tenant: identity.tenant_id,
                relation: TenantRelation::Unknown,
                revision: NonZeroU64::MIN,
                valid_until: None,
            },
        )
        .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        Ok(UnifiedBootstrapSelfRequest {
            authority: self,
            bound,
        })
    }
}

/// Request-bound repository. The engine calls it independently for each fresh
/// observation and verifies a challenge-specific signature each time.
pub struct UnifiedBootstrapSelfRequest<'a> {
    authority: &'a UnifiedBootstrapSelfAuthority,
    bound: BoundUnifiedRequest,
}

impl UnifiedBootstrapSelfRequest<'_> {
    fn transport_is_current(&self) -> bool {
        self.bound
            .gateway()
            .local_transport_deadline()
            .is_some_and(|deadline| Instant::now() < deadline)
    }

    pub fn identity(&self) -> CandidateIdentity {
        self.bound.identity()
    }

    pub fn policy_request(
        &self,
        audit_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<UnifiedPolicyRequest, UnifiedPolicyRequestError> {
        if !self.transport_is_current() {
            return Err(UnifiedPolicyRequestError);
        }
        self.bound.policy_request(audit_id, timeout)
    }

    async fn anchors(
        &self,
    ) -> Result<Vec<PublicationBootstrapAnchor>, UnifiedPolicyRepositoryError> {
        self.authority.anchors_for(&self.bound).await
    }
}

impl UnifiedBootstrapSelfAuthority {
    async fn anchors_for(
        &self,
        bound: &BoundUnifiedRequest,
    ) -> Result<Vec<PublicationBootstrapAnchor>, UnifiedPolicyRepositoryError> {
        let authority = self;
        let identity = bound.identity();
        let card_scope = PublicationScope {
            tenant_id: identity.tenant_id,
            aggregate_id: identity.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        };
        let mut result = vec![authority
            .resolve_card_anchor(card_scope)
            .await
            .map_err(|_| UnifiedPolicyRepositoryError)?];
        // Discovery selects scope identities only. A deployment pin or signed
        // dynamic genesis is verified before the independently checked snapshot.
        let rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT DISTINCT LEFT(b.rule_set_id,17) FROM unified_auth_card_rule_set_binding b \
             JOIN unified_auth_user_card c ON c.user_card_id=b.user_card_id \
             WHERE b.user_card_id=? AND c.user_id=? AND c.tenant_id=? AND b.removed_at IS NULL \
             ORDER BY 1 LIMIT ?",
        )
        .bind(identity.user_card_id.as_bytes().as_slice())
        .bind(identity.user_id.as_bytes().as_slice())
        .bind(identity.tenant_id.as_bytes().as_slice())
        .bind(authority.limits.max_scopes as u64)
        .fetch_all(&authority.pool)
        .await
        .map_err(|_| UnifiedPolicyRepositoryError)?;
        if rows.len() >= authority.limits.max_scopes {
            return Err(UnifiedPolicyRepositoryError);
        }
        let mut ids = BTreeSet::new();
        for bytes in rows {
            let id: [u8; 16] = bytes.try_into().map_err(|_| UnifiedPolicyRepositoryError)?;
            if id == [0; 16] || !ids.insert(AuthorizationId::from_bytes(id)) {
                return Err(UnifiedPolicyRepositoryError);
            }
        }
        for rule_set in ids {
            let scope = PublicationScope {
                tenant_id: identity.tenant_id,
                aggregate_id: rule_set,
                kind: PublicationScopeKind::SharedRuleSet,
            };
            result.push(
                authority
                    .resolve_rule_set_anchor(scope)
                    .await
                    .map_err(|_| UnifiedPolicyRepositoryError)?,
            );
        }
        Ok(result)
    }

    fn attest_snapshot(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
        anchors: &[PublicationBootstrapAnchor],
        snapshot: &UnifiedSnapshotCandidate,
        fresh_target_observation: Option<(i64, u64, u64)>,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let authority = self;
        let mirror_observation = if let Some(mirror) = &authority.candidate_content_mirror {
            let remaining = request
                .timeout()
                .checked_sub(nonce.elapsed())
                .filter(|remaining| !remaining.is_zero())
                .ok_or(UnifiedPolicyRepositoryError)?;
            let deadline = std::time::Instant::now()
                .checked_add(remaining)
                .ok_or(UnifiedPolicyRepositoryError)?;
            Some((
                mirror,
                mirror
                    .observe_policy_scope(mirror.observe(), snapshot, request, deadline)
                    .map_err(|_| UnifiedPolicyRepositoryError)?,
            ))
        } else {
            None
        };
        let registry = snapshot
            .source()
            .registry
            .as_ref()
            .ok_or(UnifiedPolicyRepositoryError)?;
        let verifier = authority
            .governance_admission_verifier()
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        if registry.generation() != authority.registry_generation
            || registry.content_hash() != &authority.registry_hash
            || anchors
                .iter()
                .any(|anchor| anchor.created_at() > snapshot.observed_at())
            || snapshot
                .publications()
                .iter()
                .any(|chain| chain.verify_governance_admissions(&verifier).is_err())
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let database_ms = snapshot
            .observed_at()
            .checked_mul(1_000)
            .ok_or(UnifiedPolicyRepositoryError)?;
        let issued_at = bound.gateway().context().issued_at_ms;
        if database_ms.abs_diff(issued_at) > authority.max_gateway_skew_ms.saturating_add(999) {
            return Err(UnifiedPolicyRepositoryError);
        }
        let mut evidence =
            snapshot.unverified_policy_evidence(bound, request, authority.authority_digest)?;
        if let Some((valid_until, started_offset_ms, valid_for_ms)) = fresh_target_observation {
            let source_clock_offset_ms = nonce
                .offset_at(
                    snapshot
                        .database_time_read_started()
                        .ok_or(UnifiedPolicyRepositoryError)?,
                )
                .and_then(|offset| u64::try_from(offset.as_millis()).ok())
                .ok_or(UnifiedPolicyRepositoryError)?;
            evidence = evidence.with_source_clock_offset_ms(source_clock_offset_ms)?;
            evidence = evidence.with_fresh_target_observation(
                valid_until,
                started_offset_ms,
                valid_for_ms,
            )?;
        }
        let message = unified_authority_attestation_message(request, &evidence, nonce)?;
        let mut evidence = evidence.with_authority_proof(UnifiedAuthorityProof::from_signature(
            authority.signer.sign(&message).to_bytes(),
        ));
        if let Some((mirror, observation)) = mirror_observation {
            let domain = authority
                .snapshot_guard_domain
                .as_ref()
                .ok_or(UnifiedPolicyRepositoryError)?;
            let guard = astral_db::unified_content_mirror::ScopedPolicyGuard::new(
                Arc::clone(mirror),
                observation,
            )
            .map_err(|_| UnifiedPolicyRepositoryError)?;
            evidence = evidence.with_local_snapshot_guard(domain, Arc::new(guard));
        } else if authority.snapshot_guard_domain.is_some() {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(evidence)
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for UnifiedBootstrapSelfRequest<'_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        if !self.transport_is_current() {
            return Err(UnifiedPolicyRepositoryError);
        }
        let authority = self.authority;
        let anchors = tokio::time::timeout(authority.limits.timeout, self.anchors())
            .await
            .map_err(|_| UnifiedPolicyRepositoryError)??;
        let snapshot = capture_bound_unified_snapshot_at_database_time(
            &authority.pool,
            &authority.database,
            &self.bound,
            &anchors,
            authority.limits,
        )
        .await
        .map_err(|_| UnifiedPolicyRepositoryError)?;
        if !self.transport_is_current() {
            return Err(UnifiedPolicyRepositoryError);
        }
        let evidence =
            authority.attest_snapshot(&self.bound, request, nonce, &anchors, &snapshot, None)?;
        if !self.transport_is_current() {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        if !self.transport_is_current() {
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
        if !self.transport_is_current() {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(receipt)
    }
}
