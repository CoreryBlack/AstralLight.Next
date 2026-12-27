//! Formal unified-model decision flow over injected authoritative owners.
//!
//! A deployment-owned authority must authenticate the exact observation. The
//! database, Gateway and target owners must establish every stated fact before
//! signing; source rows, cache hits and message delivery do not prove coverage.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    valid_resource_action_identifiers, validate_card_references, AuthorizationId,
    BindingConfirmationRecord, BindingRecord, CandidateIdentity, IdentityCardRecord,
    IntegrityCheckedRuleSetVersion, LifecycleState, OwnerScope, PublicationBoundary,
    PublicationScopeKind, RegistrySnapshot, RuleSetChangeConfirmationRecord, RuleSetRecord,
    RuleSetVersionMetadata, RuleVersionRead, TenantRecord, TenantScope, UserCardRecord, UserRecord,
};
use sha2::{Digest, Sha256};

use crate::unified_request_fence::{
    LocalFenceLease, LocalFenceObservation, LocalFenceScope, LocalRequestFence,
};
use crate::unified_rules::{
    compare_candidate_dependencies, CandidateDependencySnapshot, CandidateFreshness,
    CandidateOutcome, CandidateTarget, TargetDependency,
};

use super::{
    dispatch::{sealed, PolicyInput},
    PolicyEngine,
};

mod compound;
pub use compound::{
    UnifiedGroupEvidence, UnifiedGroupRecheck, UnifiedGroupRepository, UnifiedMutationPlan,
};
mod required_actions;
pub(crate) use required_actions::{GroupFailure, RequiredActions};
mod decision_proof;
mod request_scope;
pub use request_scope::with_unified_request_scope;
pub(crate) use request_scope::{observe_root_time, with_root_context};
mod fact_commitment;
mod locked_read;

mod rule_index;
pub use rule_index::{UnifiedRuleIndex, UnifiedRuleReadPlan, VerifiedRuleConsumer};

use locked_read::ReadAllow;
pub use locked_read::{UnifiedLockedRead, UnifiedLockedReadProbe};

use decision_proof::DecisionProof;

// Capture timestamps and expiry checks must share the same monotonic clock.
// Only unit tests can advance it alongside Tokio's request timeout.
#[inline]
fn observation_now() -> Instant {
    #[cfg(not(test))]
    {
        Instant::now()
    }
    #[cfg(test)]
    {
        tokio::time::Instant::now().into_std()
    }
}

#[inline]
fn observation_elapsed(start: Instant) -> Duration {
    #[cfg(not(test))]
    {
        start.elapsed()
    }
    #[cfg(test)]
    {
        observation_now().saturating_duration_since(start)
    }
}

const MAX_BINDINGS: usize = 64;
/// Per-node ceiling from handler dispatch through the last response frame.
pub const UNIFIED_REQUEST_LIMIT: Duration = Duration::from_secs(30);
use UNIFIED_REQUEST_LIMIT as MAX_TIMEOUT;
/// Upper bound for a separately refreshed target-owner observation.
pub const MAX_UNIFIED_FRESH_TARGET_OBSERVATION_MS: u64 = 5_000;

/// One verified transport-bound request. The repository must independently
/// authenticate its sender, session, resource owner, target and trusted time.
#[derive(Clone)]
pub struct UnifiedPolicyRequest {
    rule_read: UnifiedRuleReadPlan,
    additional_read_scope: Option<LocalFenceScope>,
    exclusions: Vec<(String, String)>,
    identity: CandidateIdentity,
    resource: String,
    action: String,
    kind: UnifiedRequestKind,
    target: CandidateTarget,
    target_dependency: TargetDependency,
    target_valid_until: Option<i64>,
    require_fresh_target_observation: bool,
    request_digest: [u8; 32],
    audit_id: AuthorizationId,
    timeout: Duration,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid unified policy request")]
pub struct UnifiedPolicyRequestError;

pub struct UnifiedPolicyRequestInput {
    pub identity: CandidateIdentity,
    pub resource: String,
    pub action: String,
    pub kind: UnifiedRequestKind,
    pub target: CandidateTarget,
    pub target_dependency: TargetDependency,
    pub target_valid_until: Option<i64>,
    pub require_fresh_target_observation: bool,
    pub request_digest: [u8; 32],
    pub audit_id: AuthorizationId,
    pub timeout: Duration,
}

impl UnifiedPolicyRequest {
    pub fn new(input: UnifiedPolicyRequestInput) -> Result<Self, UnifiedPolicyRequestError> {
        let UnifiedPolicyRequestInput {
            identity,
            resource,
            action,
            kind,
            target,
            target_dependency,
            target_valid_until,
            require_fresh_target_observation,
            request_digest,
            audit_id,
            timeout,
        } = input;
        if [
            identity.user_id,
            identity.identity_card_id,
            identity.user_card_id,
            identity.tenant_id,
            audit_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || !valid_resource_action_identifiers(&resource, &action)
            || request_digest == [0; 32]
            || timeout.is_zero()
            || timeout > MAX_TIMEOUT
            || target_valid_until.is_some_and(|time| time <= 0)
            || (require_fresh_target_observation
                && (target_valid_until.is_none()
                    || target_dependency == TargetDependency::TypeOnly))
            || !matches!(
                (&target, &target_dependency),
                (CandidateTarget::TypeOnly, TargetDependency::TypeOnly)
                    | (
                        CandidateTarget::Object { .. },
                        TargetDependency::Object { .. }
                    )
                    | (
                        CandidateTarget::TenantObject { .. },
                        TargetDependency::Object { .. }
                    )
            )
        {
            return Err(UnifiedPolicyRequestError);
        }
        Ok(Self {
            rule_read: RuleVersionRead::Full.into(),
            additional_read_scope: None,
            exclusions: Vec::new(),
            identity,
            resource,
            action,
            kind,
            target,
            target_dependency,
            target_valid_until,
            require_fresh_target_observation,
            request_digest,
            audit_id,
            timeout,
        })
    }

    /// Attach deny-only separation constraints from a locked policy owner.
    /// The caller retains those locks through the business commit.
    pub fn with_exclusions(
        mut self,
        pairs: Vec<(String, String)>,
    ) -> Result<Self, UnifiedPolicyRequestError> {
        if !self.exclusions.is_empty()
            || pairs.len() > 64
            || pairs.iter().any(|(r, a)| {
                !valid_resource_action_identifiers(r, a)
                    || (r == &self.resource && a == &self.action)
            })
        {
            return Err(UnifiedPolicyRequestError);
        }
        self.exclusions = pairs;
        self.exclusions.sort_unstable();
        self.exclusions.dedup();
        Ok(self)
    }

    fn bind_exclusions(&self, hash: &mut Sha256) {
        if !self.exclusions.is_empty() {
            hash.update(b"astrallight/unified-authorization/separation/1\0");
            hash.update((self.exclusions.len() as u64).to_be_bytes());
            for (resource, action) in &self.exclusions {
                for field in [resource, action] {
                    hash.update((field.len() as u64).to_be_bytes());
                    hash.update(field.as_bytes());
                }
            }
        }
    }

    /// Add the independently verified target to the response fence even when
    /// the actor has no binding to that set. This can only constrain a read.
    pub fn with_rule_set_read_fence(
        mut self,
        set: AuthorizationId,
    ) -> Result<Self, UnifiedPolicyRequestError> {
        if self.kind != UnifiedRequestKind::Read
            || self.resource != "rule_set"
            || self.action != "read"
            || self.additional_read_scope.is_some()
            || set.as_bytes() == &[0; 16]
            || !matches!(self.target, CandidateTarget::TenantObject {tenant:Some(tenant),..} if tenant==self.identity.tenant_id)
        {
            return Err(UnifiedPolicyRequestError);
        }
        self.additional_read_scope = Some(LocalFenceScope::RuleSet {
            tenant: self.identity.tenant_id,
            rule_set: set,
        });
        Ok(self)
    }

    /// Bind the exact application chosen by the verified SDK admission.
    pub fn with_sdk_fence(mut self, app: &str) -> Result<Self, UnifiedPolicyRequestError> {
        if app.is_empty()
            || self.additional_read_scope.is_some()
            || !self.requires_fresh_target_observation()
        {
            return Err(UnifiedPolicyRequestError);
        }
        self.additional_read_scope = Some(LocalFenceScope::SdkApplication {
            app: Sha256::digest(app.as_bytes()).into(),
        });
        Ok(self)
    }

    /// Protect the target card even if it differs from the actor's card.
    pub fn with_card_read_fence(
        mut self,
        card: AuthorizationId,
    ) -> Result<Self, UnifiedPolicyRequestError> {
        if self.kind != UnifiedRequestKind::Read
            || self.resource != "user_card"
            || self.action != "read"
            || self.additional_read_scope.is_some()
            || card.as_bytes() == &[0; 16]
            || !matches!(self.target,CandidateTarget::Object{tenant:Some(tenant),..} if tenant==self.identity.tenant_id)
        {
            return Err(UnifiedPolicyRequestError);
        }
        self.additional_read_scope = Some(LocalFenceScope::Card {
            tenant: self.identity.tenant_id,
            card,
        });
        Ok(self)
    }

    /// Advisory read plan for a trusted snapshot owner, never a client field.
    pub fn rule_read_plan(&self) -> UnifiedRuleReadPlan {
        self.rule_read.clone()
    }

    /// Base mode for repositories without per-set column selection.
    pub fn rule_version_read(&self) -> RuleVersionRead {
        self.rule_read.mode
    }

    pub fn identity(&self) -> CandidateIdentity {
        self.identity
    }
    pub fn resource(&self) -> &str {
        &self.resource
    }
    pub fn action(&self) -> &str {
        &self.action
    }
    pub fn kind(&self) -> UnifiedRequestKind {
        self.kind
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub fn audit_id(&self) -> AuthorizationId {
        self.audit_id
    }
    /// Total request evaluation budget, not a freshness or authority proof.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
    pub fn target_dependency(&self) -> &TargetDependency {
        &self.target_dependency
    }
    pub fn target(&self) -> CandidateTarget {
        self.target
    }
    pub fn target_valid_until(&self) -> Option<i64> {
        self.target_valid_until
    }
    pub fn requires_fresh_target_observation(&self) -> bool {
        self.require_fresh_target_observation
    }
}

/// Only a mutation probe may produce a candidate for the transaction owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiedRequestKind {
    Read,
    Mutation,
}

/// Proof over one exact observation and engine-generated challenge.
/// Repositories can only supply signatures for the deployment's pinned key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedAuthorityProof([u8; 64]);

impl UnifiedAuthorityProof {
    pub fn from_signature(signature: [u8; 64]) -> Self {
        Self(signature)
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid unified authority verification key")]
pub struct UnifiedAuthorityKeyError;

/// Process-local issuing capability paired with exactly one engine. The
/// composition root must retain it with the trusted immutable replica owner.
pub struct LocalReplicaIssuer {
    identity: Arc<()>,
}

impl LocalReplicaIssuer {
    pub(super) fn new(identity: Arc<()>) -> Self {
        Self { identity }
    }

    /// Seal facts obtained from the installed replica for this engine's
    /// challenge. The issuer must never be given to a general repository.
    pub fn bind(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
        evidence: UnifiedPolicyEvidence,
    ) -> Result<LocalReplicaEvidence, UnifiedPolicyRepositoryError> {
        if request.kind != UnifiedRequestKind::Read
            || evidence.capture_started_at < nonce.started_at
            || !evidence
                .replica_registration
                .as_ref()
                .is_some_and(|registration| registration.request_digest == request.request_digest)
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(LocalReplicaEvidence {
            issuer: Arc::clone(&self.identity),
            nonce,
            request_digest: request.request_digest,
            evidence,
        })
    }
}

/// A challenge-bound local observation. Only the paired issuer can create
/// this value. It cannot be serialized or substituted between engines.
pub struct LocalReplicaEvidence {
    issuer: Arc<()>,
    nonce: UnifiedCaptureNonce,
    request_digest: [u8; 32],
    evidence: UnifiedPolicyEvidence,
}

/// A fresh engine-generated challenge for one specific repository read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedCaptureNonce {
    bytes: [u8; 16],
    started_at: Instant,
}

impl UnifiedCaptureNonce {
    /// Construct a challenge for an explicit repository observation. The
    /// engine generates a fresh independent challenge for every real read.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, UnifiedPolicyRepositoryError> {
        if bytes == [0; 16] {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(Self {
            bytes,
            started_at: observation_now(),
        })
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    /// Monotonic elapsed time since the engine initiated this capture.
    pub fn elapsed(&self) -> Duration {
        observation_elapsed(self.started_at)
    }

    /// Offset of an actual local observation start from this capture's engine
    /// challenge. The authority must bind the resulting value to its proof.
    pub fn offset_at(&self, instant: Instant) -> Option<Duration> {
        (instant <= observation_now())
            .then(|| instant.checked_duration_since(self.started_at))
            .flatten()
    }
}

/// Source rows and a repository assertion cannot manufacture a proof. A
/// trusted signer must first validate the deployed owners and actual snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnifiedEvidenceCoverage {
    Unknown,
    /// The engine must check the origin, pinned key and current challenge.
    Attested(UnifiedAuthorityProof),
}

#[derive(Clone)]
pub struct UnifiedLoadedBinding {
    pub binding: BindingRecord,
    pub rule_set: Option<RuleSetRecord>,
    pub version_rule_set_id: Option<AuthorizationId>,
    pub version: Option<IntegrityCheckedRuleSetVersion>,
    pub metadata: Option<RuleSetVersionMetadata>,
    pub binding_confirmations: Option<Vec<BindingConfirmationRecord>>,
    pub change_confirmations: Option<Vec<RuleSetChangeConfirmationRecord>>,
}

#[derive(Clone)]
pub enum UnifiedLoadedRow {
    Unavailable,
    Loaded(Box<UnifiedLoadedBinding>),
}

/// Facts from one bounded authority observation. The repository must verify
/// that the supplied rows, dependency digest and publication heads describe
/// the same complete committed snapshot; this struct does not prove that.
#[derive(Clone)]
pub struct UnifiedPolicyEvidence {
    user: UserRecord,
    identity_card: IdentityCardRecord,
    user_card: UserCardRecord,
    tenant: TenantRecord,
    registry: RegistrySnapshot,
    bindings: Vec<UnifiedLoadedRow>,
    dependencies: CandidateDependencySnapshot,
    publication_heads: Vec<PublicationBoundary>,
    authority_digest: [u8; 32],
    coverage: UnifiedEvidenceCoverage,
    observed_at: i64,
    target_observation: Option<FreshTargetObservation>,
    source_clock_offset_ms: Option<u64>,
    /// Monotonic time recorded before the owner starts this actual read.
    capture_started_at: Instant,
    // Process-local registration for a verified replica image. Never included
    // in the signed wire evidence or accepted as a substitute for its proof.
    replica_registration: Option<ReplicaReadRegistration>,
}

#[derive(Clone)]
struct ReplicaReadRegistration {
    fence: Arc<DecisionLocalFence>,
    // Session and publication heads are immutable private evidence fields.
    // Pin both request inputs to read_scopes independently of the digest.
    identity: CandidateIdentity,
    additional_read_scope: Option<LocalFenceScope>,
    request_digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct FreshTargetObservation {
    valid_until: i64,
    started_offset_ms: u64,
    valid_for_ms: u64,
}

/// Raw candidate observations. Constructing this input cannot establish any
/// authority; the pinned authority must validate and sign each actual read.
pub struct UnifiedPolicyEvidenceInput {
    pub user: UserRecord,
    pub identity_card: IdentityCardRecord,
    pub user_card: UserCardRecord,
    pub tenant: TenantRecord,
    pub registry: RegistrySnapshot,
    pub bindings: Vec<UnifiedLoadedRow>,
    pub dependencies: CandidateDependencySnapshot,
    pub publication_heads: Vec<PublicationBoundary>,
    pub authority_digest: [u8; 32],
    pub observed_at: i64,
    pub capture_started_at: Instant,
}

impl UnifiedPolicyEvidence {
    /// All caller-supplied evidence is immutable and begins with unknown coverage.
    pub fn unverified(input: UnifiedPolicyEvidenceInput) -> Self {
        Self {
            user: input.user,
            identity_card: input.identity_card,
            user_card: input.user_card,
            tenant: input.tenant,
            registry: input.registry,
            bindings: input.bindings,
            dependencies: input.dependencies,
            publication_heads: input.publication_heads,
            authority_digest: input.authority_digest,
            coverage: UnifiedEvidenceCoverage::Unknown,
            observed_at: input.observed_at,
            target_observation: None,
            source_clock_offset_ms: None,
            capture_started_at: input.capture_started_at,
            replica_registration: None,
        }
    }

    /// Register the exact read scopes against the installation checkpoints.
    /// The registration is established before checking both checkpoints and
    /// remains live through response delivery. The engine still verifies the
    /// signed observation and its request challenge.
    pub fn with_replica_registration(
        mut self,
        request: &UnifiedPolicyRequest,
        fence: &Arc<LocalRequestFence>,
        root: &crate::unified_request_fence::MemoryCheckpoint,
        session: &crate::unified_request_fence::MemoryStamp,
    ) -> Result<Self, UnifiedPolicyRepositoryError> {
        if self.replica_registration.is_some() {
            return Err(UnifiedPolicyRepositoryError);
        }
        let scopes = read_scopes(request, &self);
        let observation = fence
            .observe_pending(&scopes)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        let (identity, policy) = scopes.split_at(SESSION_SCOPE_COUNT);
        let identity = fence
            .observe_memory(session, identity)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        let policy = fence
            .observe_since_pending(root, policy)
            .ok_or(UnifiedPolicyRepositoryError)?;
        // A change between the initial registration and either checkpoint
        // check must invalidate the registration before it can be used.
        fence
            .recheck(&identity)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        fence
            .recheck(&policy)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        fence
            .recheck(&observation)
            .map_err(|_| UnifiedPolicyRepositoryError)?;
        self.replica_registration = Some(ReplicaReadRegistration {
            fence: Arc::new(DecisionLocalFence {
                owner: Arc::clone(fence),
                observation,
                owned_lease: None,
            }),
            identity: request.identity,
            additional_read_scope: request.additional_read_scope,
            request_digest: request.request_digest,
        });
        Ok(self)
    }

    pub fn coverage(&self) -> &UnifiedEvidenceCoverage {
        &self.coverage
    }

    pub fn tenant_path_hash(&self) -> Option<[u8; 32]> {
        self.dependencies.input().tenant_path_hash
    }
    pub fn same_actor_view(&self, other: &Self) -> bool {
        self.dependencies.same_actor_view(&other.dependencies)
            && self.publication_heads == other.publication_heads
    }
    /// Database time associated with the captured source snapshot.
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    /// Add one freshly verified owner observation before the authority signs
    /// the engine challenge. The start offset is measured from the engine's
    /// capture nonce before contacting the owner; validity cannot exceed the
    /// protocol's short proof window.
    pub fn with_fresh_target_observation(
        mut self,
        valid_until: i64,
        started_offset_ms: u64,
        valid_for_ms: u64,
    ) -> Result<Self, UnifiedPolicyRepositoryError> {
        if valid_until <= self.observed_at
            || started_offset_ms > MAX_TIMEOUT.as_millis() as u64
            || valid_for_ms == 0
            || valid_for_ms > MAX_UNIFIED_FRESH_TARGET_OBSERVATION_MS
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        self.target_observation = Some(FreshTargetObservation {
            valid_until,
            started_offset_ms,
            valid_for_ms,
        });
        // The changed observation must be signed again for this challenge.
        self.coverage = UnifiedEvidenceCoverage::Unknown;
        Ok(self)
    }

    /// Bind the start of the database clock read to this engine challenge.
    /// The value is only evidence after the authority signs the full proof;
    /// the engine also rejects a future or unbounded offset.
    pub fn with_source_clock_offset_ms(
        mut self,
        offset_ms: u64,
    ) -> Result<Self, UnifiedPolicyRepositoryError> {
        if offset_ms > MAX_TIMEOUT.as_millis() as u64 {
            return Err(UnifiedPolicyRepositoryError);
        }
        self.source_clock_offset_ms = Some(offset_ms);
        self.coverage = UnifiedEvidenceCoverage::Unknown;
        Ok(self)
    }

    /// Attach a signature for verification by the engine's pinned public key.
    /// Attaching bytes is not itself verification or authorization.
    pub fn with_authority_proof(mut self, proof: UnifiedAuthorityProof) -> Self {
        self.coverage = UnifiedEvidenceCoverage::Attested(proof);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UnifiedDenyReason {
    MatchingDeny,
    NoMatchingAllow,
    ScopeDenied,
}

/// Retain this exact intent for reconciliation whenever audit outcome is unknown.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedDenyAuditIntent {
    pub audit_id: AuthorizationId,
    pub actor: CandidateIdentity,
    pub session_id: AuthorizationId,
    pub resource: String,
    pub action: String,
    pub reason: UnifiedDenyReason,
    pub request_digest: [u8; 32],
    pub evidence_digest: [u8; 32],
    pub decided_at: i64,
}

/// Returned only after the trusted audit owner proves the exact durable write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedDenyAuditReceipt {
    pub audit_id: AuthorizationId,
    pub request_digest: [u8; 32],
    pub evidence_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiedPendingReason {
    Incomplete,
    Changed,
    Unavailable,
    AuditUnknown,
    CommitGuardUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedDecisionValidity {
    phase: Option<request_scope::PhaseGuard>,
    valid_until: i64,
    deadline: Instant,
    page: Option<Arc<DecisionLocalFence>>,
    local_fence: Option<Arc<DecisionLocalFence>>,
}

/// Owns the registered read while an already-admitted response is emitted.
/// A conflicting writer must drain the registration before completing.
pub struct UnifiedDeliveryPermit {
    validity: UnifiedDecisionValidity,
    _registrations: Vec<crate::unified_request_fence::LocalDeliveryRegistration>,
}

impl UnifiedDeliveryPermit {
    pub fn terminal_gate(&self) -> Option<Arc<crate::unified_request_fence::TerminalGate>> {
        self.validity
            .local_fence
            .as_ref()
            .map(|f| f.owner.terminal_gate())
    }
    /// Time left under the original request and service lease.
    pub fn remaining(&self) -> Option<Duration> {
        let deadline = self
            .validity
            .local_fence
            .as_ref()
            .map_or(self.validity.deadline, |f| {
                f.cap_deadline(self.validity.deadline)
            });
        deadline
            .checked_duration_since(observation_now())
            .filter(|d| !d.is_zero())
    }

    /// Check every observed scope during application and transport emission.
    pub fn can_finish_response(&self) -> bool {
        self.validity.can_finish_admitted_response() && self.remaining().is_some()
    }
}

#[derive(Clone)]
struct DecisionLocalFence {
    owner: Arc<LocalRequestFence>,
    observation: LocalFenceObservation,
    owned_lease: Option<Arc<LocalFenceLease>>,
}

impl std::fmt::Debug for DecisionLocalFence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DecisionLocalFence")
            .finish_non_exhaustive()
    }
}

impl PartialEq for DecisionLocalFence {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner)
            && self.observation == other.observation
            && match (&self.owned_lease, &other.owned_lease) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
    }
}
impl Eq for DecisionLocalFence {}

impl DecisionLocalFence {
    fn unchanged(&self) -> bool {
        match self.owner.recheck(&self.observation) {
            Ok(()) => true,
            Err(error) => {
                tracing::debug!(?error, "unified policy request fence observation changed");
                false
            }
        }
    }

    fn can_finish_response(&self) -> bool {
        self.owner.can_finish_response(&self.observation)
    }

    fn cap_deadline(&self, deadline: Instant) -> Instant {
        self.observation
            .service_deadline()
            .map_or(deadline, |lease| deadline.min(lease))
    }
}

impl UnifiedDecisionValidity {
    /// Transfer the existing registration into a delivery permit. The
    /// registration precedes this check, so a racing writer either blocks the
    /// check or must drain the permit before completing.
    pub fn acquire_delivery_permit(self) -> Option<UnifiedDeliveryPermit> {
        let fence = self.local_fence.as_ref()?;
        let mut registrations = vec![fence.owner.admit_delivery(&fence.observation).ok()?];
        if let Some(page) = &self.page {
            if !Arc::ptr_eq(&fence.owner, &page.owner) {
                return None;
            }
            registrations.push(page.owner.admit_delivery(&page.observation).ok()?);
        }
        self.remaining()?;
        Some(UnifiedDeliveryPermit {
            validity: self,
            _registrations: registrations,
        })
    }

    /// Add a protected view of a disputed predecessor. This cannot make an
    /// actor eligible or replace any part of its original policy decision.
    pub fn protect_rule_set_review(
        &mut self,
        generation: &crate::unified_request_fence::GenerationOwner,
        rule_set: AuthorizationId,
        expected: &[(AuthorizationId, [u8; 32])],
    ) -> Option<()> {
        let actor = self.local_fence.as_ref()?;
        if self.page.is_some() || !Arc::ptr_eq(&actor.owner, generation.fence()) {
            return None;
        }
        let observation = generation.review_target(rule_set, expected).ok()?;
        let guard = Arc::new(DecisionLocalFence {
            owner: actor.owner.clone(),
            observation,
            owned_lease: None,
        });
        self.deadline = guard.cap_deadline(self.deadline);
        self.page = Some(guard);
        self.remaining().map(|_| ())
    }

    /// Extend the original actor registration through page serialization.
    pub fn protect_page(
        &mut self,
        root: &crate::unified_request_fence::MemoryCheckpoint,
        tenant: AuthorizationId,
        ids: &[AuthorizationId],
    ) -> Option<()> {
        if self.page.is_some() || ids.len() > 8 {
            return None;
        }
        let owner = self.local_fence.as_ref()?.owner.clone();
        let mut scopes = vec![
            LocalFenceScope::Tenant { tenant },
            LocalFenceScope::RuleSetDirectory { tenant },
        ];
        scopes.extend(ids.iter().map(|rule_set| LocalFenceScope::RuleSet {
            tenant,
            rule_set: *rule_set,
        }));
        let observation = owner.observe_since_pending(root, &scopes)?;
        let page = Arc::new(DecisionLocalFence {
            owner,
            observation,
            owned_lease: None,
        });
        self.deadline = page.cap_deadline(self.deadline);
        self.page = Some(page);
        self.remaining().map(|_| ())
    }

    pub fn limit_to_trusted_time(&mut self, deadline: Instant) {
        self.deadline = self.deadline.min(deadline);
    }

    /// Revalidate the additional memory qualification at response emission.
    /// Durable reads retain their existing registration and deadline contract.
    pub fn memory_read_current(&self) -> bool {
        self.phase.as_ref().is_none_or(|phase| phase.current())
    }

    /// Fenced decisions require a revocable delivery registration.
    pub fn can_finish_response(&self) -> bool {
        self.local_fence.is_none() && self.can_finish_admitted_response()
    }

    fn can_finish_admitted_response(&self) -> bool {
        self.memory_read_current()
            && self
                .page
                .as_ref()
                .is_none_or(|page| page.can_finish_response())
            && self
                .local_fence
                .as_ref()
                .is_none_or(|f| f.can_finish_response())
    }

    /// Whether this decision owns a request-lifetime local fence registration.
    pub fn has_local_request_fence(&self) -> bool {
        self.local_fence.is_some()
    }

    /// Exclusive trusted-time boundary in Unix seconds, before truncation guard.
    pub fn valid_until(&self) -> i64 {
        self.valid_until
    }

    /// Conservative remaining time in this process. It does not prove a future
    /// revocation or serve as a business commit permit.
    pub fn remaining(&self) -> Option<Duration> {
        if !self.memory_read_current() || self.page.as_ref().is_some_and(|p| !p.unchanged()) {
            return None;
        }
        if self
            .local_fence
            .as_ref()
            .is_some_and(|fence| !fence.unchanged())
        {
            return None;
        }
        self.local_fence
            .as_ref()
            .map_or(self.deadline, |fence| fence.cap_deadline(self.deadline))
            .checked_duration_since(observation_now())
            .filter(|remaining| !remaining.is_zero())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnifiedPolicyDecision {
    Allow {
        owner_scope: OwnerScope,
        tenant_scope: TenantScope,
        validity: UnifiedDecisionValidity,
    },
    Deny {
        reason: UnifiedDenyReason,
        audit_id: AuthorizationId,
        validity: UnifiedDecisionValidity,
    },
    /// Authenticated evidence already established a denial. Never release
    /// a signed denial or a 403 until both its audit and delivery are proved.
    WithheldDeny {
        cause: UnifiedPendingReason,
        intent: Box<UnifiedDenyAuditIntent>,
    },
    Pending {
        reason: UnifiedPendingReason,
    },
}
impl UnifiedPolicyDecision {
    pub fn is_denial(&self) -> bool {
        matches!(self, Self::Deny { .. } | Self::WithheldDeny { .. })
    }
}

/// A mutation precheck is only an input to a later same-transaction commit
/// guard. It cannot authorize or execute the mutation by itself.
pub struct UnifiedMutationProbe<'a> {
    request: &'a UnifiedPolicyRequest,
}

impl<'a> UnifiedMutationProbe<'a> {
    pub fn new(request: &'a UnifiedPolicyRequest) -> Result<Self, UnifiedPolicyRequestError> {
        if request.kind != UnifiedRequestKind::Mutation {
            return Err(UnifiedPolicyRequestError);
        }
        Ok(Self { request })
    }
}

/// The fields are engine-produced and bind an exact request and observation.
/// This is not a commit permit; the owner must hold and recheck all required
/// locks and current time in the transaction that performs the mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedMutationCandidate {
    group: Option<([u8; 32], usize, usize)>,
    exclusions: Vec<(String, String)>,
    phase: Option<request_scope::PhaseGuard>,
    dependencies: CandidateDependencySnapshot,
    request_digest: [u8; 32],
    evidence_digest: [u8; 32],
    proof: DecisionProof,
    identity: CandidateIdentity,
    resource: String,
    action: String,
    target: CandidateTarget,
    target_dependency: TargetDependency,
    target_valid_until: Option<i64>,
    require_fresh_target_observation: bool,
    audit_id: AuthorizationId,
    observed_at: i64,
    valid_until: i64,
    owner_scope: OwnerScope,
    tenant_scope: TenantScope,
    evaluated_at: Instant,
    deadline: Instant,
    local_fence: Option<Arc<DecisionLocalFence>>,
}

impl UnifiedMutationCandidate {
    /// Consume the preflight reader after the generation owner has captured
    /// its complete dependency vector in hold_observed. Only the original
    /// clock and cancellation bounds survive. This cannot authorize a write.
    pub fn into_preflight_window(self) -> impl Fn() -> bool + Send + Sync + 'static {
        let deadline = self
            .local_fence
            .as_ref()
            .map_or(self.deadline, |f| f.cap_deadline(self.deadline));
        let phase = self.phase;
        move || observation_now() < deadline && phase.as_ref().is_none_or(|p| p.current())
    }
    pub fn terminal_gate(&self) -> Option<Arc<crate::unified_request_fence::TerminalGate>> {
        self.local_fence.as_ref().map(|f| f.owner.terminal_gate())
    }
    /// Whether the candidate retains a local request-lifetime registration.
    pub fn has_local_request_fence(&self) -> bool {
        self.local_fence.is_some()
    }

    /// The retained process-local registration. It is not an authorization,
    /// drain acknowledgement or proof that a mutation may commit.
    pub fn local_fence_observation(&self) -> Option<&LocalFenceObservation> {
        self.local_fence.as_ref().map(|fence| &fence.observation)
    }

    /// Only for emitting an already committed response under the original
    /// deadline and retained reader. This cannot admit or recheck a write.
    pub fn can_finish_response(&self) -> bool {
        self.phase.as_ref().is_none_or(|phase| phase.current())
            && self
                .local_fence
                .as_ref()
                .is_none_or(|f| f.can_finish_response())
    }

    /// Remaining local candidate lifetime, not a transaction or commit proof.
    pub fn remaining(&self) -> Option<Duration> {
        if self.phase.as_ref().is_some_and(|phase| !phase.current()) {
            return None;
        }
        if self
            .local_fence
            .as_ref()
            .is_some_and(|fence| !fence.unchanged())
        {
            return None;
        }
        self.local_fence
            .as_ref()
            .map_or(self.deadline, |fence| fence.cap_deadline(self.deadline))
            .checked_duration_since(observation_now())
            .filter(|value| !value.is_zero())
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    pub fn valid_until(&self) -> i64 {
        self.valid_until
    }
    pub fn owner_scope(&self) -> OwnerScope {
        self.owner_scope
    }
    pub fn tenant_scope(&self) -> TenantScope {
        self.tenant_scope
    }

    /// Correlation and time only; this does not prove database locks,
    /// current authority, complete impact or a committed operation.
    pub fn matches_request_at(&self, request: &UnifiedPolicyRequest, observed_at: i64) -> bool {
        request.kind == UnifiedRequestKind::Mutation
            && request.request_digest == self.request_digest
            && request.identity == self.identity
            && request.exclusions == self.exclusions
            && request.resource == self.resource
            && request.action == self.action
            && request.target == self.target
            && request.target_dependency == self.target_dependency
            && request.target_valid_until == self.target_valid_until
            && request.require_fresh_target_observation == self.require_fresh_target_observation
            && request.audit_id == self.audit_id
            && astral_authorization_root::memory_v1_rules::window_active(
                Some(self.observed_at),
                Some(self.valid_until),
                observed_at,
            )
            && self.remaining().is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnifiedMutationProbeDecision {
    Candidate(Box<UnifiedMutationCandidate>),
    Rejected(UnifiedPolicyDecision),
}

/// A same-process candidate recheck. The receiving owner must retain its
/// transaction and independently prove its locks, target, and full impact.
pub struct UnifiedMutationRecheck<'a> {
    request: &'a UnifiedPolicyRequest,
    candidate: &'a UnifiedMutationCandidate,
}

impl<'a> UnifiedMutationRecheck<'a> {
    pub fn new(
        request: &'a UnifiedPolicyRequest,
        candidate: &'a UnifiedMutationCandidate,
    ) -> Result<Self, UnifiedPolicyRequestError> {
        if candidate.group.is_some()
            || !candidate.matches_request_at(request, candidate.observed_at)
        {
            return Err(UnifiedPolicyRequestError);
        }
        Ok(Self { request, candidate })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiedMutationRecheckDecision {
    Unchanged,
    Pending(UnifiedPendingReason),
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("unified authority observation or durable audit is unavailable")]
pub struct UnifiedPolicyRepositoryError;

/// Implement only for deployment-owned authorities. `capture` must perform an
/// actual bounded authoritative read and prove every item promised by coverage;
/// `persist_deny` must commit and independently verify the exact durable intent.
/// An uncertain commit must be reconciled under the same audit ID, never replayed.
#[async_trait::async_trait]
pub trait UnifiedPolicyRepository: Send + Sync {
    /// Optional process-local path. The engine accepts only evidence sealed by
    /// its own composition-owned issuer and only for ordinary reads.
    async fn capture_local(
        &self,
        _request: &UnifiedPolicyRequest,
        _nonce: UnifiedCaptureNonce,
    ) -> Result<Option<LocalReplicaEvidence>, UnifiedPolicyRepositoryError> {
        Ok(None)
    }

    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError>;
    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError>;
}

type ScopeKey = (u8, AuthorizationId, AuthorizationId);
fn scope_key(head: &PublicationBoundary) -> ScopeKey {
    (
        match head.scope.kind {
            PublicationScopeKind::CardBindings => 1,
            PublicationScopeKind::SharedRuleSet => 2,
        },
        head.scope.tenant_id,
        head.scope.aggregate_id,
    )
}

struct Checked {
    signed_binding: [u8; 32],
    evidence: UnifiedPolicyEvidence,
    proof: DecisionProof,
    evaluated_at: Instant,
    engine_capture_started_at: Instant,
    local_replica: bool,
}

/// The authority observes integer seconds at some point after capture starts.
/// Subtract a full second to avoid treating the truncated fraction as remaining
/// validity, then account for all time spent since that conservative start.
fn decision_validity(
    request: &UnifiedPolicyRequest,
    checked: &Checked,
) -> Option<UnifiedDecisionValidity> {
    let evidence = &checked.evidence;
    let session = &evidence.dependencies.input().session;
    let source_valid_until = [
        Some(session.valid_until),
        Some(session.token.token_expires_at),
        evidence
            .identity_card
            .validity
            .and_then(|window| window.until),
        evidence.user_card.validity.and_then(|window| window.until),
        request.target_valid_until,
        checked.proof.analysis.next_transition,
    ]
    .into_iter()
    .flatten()
    .min()?;
    let seconds = u64::try_from(
        source_valid_until
            .checked_sub(evidence.observed_at)?
            .checked_sub(1)?,
    )
    .ok()?;
    let clock_start = checked
        .engine_capture_started_at
        .checked_add(Duration::from_millis(
            evidence.source_clock_offset_ms.unwrap_or(0),
        ))?;
    let mut deadline = clock_start.checked_add(Duration::from_secs(seconds))?;
    if let Some(observation) = evidence.target_observation {
        let offset = observation
            .started_offset_ms
            .checked_add(observation.valid_for_ms)?;
        let owner_deadline = checked
            .engine_capture_started_at
            .checked_add(Duration::from_millis(offset))?;
        deadline = deadline.min(owner_deadline);
    }
    let valid_until = evidence
        .target_observation
        .map_or(source_valid_until, |observation| {
            source_valid_until.min(observation.valid_until)
        });
    if let Some(time) = crate::trusted_time::request_time() {
        // The gateway's original interval is an extra upper bound for
        // every action and transaction phase, including the grouped path.
        deadline = deadline.min(time?.before(valid_until)?);
    }
    let validity = UnifiedDecisionValidity {
        phase: request_scope::guard(&mut deadline),
        valid_until,
        deadline,
        page: None,
        local_fence: None,
    };
    validity.remaining()?;
    Some(validity)
}

enum CaptureOrigin<'a> {
    Signed,
    Replica,
    // Only constructed after verifying the ordered group against the engine key.
    Group {
        binding: [u8; 32],
        inputs: DecisionInputs,
        heads: &'a BTreeMap<ScopeKey, PublicationBoundary>,
        head_digest: [u8; 32],
        analysis: Option<crate::unified_rules::CandidateAnalysis>,
    },
}

fn validate_publication(
    engine: &PolicyEngine,
    evidence: &UnifiedPolicyEvidence,
    rechecking: bool,
) -> Result<BTreeMap<ScopeKey, PublicationBoundary>, UnifiedPendingReason> {
    let input = evidence.dependencies.input();
    let mut binding_sets = BTreeSet::new();
    for row in &evidence.bindings {
        let UnifiedLoadedRow::Loaded(loaded) = row else {
            return Err(UnifiedPendingReason::Incomplete);
        };
        if let Some(header) = &loaded.metadata {
            if (!rechecking && engine.unified_rule_index.is_none())
                || header.version.is_empty()
                || header.timestamp.is_empty()
                || loaded.version.is_some()
                || loaded.version_rule_set_id != Some(header.rule_set_id)
                || header.rule_set_id != loaded.binding.rule_set_id
                || evidence
                    .dependencies
                    .rule_sets()
                    .get(&header.rule_set_id)
                    .is_none_or(|dep| {
                        dep.version != header.version || dep.content_hash != header.hash
                    })
            {
                return Err(UnifiedPendingReason::Incomplete);
            }
        }
        if loaded.binding.removal.is_none() {
            binding_sets.insert(loaded.binding.rule_set_id);
        }
    }
    if !binding_sets
        .iter()
        .eq(evidence.dependencies.rule_sets().keys())
    {
        return Err(UnifiedPendingReason::Incomplete);
    }
    let mut heads = BTreeMap::new();
    for head in &evidence.publication_heads {
        if head.scope.tenant_id != input.identity.tenant_id
            || head.publication_revision.get() == u64::MAX
            || head.source_generation.get() == u64::MAX
            || heads.insert(scope_key(head), head.clone()).is_some()
        {
            return Err(UnifiedPendingReason::Incomplete);
        }
    }
    let card = (1, input.identity.tenant_id, input.identity.user_card_id);
    if heads.len() != evidence.dependencies.rule_sets().len() + 1
        || heads
            .get(&card)
            .is_none_or(|head| head.source_generation != input.binding_set_generation)
        || evidence.dependencies.rule_sets().iter().any(|(id, dep)| {
            heads
                .get(&(2, input.identity.tenant_id, *id))
                .is_none_or(|head| head.source_generation != dep.generation)
        })
    {
        return Err(UnifiedPendingReason::Incomplete);
    }

    Ok(heads)
}
fn check_capture(
    engine: &PolicyEngine,
    request: &UnifiedPolicyRequest,
    mut evidence: UnifiedPolicyEvidence,
    nonce: UnifiedCaptureNonce,
    engine_capture_started_at: Instant,
    prior: Option<&DecisionProof>,
    origin: CaptureOrigin<'_>,
) -> Result<Checked, UnifiedPendingReason> {
    let local_replica = matches!(origin, CaptureOrigin::Replica);
    let input = evidence.dependencies.input();
    if (matches!(origin, CaptureOrigin::Signed)
        && matches!(evidence.coverage, UnifiedEvidenceCoverage::Unknown))
        || evidence.authority_digest == [0; 32]
        || evidence.observed_at <= 0
        || evidence.capture_started_at < engine_capture_started_at
        || evidence.capture_started_at > observation_now()
        || evidence.source_clock_offset_ms.is_some_and(|offset| {
            offset > MAX_TIMEOUT.as_millis() as u64
                || u128::from(offset) > observation_elapsed(engine_capture_started_at).as_millis()
        })
        || evidence.bindings.len() > MAX_BINDINGS
        || input.identity != request.identity
        || input.request_digest != request.request_digest
        || input.target != request.target_dependency
        || evidence.user.user_id != request.identity.user_id
        || evidence.user.state != LifecycleState::Active
        || evidence.tenant.tenant_id != request.identity.tenant_id
        || evidence.tenant.state != LifecycleState::Active
        || validate_card_references(
            request.identity,
            &evidence.identity_card,
            &evidence.user_card,
            evidence.observed_at,
        )
        .is_err()
        || evidence.registry.generation() != input.registry_generation
        || evidence.registry.content_hash() != &input.registry_hash
        || request
            .target_valid_until
            .is_some_and(|until| evidence.observed_at >= until)
        || match (
            request.require_fresh_target_observation,
            evidence.target_observation,
        ) {
            (false, None) => false,
            (true, Some(observation)) => {
                observation.valid_until <= evidence.observed_at
                    || observation.valid_for_ms == 0
                    || observation.valid_for_ms > MAX_UNIFIED_FRESH_TARGET_OBSERVATION_MS
                    || observation.started_offset_ms > MAX_TIMEOUT.as_millis() as u64
                    || u128::from(observation.started_offset_ms)
                        > observation_elapsed(engine_capture_started_at).as_millis()
                    || observation
                        .started_offset_ms
                        .checked_add(observation.valid_for_ms)
                        .and_then(|offset| {
                            engine_capture_started_at.checked_add(Duration::from_millis(offset))
                        })
                        .is_none_or(|deadline| deadline <= observation_now())
            }
            _ => true,
        }
    {
        return Err(UnifiedPendingReason::Incomplete);
    }
    let single_heads;
    let heads = if let CaptureOrigin::Group { heads, .. } = &origin {
        *heads
    } else {
        single_heads = validate_publication(engine, &evidence, prior.is_some())?;
        &single_heads
    };
    let Some(key) = &engine.unified_authority_key else {
        return Err(UnifiedPendingReason::Incomplete);
    };
    #[cfg(feature = "test-support")]
    if !local_replica {
        tracing::event!(name: "proof", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    }
    let inputs = match &origin {
        CaptureOrigin::Group { inputs, .. } => Some(*inputs),
        CaptureOrigin::Signed => Some(DecisionInputs::new(&evidence)),
        CaptureOrigin::Replica => None,
    };
    let mut signed_binding = [0; 32];
    if local_replica {
        if request.kind != UnifiedRequestKind::Read || evidence.replica_registration.is_none() {
            return Err(UnifiedPendingReason::Incomplete);
        }
    } else if let CaptureOrigin::Group { binding, .. } = &origin {
        signed_binding = *binding;
    } else {
        let UnifiedEvidenceCoverage::Attested(proof) = &evidence.coverage else {
            return Err(UnifiedPendingReason::Incomplete);
        };
        signed_binding = authority_binding(
            request,
            &evidence,
            heads,
            inputs.as_ref().ok_or(UnifiedPendingReason::Incomplete)?,
        );
        let message = attestation_message(signed_binding, nonce);
        let signature = ed25519_dalek::Signature::from_bytes(&proof.0);
        key.verify_strict(&message, &signature)
            .map_err(|_| UnifiedPendingReason::Incomplete)?;
    }
    if let Some(index) = engine
        .unified_rule_index
        .as_ref()
        .filter(|_| !matches!(origin, CaptureOrigin::Group { .. }))
    {
        index.check_local_heads(heads)?;
    }
    // Only the configured platform tenant may exercise platform grants.
    // Bind the pin to cached proofs, locked rechecks and mutation candidates.
    let mut state_digest = if local_replica {
        [0; 32]
    } else {
        decision_state(
            request,
            &evidence,
            match &origin {
                CaptureOrigin::Group { head_digest, .. } => *head_digest,
                _ => publication_digest(heads),
            },
            inputs.as_ref().ok_or(UnifiedPendingReason::Incomplete)?,
        )
    };
    let platform_mismatch =
        if request.resource.starts_with("platform_") || request.resource == "sdk_application" {
            let tenant = engine
                .unified_platform_tenant
                .ok_or(UnifiedPendingReason::Incomplete)?;
            if !local_replica {
                let mut digest = Sha256::new();
                digest.update(b"astrallight/unified-authorization/platform-state/1\0");
                digest.update(tenant.as_bytes());
                digest.update(state_digest);
                state_digest = digest.finalize().into();
            }
            tenant != request.identity.tenant_id
        } else {
            false
        };
    let index = engine
        .unified_rule_index
        .as_deref()
        .filter(|_| prior.is_none() && !matches!(origin, CaptureOrigin::Group { .. }));
    let cold = match index {
        Some(index) => index.resolve(&mut evidence, heads)?,
        None => false,
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "analyze", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let mut proof = if local_replica {
        request_scope::observe_replica(
            key.to_bytes(),
            engine
                .unified_local_issuer
                .as_ref()
                .ok_or(UnifiedPendingReason::Incomplete)?,
            &evidence,
        )?;
        // This evidence was sealed by the paired immutable replica owner.
        // It cannot enter the signed proof cache or authorize a mutation.
        DecisionProof::verify_or_analyze(request, &evidence, key.to_bytes(), state_digest, None)?
    } else if let CaptureOrigin::Group { analysis, .. } = &origin {
        if prior.is_some() {
            DecisionProof::verify_or_analyze(
                request,
                &evidence,
                key.to_bytes(),
                state_digest,
                prior,
            )?
        } else {
            DecisionProof {
                authority_key: key.to_bytes(),
                state_digest,
                observed_at: evidence.observed_at,
                analysis: analysis.ok_or(UnifiedPendingReason::Incomplete)?,
            }
        }
    } else {
        request_scope::analyze(
            request,
            &evidence,
            key.to_bytes(),
            state_digest,
            prior,
            || {
                let Some(inputs) = inputs.as_ref() else {
                    return [0; 32];
                };
                let mut key = authority_prefix(request, &evidence, inputs);
                key.update(state_digest);
                key.update(request.audit_id.as_bytes());
                key.finalize().into()
            },
        )?
    };
    // Preserve explicit denial and incomplete evidence. A scope rejection
    // uses the same durable denial audit as other owner-scope mismatches.
    #[cfg(feature = "test-support")]
    tracing::event!(name: "analysis_result", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let personal_metric_scope = request.resource == "platform_monitor"
        && proof.analysis.owner_scope != Some(OwnerScope::AllUsers);
    if (platform_mismatch || personal_metric_scope)
        && proof.analysis.outcome == CandidateOutcome::PossibleAllow
    {
        proof.analysis.outcome = CandidateOutcome::ScopeDenied;
        proof.analysis.owner_scope = None;
        proof.analysis.tenant_scope = None;
    }
    if let Some(index) = index.filter(|_| cold) {
        index.remember(&mut evidence, heads)?;
    }
    // Denials have an independently persisted audit contract. Retain its
    // evidence commitment even for the local path.
    if local_replica && proof.analysis.outcome != CandidateOutcome::PossibleAllow {
        signed_binding =
            authority_binding(request, &evidence, heads, &DecisionInputs::new(&evidence));
    }
    // All later checks use signed digests, dependencies and deadlines. Release
    // parsed rules and confirmation rows before any subsequent await.
    drop(std::mem::take(&mut evidence.bindings));
    Ok(Checked {
        signed_binding,
        evidence,
        proof,
        evaluated_at: observation_now(),
        engine_capture_started_at,
        local_replica,
    })
}

fn unchanged(initial: &Checked, current: &Checked) -> bool {
    let capture_order_valid = current.engine_capture_started_at > initial.evaluated_at;
    let state_unchanged = initial.proof.state_digest == current.proof.state_digest;
    let dependencies_unchanged = compare_candidate_dependencies(
        &initial.evidence.dependencies,
        &current.evidence.dependencies,
        initial.evidence.observed_at,
        current.evidence.observed_at,
        initial.proof.analysis.next_transition,
    ) == CandidateFreshness::Unchanged;
    let unchanged = capture_order_valid && state_unchanged && dependencies_unchanged;
    if !unchanged {
        tracing::debug!(
            capture_order_valid,
            state_unchanged,
            dependencies_unchanged,
            "unified policy evidence changed during double capture"
        );
    }
    unchanged
}

const SESSION_SCOPE_COUNT: usize = 3;

fn read_scopes(
    request: &UnifiedPolicyRequest,
    evidence: &UnifiedPolicyEvidence,
) -> Vec<LocalFenceScope> {
    let session = evidence.dependencies.input().session.token.binding;
    let mut scopes = Vec::with_capacity(evidence.publication_heads.len() + 4);
    let identity: [LocalFenceScope; SESSION_SCOPE_COUNT] = [
        LocalFenceScope::Session {
            session: session.session_id,
        },
        LocalFenceScope::SessionFamily {
            family: session.family_id,
        },
        LocalFenceScope::PrincipalSessions {
            user: request.identity.user_id,
        },
    ];
    scopes.extend(identity);
    scopes.push(LocalFenceScope::Card {
        tenant: request.identity.tenant_id,
        card: request.identity.user_card_id,
    });
    for head in &evidence.publication_heads {
        scopes.push(match head.scope.kind {
            PublicationScopeKind::CardBindings => LocalFenceScope::Card {
                tenant: head.scope.tenant_id,
                card: head.scope.aggregate_id,
            },
            PublicationScopeKind::SharedRuleSet => LocalFenceScope::RuleSet {
                tenant: head.scope.tenant_id,
                rule_set: head.scope.aggregate_id,
            },
        });
    }
    if let Some(scope) = request.additional_read_scope {
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    scopes
}

// This observation adds a deny-only condition. The verified publication heads
// identify rule-set dependencies, while the authenticated evidence identifies
// the session, family and principal. It does not establish cross-node coverage
// or database freshness.
fn local_fence_observation(
    engine: &PolicyEngine,
    request: &UnifiedPolicyRequest,
    checked: &Checked,
) -> Result<Option<Arc<DecisionLocalFence>>, UnifiedPendingReason> {
    let Some(fence) = engine.unified_local_fence.as_ref() else {
        if checked.evidence.replica_registration.is_some() {
            return Err(UnifiedPendingReason::Changed);
        }
        return Ok(None);
    };
    if engine
        .unified_owned_request_digests
        .as_ref()
        .is_some_and(|digests| !digests.contains(request.request_digest()))
    {
        return Err(UnifiedPendingReason::Changed);
    }
    if let Some(registration) = &checked.evidence.replica_registration {
        if engine.unified_owned_fence.is_some()
            || registration.request_digest != request.request_digest
            || registration.identity != request.identity
            || registration.additional_read_scope != request.additional_read_scope
            || !Arc::ptr_eq(fence, &registration.fence.owner)
            || !registration.fence.unchanged()
        {
            return Err(UnifiedPendingReason::Changed);
        }
        return Ok(Some(registration.fence.clone()));
    }
    let scopes = read_scopes(request, &checked.evidence);
    let observed = match engine.unified_owned_fence.as_ref() {
        Some(lease) => fence.observe_for_owned_operation(&scopes, lease),
        None if request.kind == UnifiedRequestKind::Read => {
            return request_scope::register_read(fence, scopes).map(Some)
        }
        None => fence.observe(&scopes),
    };
    observed
        .map(|observation| {
            Some(Arc::new(DecisionLocalFence {
                owner: Arc::clone(fence),
                observation,
                owned_lease: engine.unified_owned_fence.clone(),
            }))
        })
        .map_err(|_| UnifiedPendingReason::Changed)
}

fn local_fence_unchanged(
    engine: &PolicyEngine,
    observation: Option<&Arc<DecisionLocalFence>>,
) -> bool {
    match (engine.unified_local_fence.as_ref(), observation) {
        (None, None) => true,
        (Some(fence), Some(observation)) => {
            Arc::ptr_eq(fence, &observation.owner)
                && match (&engine.unified_owned_fence, &observation.owned_lease) {
                    (None, None) => true,
                    (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                    _ => false,
                }
                && observation.unchanged()
        }
        _ => false,
    }
}

// Hash the variable-sized inputs once per observation. The signature binds
// observation time and target freshness too, while the proof compares stable facts.
#[derive(Clone, Copy)]
struct DecisionInputs {
    facts: [u8; 32],
    dependencies: [u8; 32],
}

impl DecisionInputs {
    fn new(evidence: &UnifiedPolicyEvidence) -> Self {
        Self {
            facts: fact_commitment::hash(evidence),
            dependencies: evidence.dependencies.commitment_hash(),
        }
    }
}

fn authority_binding(
    request: &UnifiedPolicyRequest,
    evidence: &UnifiedPolicyEvidence,
    heads: &BTreeMap<ScopeKey, PublicationBoundary>,
    inputs: &DecisionInputs,
) -> [u8; 32] {
    finish_authority_binding(
        authority_prefix(request, evidence, inputs),
        evidence,
        heads.values(),
    )
}

// The prefix ends immediately before the first per-observation field.
// Only the sealed reader can prepare it once within one evaluation.
fn authority_prefix(
    request: &UnifiedPolicyRequest,
    evidence: &UnifiedPolicyEvidence,
    inputs: &DecisionInputs,
) -> Sha256 {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/authority-observation/2\0");
    for id in [
        request.identity.user_id,
        request.identity.identity_card_id,
        request.identity.user_card_id,
        request.identity.tenant_id,
    ] {
        hash.update(id.as_bytes());
    }
    for value in [request.resource.as_bytes(), request.action.as_bytes()] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value);
    }
    hash.update([match request.kind {
        UnifiedRequestKind::Read => 1,
        UnifiedRequestKind::Mutation => 2,
    }]);
    request.bind_exclusions(&mut hash);
    hash.update(request.request_digest);
    match request.target {
        CandidateTarget::TypeOnly => hash.update([0]),
        CandidateTarget::Object {
            owner,
            tenant,
            relation,
        } => {
            hash.update([1]);
            for value in [owner, tenant] {
                match value {
                    None => hash.update([0]),
                    Some(id) => {
                        hash.update([1]);
                        hash.update(id.as_bytes());
                    }
                }
            }
            hash.update([match relation {
                crate::unified_rules::TenantRelation::Descendant => 1,
                crate::unified_rules::TenantRelation::Unrelated => 2,
                crate::unified_rules::TenantRelation::Unknown => 3,
            }]);
        }
        CandidateTarget::TenantObject { tenant, relation } => {
            hash.update([2]);
            match tenant {
                None => hash.update([0]),
                Some(id) => {
                    hash.update([1]);
                    hash.update(id.as_bytes());
                }
            }
            hash.update([match relation {
                crate::unified_rules::TenantRelation::Descendant => 1,
                crate::unified_rules::TenantRelation::Unrelated => 2,
                crate::unified_rules::TenantRelation::Unknown => 3,
            }]);
        }
    }
    match request.target_valid_until {
        None => hash.update([0]),
        Some(value) => {
            hash.update([1]);
            hash.update(value.to_be_bytes());
        }
    }
    hash.update([u8::from(request.require_fresh_target_observation)]);
    match evidence.target_observation {
        None => hash.update([0]),
        Some(observation) => {
            hash.update([1]);
            hash.update(observation.valid_until.to_be_bytes());
            hash.update(observation.started_offset_ms.to_be_bytes());
            hash.update(observation.valid_for_ms.to_be_bytes());
        }
    }
    hash.update(inputs.facts);
    hash.update(inputs.dependencies);
    hash.update(evidence.authority_digest);
    hash
}

fn finish_authority_binding<'a>(
    mut hash: Sha256,
    evidence: &UnifiedPolicyEvidence,
    heads: impl ExactSizeIterator<Item = &'a PublicationBoundary>,
) -> [u8; 32] {
    hash.update(evidence.observed_at.to_be_bytes());
    hash_heads(&mut hash, heads);
    let base: [u8; 32] = hash.finalize().into();
    match evidence.source_clock_offset_ms {
        None => base,
        Some(offset) => {
            let mut anchored = Sha256::new();
            anchored.update(b"astrallight/unified-authorization/source-clock-offset/1\0");
            anchored.update(base);
            anchored.update(offset.to_be_bytes());
            anchored.finalize().into()
        }
    }
}

fn attestation_message(binding: [u8; 32], nonce: UnifiedCaptureNonce) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/authority-attestation/1\0");
    hash.update(nonce.as_bytes());
    hash.update(binding);
    hash.finalize().into()
}

/// Compute the exact challenge-bound bytes an independently trusted authority
/// signs after validating the Gateway, target, session, source and published
/// coverage. This function only encodes data; it performs no such validation.
pub fn unified_authority_attestation_message(
    request: &UnifiedPolicyRequest,
    evidence: &UnifiedPolicyEvidence,
    nonce: UnifiedCaptureNonce,
) -> Result<[u8; 32], UnifiedPolicyRepositoryError> {
    if evidence.authority_digest == [0; 32] || evidence.observed_at <= 0 {
        return Err(UnifiedPolicyRepositoryError);
    }
    let mut heads = BTreeMap::new();
    for head in &evidence.publication_heads {
        if heads.insert(scope_key(head), head.clone()).is_some() {
            return Err(UnifiedPolicyRepositoryError);
        }
    }
    let inputs = DecisionInputs::new(evidence);
    Ok(attestation_message(
        authority_binding(request, evidence, &heads, &inputs),
        nonce,
    ))
}

fn evidence_digest(checked: &Checked) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/decision-evidence/1\0");
    hash.update(checked.signed_binding);
    hash.update([match checked.proof.analysis.outcome {
        CandidateOutcome::MatchingDeny => 1,
        CandidateOutcome::NoMatch => 2,
        CandidateOutcome::PossibleAllow => 3,
        CandidateOutcome::Incomplete => 4,
        CandidateOutcome::Unregistered => 5,
        CandidateOutcome::ScopeDenied => 6,
    }]);
    hash.finalize().into()
}

// Callers must supply unique publication heads in ascending scope_key order.
fn hash_heads<'a>(
    hash: &mut Sha256,
    heads: impl ExactSizeIterator<Item = &'a PublicationBoundary>,
) {
    hash.update((heads.len() as u64).to_be_bytes());
    for head in heads {
        let (kind, tenant, aggregate) = scope_key(head);
        hash.update([kind]);
        hash.update(tenant.as_bytes());
        hash.update(aggregate.as_bytes());
        hash.update(head.publication_revision.get().to_be_bytes());
        hash.update(head.source_generation.get().to_be_bytes());
        hash.update(head.artifact_hash);
        hash.update(head.commitment_hash);
    }
}

fn publication_digest(heads: &BTreeMap<ScopeKey, PublicationBoundary>) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/ordered-heads/1\0");
    hash_heads(&mut hash, heads.values());
    hash.finalize().into()
}

fn decision_state(
    request: &UnifiedPolicyRequest,
    evidence: &UnifiedPolicyEvidence,
    head_digest: [u8; 32],
    inputs: &DecisionInputs,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/mutation-state/2\0");
    request.bind_exclusions(&mut hash);
    hash.update(request.request_digest);
    hash.update(inputs.facts);
    hash.update(inputs.dependencies);
    hash.update(evidence.authority_digest);
    hash.update(head_digest);
    hash.finalize().into()
}

fn pending(reason: UnifiedPendingReason) -> UnifiedPolicyDecision {
    request_scope::invalidate_on_change(&reason);
    UnifiedPolicyDecision::Pending { reason }
}

fn withheld_deny(
    cause: UnifiedPendingReason,
    intent: UnifiedDenyAuditIntent,
) -> UnifiedPolicyDecision {
    request_scope::invalidate_on_change(&cause);
    // A recovery hint shared by every handler, never itself a durable proof.
    tracing::error!(target:"astral::authorization", internal_decision="DENY",
        ?cause,audit_id=%intent.audit_id,actor_user_id=%intent.actor.user_id,
        identity_card_id=%intent.actor.identity_card_id,user_card_id=%intent.actor.user_card_id,
        tenant_id=%intent.actor.tenant_id,session_id=%intent.session_id,
        resource=%intent.resource,action=%intent.action,deny_reason=?intent.reason,
        request_digest=?intent.request_digest,evidence_digest=?intent.evidence_digest,
        decided_at=intent.decided_at,"denial withheld pending proof");
    metrics::counter!("astral_unified_withheld_denial_total",
    "cause"=>match cause {
        UnifiedPendingReason::AuditUnknown=>"audit_unknown",
        UnifiedPendingReason::Changed=>"changed",
        _=>"missing_proof",
    })
    .increment(1);
    UnifiedPolicyDecision::WithheldDeny {
        cause,
        intent: Box::new(intent),
    }
}

async fn capture<R: UnifiedPolicyRepository>(
    engine: &PolicyEngine,
    request: &UnifiedPolicyRequest,
    repository: &R,
    deadline: tokio::time::Instant,
    prior: Option<&DecisionProof>,
) -> Result<Checked, UnifiedPendingReason> {
    if tokio::time::Instant::now() >= deadline {
        return Err(UnifiedPendingReason::Unavailable);
    }
    let engine_capture_started_at = observation_now();
    let nonce = UnifiedCaptureNonce {
        bytes: *uuid::Uuid::new_v4().as_bytes(),
        started_at: engine_capture_started_at,
    };
    let mut observation = request.clone();
    observation.rule_read = if prior.is_some() {
        RuleVersionRead::Metadata.into()
    } else {
        engine
            .unified_rule_index
            .as_ref()
            .map_or_else(|| RuleVersionRead::Full.into(), UnifiedRuleIndex::read_plan)
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "capture", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    if prior.is_none()
        && request.kind == UnifiedRequestKind::Read
        && engine.unified_local_issuer.is_some()
    {
        let local =
            tokio::time::timeout_at(deadline, repository.capture_local(&observation, nonce))
                .await
                .map_err(|_| UnifiedPendingReason::Unavailable)?
                .map_err(|_| UnifiedPendingReason::Unavailable)?;
        if let Some(local) = local {
            if !engine.unified_local_issuer.as_ref().is_some_and(|issuer| {
                Arc::ptr_eq(issuer, &local.issuer)
                    && local.nonce == nonce
                    && local.request_digest == request.request_digest
            }) {
                return Err(UnifiedPendingReason::Incomplete);
            }
            #[cfg(feature = "test-support")]
            tracing::event!(name: "evidence", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
            return check_capture(
                engine,
                request,
                local.evidence,
                nonce,
                engine_capture_started_at,
                prior,
                CaptureOrigin::Replica,
            )
            .inspect_err(request_scope::invalidate_on_change);
        }
    }
    let evidence = tokio::time::timeout_at(deadline, repository.capture(&observation, nonce))
        .await
        .map_err(|_| UnifiedPendingReason::Unavailable)?
        .map_err(|_| UnifiedPendingReason::Unavailable)?;
    #[cfg(feature = "test-support")]
    tracing::event!(name: "evidence", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    check_capture(
        engine,
        request,
        evidence,
        nonce,
        engine_capture_started_at,
        prior,
        CaptureOrigin::Signed,
    )
    .inspect_err(request_scope::invalidate_on_change)
}

// Both transaction owners require a newly authenticated observation. Only
// the analysis is reusable, never the authority observation or local fence.
async fn recheck_allow<R: UnifiedPolicyRepository>(
    engine: &PolicyEngine,
    request: &UnifiedPolicyRequest,
    repository: &R,
    proof: &DecisionProof,
    evaluated_at: Instant,
    fence: Option<&Arc<DecisionLocalFence>>,
) -> Result<Checked, UnifiedPendingReason> {
    let deadline = request_scope::deadline(request.timeout);
    let current = capture(engine, request, repository, deadline, Some(proof)).await?;
    if current.engine_capture_started_at <= evaluated_at
        || !local_fence_unchanged(engine, fence)
        || current.proof.analysis.outcome != CandidateOutcome::PossibleAllow
        || decision_validity(request, &current).is_none()
    {
        request_scope::invalidate_on_change(&UnifiedPendingReason::Changed);
        return Err(UnifiedPendingReason::Changed);
    }
    Ok(current)
}

async fn evaluate<R: UnifiedPolicyRepository>(
    engine: &PolicyEngine,
    request: &UnifiedPolicyRequest,
    repository: &R,
) -> Result<ReadAllow, UnifiedPolicyDecision> {
    let started = Instant::now();
    let result = match evaluate_internal(engine, request, repository, false).await {
        EvaluationResult::Decision(decision) => Err(decision),
        EvaluationResult::Read(read) => Ok(read),
        EvaluationResult::Candidate(_) => {
            Err(pending(UnifiedPendingReason::CommitGuardUnavailable))
        }
    };
    let outcome = match &result {
        Ok(_) => "allow",
        Err(decision) if decision.is_denial() => "deny",
        Err(_) => "pending",
    };
    metrics::histogram!("astral_unified_policy_evaluate_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_policy_evaluate_total", "outcome" => outcome).increment(1);
    result
}

enum EvaluationResult {
    Read(ReadAllow),
    Decision(UnifiedPolicyDecision),
    Candidate(Box<UnifiedMutationCandidate>),
}

async fn evaluate_internal<R: UnifiedPolicyRepository>(
    engine: &PolicyEngine,
    request: &UnifiedPolicyRequest,
    repository: &R,
    permit_probe: bool,
) -> EvaluationResult {
    let deadline = request_scope::deadline(request.timeout);
    #[cfg(feature = "test-support")]
    tracing::event!(name: "first", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let first = match capture(engine, request, repository, deadline, None).await {
        Ok(value) => value,
        Err(reason) => return EvaluationResult::Decision(pending(reason)),
    };
    #[cfg(feature = "test-support")]
    tracing::event!(name: "fence", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let local_fence = match local_fence_observation(engine, request, &first) {
        Ok(observation) => observation,
        Err(reason) => return EvaluationResult::Decision(pending(reason)),
    };
    // Only a registered immutable replica can use the single-capture path.
    // Other repositories and all mutations retain their fresh authority read.
    let second = if request.kind == UnifiedRequestKind::Read && first.local_replica {
        first
    } else {
        #[cfg(feature = "test-support")]
        tracing::event!(name: "second", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
        let second = match capture(engine, request, repository, deadline, Some(&first.proof)).await
        {
            Ok(value) => value,
            Err(reason) => return EvaluationResult::Decision(pending(reason)),
        };
        #[cfg(feature = "test-support")]
        tracing::event!(name: "compare", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
        if !unchanged(&first, &second) {
            return EvaluationResult::Decision(pending(UnifiedPendingReason::Changed));
        }
        second
    };
    finish_observation(
        engine,
        request,
        repository,
        permit_probe,
        deadline,
        second,
        local_fence,
    )
    .await
}

async fn finish_observation<R: UnifiedPolicyRepository>(
    engine: &PolicyEngine,
    request: &UnifiedPolicyRequest,
    repository: &R,
    permit_probe: bool,
    deadline: tokio::time::Instant,
    second: Checked,
    local_fence: Option<Arc<DecisionLocalFence>>,
) -> EvaluationResult {
    if !local_fence_unchanged(engine, local_fence.as_ref()) {
        return EvaluationResult::Decision(pending(UnifiedPendingReason::Changed));
    }
    if second.proof.analysis.outcome == CandidateOutcome::PossibleAllow {
        #[cfg(feature = "test-support")]
        tracing::event!(name: "decision", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
        let Some(mut validity) = decision_validity(request, &second) else {
            return EvaluationResult::Decision(pending(UnifiedPendingReason::Changed));
        };
        validity.local_fence = local_fence.clone();
        if validity.remaining().is_none() {
            return EvaluationResult::Decision(pending(UnifiedPendingReason::Changed));
        }
        if request.kind == UnifiedRequestKind::Mutation {
            if !permit_probe {
                return EvaluationResult::Decision(pending(
                    UnifiedPendingReason::CommitGuardUnavailable,
                ));
            }
            if let (Some(owner_scope), Some(tenant_scope)) = (
                second.proof.analysis.owner_scope,
                second.proof.analysis.tenant_scope,
            ) {
                return EvaluationResult::Candidate(Box::new(UnifiedMutationCandidate {
                    group: None,
                    exclusions: request.exclusions.clone(),
                    phase: validity.phase,
                    dependencies: second.evidence.dependencies.clone(),
                    request_digest: request.request_digest,
                    evidence_digest: evidence_digest(&second),
                    proof: second.proof,
                    identity: request.identity,
                    resource: request.resource.clone(),
                    action: request.action.clone(),
                    target: request.target,
                    target_dependency: request.target_dependency.clone(),
                    target_valid_until: request.target_valid_until,
                    require_fresh_target_observation: request.require_fresh_target_observation,
                    audit_id: request.audit_id,
                    observed_at: second.evidence.observed_at,
                    valid_until: validity.valid_until,
                    owner_scope,
                    tenant_scope,
                    evaluated_at: second.evaluated_at,
                    deadline: validity.deadline,
                    local_fence,
                }));
            }
            return EvaluationResult::Decision(pending(UnifiedPendingReason::Incomplete));
        }
        return match (
            second.proof.analysis.owner_scope,
            second.proof.analysis.tenant_scope,
        ) {
            (Some(owner_scope), Some(tenant_scope)) => EvaluationResult::Read(ReadAllow {
                owner_scope,
                tenant_scope,
                validity,
                proof: second.proof,
                evaluated_at: second.evaluated_at,
            }),
            _ => EvaluationResult::Decision(pending(UnifiedPendingReason::Incomplete)),
        };
    }
    let reason = match second.proof.analysis.outcome {
        CandidateOutcome::MatchingDeny => UnifiedDenyReason::MatchingDeny,
        CandidateOutcome::NoMatch => UnifiedDenyReason::NoMatchingAllow,
        CandidateOutcome::ScopeDenied => UnifiedDenyReason::ScopeDenied,
        _ => return EvaluationResult::Decision(pending(UnifiedPendingReason::Incomplete)),
    };
    let intent = UnifiedDenyAuditIntent {
        audit_id: request.audit_id,
        actor: request.identity,
        session_id: second
            .evidence
            .dependencies
            .input()
            .session
            .token
            .binding
            .session_id,
        resource: request.resource.clone(),
        action: request.action.clone(),
        reason,
        request_digest: request.request_digest,
        evidence_digest: evidence_digest(&second),
        decided_at: second.evidence.observed_at,
    };
    let receipt = match tokio::time::timeout_at(deadline, repository.persist_deny(&intent)).await {
        Ok(Ok(receipt)) => receipt,
        _ => {
            return EvaluationResult::Decision(withheld_deny(
                UnifiedPendingReason::AuditUnknown,
                intent,
            ));
        }
    };
    if receipt.audit_id != intent.audit_id
        || receipt.request_digest != intent.request_digest
        || receipt.evidence_digest != intent.evidence_digest
    {
        return EvaluationResult::Decision(withheld_deny(
            UnifiedPendingReason::AuditUnknown,
            intent,
        ));
    }
    // Registered replicas retain the exact scope through audit persistence.
    // The original trusted time and its next transition bound the final
    // validity below. Other repositories must obtain a fresh observation.
    let final_read = if request.kind == UnifiedRequestKind::Read && second.local_replica {
        second
    } else {
        let current =
            match capture(engine, request, repository, deadline, Some(&second.proof)).await {
                Ok(value) => value,
                Err(reason) => return EvaluationResult::Decision(withheld_deny(reason, intent)),
            };
        if !unchanged(&second, &current) {
            return EvaluationResult::Decision(withheld_deny(
                UnifiedPendingReason::Changed,
                intent,
            ));
        }
        current
    };
    if !local_fence_unchanged(engine, local_fence.as_ref()) {
        tracing::warn!("unified deny facts changed after audit");
        return EvaluationResult::Decision(withheld_deny(UnifiedPendingReason::Changed, intent));
    }
    let Some(mut validity) = decision_validity(request, &final_read) else {
        tracing::warn!(
            observed_at = final_read.evidence.observed_at,
            target_valid_until = ?request.target_valid_until,
            capture_elapsed_ms = observation_elapsed(final_read.engine_capture_started_at).as_millis(),
            "unified deny validity expired after audit"
        );
        return EvaluationResult::Decision(withheld_deny(UnifiedPendingReason::Changed, intent));
    };
    validity.local_fence = local_fence;
    if validity.remaining().is_none() {
        return EvaluationResult::Decision(withheld_deny(UnifiedPendingReason::Changed, intent));
    }
    EvaluationResult::Decision(UnifiedPolicyDecision::Deny {
        reason,
        audit_id: request.audit_id,
        validity,
    })
}

impl<R: UnifiedPolicyRepository> PolicyInput<R> for UnifiedPolicyRequest {
    type Decision = UnifiedPolicyDecision;
}

impl<R: UnifiedPolicyRepository> PolicyInput<R> for UnifiedMutationProbe<'_> {
    type Decision = UnifiedMutationProbeDecision;
}

impl<R: UnifiedPolicyRepository> PolicyInput<R> for UnifiedMutationRecheck<'_> {
    type Decision = UnifiedMutationRecheckDecision;
}

#[async_trait::async_trait]
impl<R: UnifiedPolicyRepository> sealed::Evaluator<R> for UnifiedMutationRecheck<'_> {
    type Output = UnifiedMutationRecheckDecision;

    async fn evaluate_by_engine(&self, engine: &PolicyEngine, repository: &R) -> Self::Output {
        let started = Instant::now();
        let decision = if !request_scope::owns(self.candidate.phase.as_ref()) {
            UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Changed)
        } else {
            match recheck_allow(
                engine,
                self.request,
                repository,
                &self.candidate.proof,
                self.candidate.evaluated_at,
                self.candidate.local_fence.as_ref(),
            )
            .await
            {
                Err(reason) => UnifiedMutationRecheckDecision::Pending(reason),
                Ok(current)
                    if self
                        .candidate
                        .matches_request_at(self.request, current.evidence.observed_at)
                        && current.proof.analysis.owner_scope
                            == Some(self.candidate.owner_scope)
                        && current.proof.analysis.tenant_scope
                            == Some(self.candidate.tenant_scope) =>
                {
                    UnifiedMutationRecheckDecision::Unchanged
                }
                Ok(_) => UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Changed),
            }
        };
        let outcome = match decision {
            UnifiedMutationRecheckDecision::Unchanged => "unchanged",
            UnifiedMutationRecheckDecision::Pending(reason) => {
                request_scope::invalidate_on_change(&reason);
                "pending"
            }
        };
        metrics::histogram!("astral_unified_mutation_recheck_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_mutation_recheck_total", "outcome" => outcome)
            .increment(1);
        decision
    }
}

#[async_trait::async_trait]
impl<R: UnifiedPolicyRepository> sealed::Evaluator<R> for UnifiedMutationProbe<'_> {
    type Output = UnifiedMutationProbeDecision;

    async fn evaluate_by_engine(&self, engine: &PolicyEngine, repository: &R) -> Self::Output {
        let started = Instant::now();
        let decision = match evaluate_internal(engine, self.request, repository, true).await {
            EvaluationResult::Candidate(candidate) => {
                UnifiedMutationProbeDecision::Candidate(candidate)
            }
            EvaluationResult::Read(_) => UnifiedMutationProbeDecision::Rejected(pending(
                UnifiedPendingReason::CommitGuardUnavailable,
            )),
            EvaluationResult::Decision(decision) => {
                UnifiedMutationProbeDecision::Rejected(decision)
            }
        };
        let outcome = match &decision {
            UnifiedMutationProbeDecision::Candidate(_) => "candidate",
            UnifiedMutationProbeDecision::Rejected(d) if d.is_denial() => "deny",
            UnifiedMutationProbeDecision::Rejected(_) => "pending",
        };
        metrics::histogram!("astral_unified_mutation_probe_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_mutation_probe_total", "outcome" => outcome).increment(1);
        decision
    }
}

#[async_trait::async_trait]
impl<R: UnifiedPolicyRepository> sealed::Evaluator<R> for UnifiedPolicyRequest {
    type Output = UnifiedPolicyDecision;

    async fn evaluate_by_engine(&self, engine: &PolicyEngine, repository: &R) -> Self::Output {
        match evaluate(engine, self, repository).await {
            Ok(read) => read.into_decision(),
            Err(decision) => decision,
        }
    }
}

#[cfg(test)]
mod tests;
