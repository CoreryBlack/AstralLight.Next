//! Process-local, deny-only fencing for request-scoped authorization.
//!
//! This is a building block, not a cluster membership, publication, recovery,
//! or authorization proof. The current database and owner rechecks remain
//! mandatory. An adopting owner must establish the complete dependency set,
//! install every affected scope before acknowledging a fence, and release it
//! only after the corresponding authoritative outcome has been reconciled.
//!
//! Readers and writers share one immutable snapshot. A CAS publishes the
//! complete batch, recomputing only local changes on contention. Scope generations are retained
//! after release to detect a fence that opened and closed during a request.
//! Completed operation identities are retained as well: capacity exhaustion
//! fails closed and must be handled by the external owner. A restarted process
//! must reconstruct its state through authoritative recovery before serving.

use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use astral_types::unified_authorization::{
    AuthorizationId, FencePlan, FenceScope, FenceScopes, GovernanceBatch, SessionFenceMaterial,
    SessionFenceScopeKind,
};
use im::OrdMap;
use sha2::{Digest, Sha256};

mod effects;
pub use effects::EffectDrain;
mod generation;
pub use generation::{DeliveryPause, GenerationOwner};
mod registration;
mod serving_view;
pub use serving_view::ServingView;
mod terminal;
pub use registration::LocalDeliveryRegistration;
use registration::{ActiveGroup, RegistrationGroup, RequestRegistration};
pub use terminal::{TerminalGate, TerminalWrite};

const MAX_ACTIVE_REQUESTS: usize = 65_536;
const MAX_SNAPSHOT_RETRIES: usize = 128;
/// A single use cold-recovery observation cannot be installed late.
/// It is discarded when the admitted generation binds its trusted clock.
pub const MAX_RECOVERY_WINDOW: Duration = Duration::from_secs(5);

/// A scope identified by its tenant and owning authorization object.
#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub enum LocalFenceScope {
    RuleSetDirectory {
        tenant: AuthorizationId,
    },
    SdkApplication {
        app: [u8; 32],
    },
    /// Unique user, identity card, credential or login reservation.
    IdentityClaim {
        key: [u8; 32],
    },
    Tenant {
        tenant: AuthorizationId,
    },
    Card {
        tenant: AuthorizationId,
        card: AuthorizationId,
    },
    RuleSet {
        tenant: AuthorizationId,
        rule_set: AuthorizationId,
    },
    /// A shared rule-set change may affect consumers in multiple tenants.
    GlobalRuleSet {
        rule_set: AuthorizationId,
    },
    /// Global session identities survive a card or tenant switch.
    Session {
        session: AuthorizationId,
    },
    /// Refresh-token family revocation can affect multiple sessions.
    SessionFamily {
        family: AuthorizationId,
    },
    /// Credential revocation may invalidate every session of a principal.
    PrincipalSessions {
        user: AuthorizationId,
    },
}

impl LocalFenceScope {
    pub fn identity_card_claim(identity: &[u8; 16]) -> Self {
        Self::IdentityClaim {
            key: Sha256::new()
                .chain_update(b"astral/identity/reservation/v2\0")
                .chain_update([1])
                .chain_update(identity)
                .finalize()
                .into(),
        }
    }
    fn valid(self) -> bool {
        let nonzero = |id: AuthorizationId| id.as_bytes() != &[0; 16];
        match self {
            Self::RuleSetDirectory { tenant } => nonzero(tenant),
            Self::SdkApplication { app } => app != [0; 32],
            Self::IdentityClaim { key } => key != [0; 32],
            Self::Tenant { tenant } => nonzero(tenant),
            Self::Card { tenant, card } => nonzero(tenant) && nonzero(card),
            Self::RuleSet { tenant, rule_set } => nonzero(tenant) && nonzero(rule_set),
            Self::GlobalRuleSet { rule_set } => nonzero(rule_set),
            Self::Session { session } => nonzero(session),
            Self::SessionFamily { family } => nonzero(family),
            Self::PrincipalSessions { user } => nonzero(user),
        }
    }

    fn tenant(self) -> Option<AuthorizationId> {
        match self {
            Self::RuleSetDirectory { tenant }
            | Self::Tenant { tenant }
            | Self::Card { tenant, .. }
            | Self::RuleSet { tenant, .. } => Some(tenant),
            Self::IdentityClaim { .. }
            | Self::SdkApplication { .. }
            | Self::GlobalRuleSet { .. }
            | Self::Session { .. }
            | Self::SessionFamily { .. }
            | Self::PrincipalSessions { .. } => None,
        }
    }
}

#[derive(Clone, Default)]
struct Entry {
    generation: u64,
    operations: BTreeSet<AuthorizationId>,
}

#[derive(Clone, Copy)]
struct GenerationHold {
    installation: Option<[u8; 32]>,
    digest: [u8; 32],
    proposal: Option<[u8; 32]>,
    // Local monotonic time only, never compared with another process.
    cut: Instant,
}

#[derive(Clone, Default)]
struct State {
    effects: effects::Effects,
    // Installed once. Its sole typed handle never pins a historical version.
    view: Option<Arc<dyn std::any::Any + Send + Sync>>,
    isolated: bool,
    // Odd while voting continues but a current control prefix is unknown.
    // It must never invalidate the installed root or authenticate an old reader.
    delivery_epoch: u64,
    node_generation: u64,
    recovery_deadline: Option<Instant>,
    qualification: Option<Arc<dyn Fn() -> Option<Instant> + Send + Sync>>,
    holds: OrdMap<AuthorizationId, GenerationHold>,
    // Coalesced hints only. One entry per held operation, removed by
    // the generation consumer or by the operation's disposition.
    changed_sources: im::OrdSet<AuthorizationId>,
    prepared: OrdMap<AuthorizationId, (u64, [u8; 32])>,

    owner_generation: u64,
    scopes: OrdMap<LocalFenceScope, Entry>,
    operations: OrdMap<AuthorizationId, Operation>,
    active_requests: OrdMap<u64, Arc<ActiveGroup>>,
    by_scope: OrdMap<(LocalFenceScope, u64), Arc<ActiveGroup>>,
}

impl State {
    fn active(&self) -> impl Iterator<Item = (&u64, &[LocalFenceScope])> {
        // Pair the already published barrier with register-before-recheck.
        std::sync::atomic::fence(Ordering::SeqCst);
        self.active_requests
            .iter()
            .filter(|(_, group)| group.active())
            .map(|(id, group)| (id, group.scopes.as_ref()))
    }

    fn service_deadline(&self) -> Option<Instant> {
        match &self.qualification {
            Some(bound) => bound(),
            None => self.recovery_deadline,
        }
    }
}

#[derive(Clone)]
struct Operation {
    digest: [u8; 32],
    scopes: Vec<LocalFenceScope>,
    state: OperationState,
    attempt: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OperationState {
    Active,
    RolledBack,
    Completed,
}

/// The scope set implied by a structurally validated governance batch. It is
/// still a candidate: policy admission, durable identity and all writer and
/// node coverage must be established by their respective owners.
pub struct LocalGovernanceFencePlan {
    operation: AuthorizationId,
    digest: [u8; 32],
    scopes: Vec<LocalFenceScope>,
}

impl LocalGovernanceFencePlan {
    pub fn from_batch(batch: &GovernanceBatch) -> Result<Self, LocalFenceError> {
        let shared = FenceScopes::from_batch(batch).map_err(|_| LocalFenceError::Invalid)?;
        Self::from_parts(batch.batch_id(), *batch.digest(), &shared)
    }

    /// Derive a local deny-only plan from recovered distributed material.
    /// This constructor does not verify signatures, persistence or completeness;
    /// its caller must do so before using the result for recovery.
    pub fn from_fence_plan(plan: &FencePlan) -> Result<Self, LocalFenceError> {
        Self::from_parts(plan.batch_id(), *plan.batch_digest(), plan.scopes())
    }

    fn from_parts(
        operation: AuthorizationId,
        digest: [u8; 32],
        shared: &FenceScopes,
    ) -> Result<Self, LocalFenceError> {
        let mut scopes = BTreeSet::new();
        for shared_scope in shared.items() {
            let scope = match *shared_scope {
                FenceScope::Card { tenant, card } => LocalFenceScope::Card { tenant, card },
                FenceScope::SharedRuleSet { rule_set } => {
                    LocalFenceScope::GlobalRuleSet { rule_set }
                }
            };
            if !scope.valid() {
                return Err(LocalFenceError::Invalid);
            }
            scopes.insert(scope);
        }
        if scopes.is_empty() || operation.as_bytes() == &[0; 16] || digest == [0; 32] {
            return Err(LocalFenceError::Invalid);
        }
        Ok(Self {
            operation,
            digest,
            scopes: scopes.into_iter().collect(),
        })
    }

    pub fn operation(&self) -> AuthorizationId {
        self.operation
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn scopes(&self) -> &[LocalFenceScope] {
        &self.scopes
    }
}

/// Exact local request scopes derived from one session-lifecycle plan. This
/// conversion checks structural integrity but is not signature verification,
/// authorization, a durable barrier, or evidence that any node drained.
pub struct LocalSessionFencePlan {
    operation: AuthorizationId,
    digest: [u8; 32],
    scopes: Vec<LocalFenceScope>,
}

#[derive(Clone, Copy)]
struct RecoveryPlanRef<'a> {
    operation: AuthorizationId,
    digest: [u8; 32],
    scopes: &'a [LocalFenceScope],
}

fn recovery_plan_refs<'a>(
    governance: &'a [LocalGovernanceFencePlan],
    sessions: &'a [LocalSessionFencePlan],
) -> Vec<RecoveryPlanRef<'a>> {
    governance
        .iter()
        .map(|plan| RecoveryPlanRef {
            operation: plan.operation,
            digest: plan.digest,
            scopes: &plan.scopes,
        })
        .chain(sessions.iter().map(|plan| RecoveryPlanRef {
            operation: plan.operation,
            digest: plan.digest,
            scopes: &plan.scopes,
        }))
        .collect()
}

impl LocalSessionFencePlan {
    pub fn from_material(material: &SessionFenceMaterial) -> Result<Self, LocalFenceError> {
        let scopes = material.scopes().map_err(|_| LocalFenceError::Invalid)?;
        let mut local = BTreeSet::new();
        for scope in scopes {
            let local_scope = match scope.kind() {
                SessionFenceScopeKind::Session => LocalFenceScope::Session {
                    session: scope.id(),
                },
                SessionFenceScopeKind::SessionFamily => {
                    LocalFenceScope::SessionFamily { family: scope.id() }
                }
                SessionFenceScopeKind::PrincipalSessions => {
                    LocalFenceScope::PrincipalSessions { user: scope.id() }
                }
            };
            if !local_scope.valid() || !local.insert(local_scope) {
                return Err(LocalFenceError::Invalid);
            }
        }
        let digest = material.digest().map_err(|_| LocalFenceError::Invalid)?;
        if local.is_empty() || digest == [0; 32] {
            return Err(LocalFenceError::Invalid);
        }
        Ok(Self {
            operation: material.operation_id(),
            digest,
            scopes: local.into_iter().collect(),
        })
    }

    pub fn operation(&self) -> AuthorizationId {
        self.operation
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn scopes(&self) -> &[LocalFenceScope] {
        &self.scopes
    }
}

/// A local observation only; this is never an authorization or durable proof.
#[derive(Clone, Debug)]
pub struct LocalFenceObservation {
    owner: Arc<()>,
    delivery_epoch: u64,
    node_generation: u64,
    service_deadline: Option<Instant>,
    scopes: Arc<[(LocalFenceScope, u64)]>,
    registration: Arc<RequestRegistration>,
    owned_operation: Option<OwnedFenceStamp>,
    // Only a dispute view can name a set of already drained restrictions.
    // This field is never set on an ordinary read or mutation.
    review: Option<Arc<BTreeSet<AuthorizationId>>>,
}

impl LocalFenceObservation {
    /// The exact expanded read set, including negative and shared dependencies.
    pub fn dependencies(&self) -> &[(LocalFenceScope, u64)] {
        &self.scopes
    }
    /// Deadline captured by this observation, not a readiness or lease proof.
    pub fn service_deadline(&self) -> Option<Instant> {
        self.service_deadline
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedFenceStamp {
    operation: AuthorizationId,
    digest: [u8; 32],
    attempt: u64,
}

impl PartialEq for LocalFenceObservation {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner)
            && self.node_generation == other.node_generation
            && self.delivery_epoch == other.delivery_epoch
            && self.service_deadline == other.service_deadline
            && self.scopes == other.scopes
            && Arc::ptr_eq(&self.registration, &other.registration)
            && self.review == other.review
            && self.owned_operation == other.owned_operation
    }
}
impl Eq for LocalFenceObservation {}

/// Local checkpoint only; independent database and membership proof is still required.
#[derive(Clone)]
pub struct LocalRecoveryCheckpoint {
    owner: Arc<()>,
    node_generation: u64,
    captured_at: Instant,
}

impl LocalRecoveryCheckpoint {
    /// Each isolation invalidates local observations, even when no durable
    /// membership transition took place.
    pub fn next_local_generation(&self) -> Result<u64, LocalFenceError> {
        self.node_generation
            .checked_add(1)
            .ok_or(LocalFenceError::Capacity)
    }
}

/// A local, isolated observation for a restored plan. It is deliberately
/// separate from a serving node's drain evidence and conveys no admission.
pub struct LocalRecoveryDrainEvidence {
    owner: Arc<()>,
    node_generation: u64,
    operation: AuthorizationId,
    batch_digest: [u8; 32],
    plan_digest: [u8; 32],
    attempt: u64,
    digest: [u8; 32],
    next_live_digest: [u8; 32],
}

impl LocalRecoveryDrainEvidence {
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    /// Expected normal drain digest only if the exact checkpoint is released
    /// by advancing the local node generation once, with this plan retained.
    /// It is not evidence that service has been admitted.
    pub fn next_live_digest(&self) -> &[u8; 32] {
        &self.next_live_digest
    }
}

/// Short-lived comparison baseline for the trusted publisher. The persistent
/// map shares unchanged entries and is dropped as soon as installation ends.
pub struct MemoryCheckpoint {
    snapshot_owner: Arc<()>,
    delivery_epoch: u64,
    generation: u64,
    owner: u64,
    scopes: OrdMap<LocalFenceScope, Entry>,
    deadline: Instant,
}

pub struct MemoryStamp {
    group: Arc<RegistrationGroup>,
    requested: Box<[LocalFenceScope]>,
    generation: u64,
    owner: u64,
    scopes: Arc<[(LocalFenceScope, u64)]>,
    pub(crate) deadline: Instant,
}

impl LocalRequestFence {
    /// Compare a complete, externally authenticated inventory of PUBLISHED
    /// plans against one live local generation. Governance must be applied.
    /// A restarted service may still keep the exact retired session scopes
    /// fenced. Require *all* those local overlays, without ever releasing them
    /// or claiming recovery completed. Each image separately seals the real
    /// session, family and principal, including on the response path.
    pub fn published_scopes_protected(
        &self,
        governance: &[LocalGovernanceFencePlan],
        sessions: &[LocalSessionFencePlan],
    ) -> bool {
        if !self.require_generation
            || self.writer_unavailable()
            || governance.len().saturating_add(sessions.len()) > self.max_operations
        {
            return false;
        }
        let state = self.snapshot.load();
        let mut seen = BTreeSet::new();
        let mut checked =
            |operation: AuthorizationId, digest: [u8; 32], scopes: &[LocalFenceScope]| {
                if !seen.insert(operation) {
                    return None;
                }
                let current = state.operations.get(&operation)?;
                (current.digest == digest && current.scopes == scopes).then_some(current.state)
            };
        !state.isolated
            && self.qualified(&state)
            && governance.iter().all(|plan| {
                checked(plan.operation, plan.digest, &plan.scopes)
                    == Some(OperationState::Completed)
            })
            && sessions.iter().all(|plan| {
                match checked(plan.operation, plan.digest, &plan.scopes) {
                    Some(OperationState::Completed) => true,
                    Some(OperationState::Active) => {
                        !plan.scopes.is_empty()
                            && plan.scopes.iter().all(|scope| {
                                state
                                    .scopes
                                    .get(scope)
                                    .is_some_and(|entry| entry.operations.contains(&plan.operation))
                            })
                    }
                    _ => false,
                }
            })
            && !self.writer_unavailable()
    }

    pub fn memory_checkpoint(&self) -> Option<MemoryCheckpoint> {
        self.checkpoint_in(&self.snapshot.load())
    }

    fn checkpoint_in(&self, state: &State) -> Option<MemoryCheckpoint> {
        if !self.require_generation
            || self.writer_unavailable()
            || state.isolated
            || !self.qualified(state)
        {
            return None;
        }
        Some(MemoryCheckpoint {
            snapshot_owner: self.owner.clone(),
            delivery_epoch: state.delivery_epoch,
            generation: state.node_generation,
            owner: state.owner_generation,
            scopes: state.scopes.clone(),
            deadline: state.service_deadline()?,
        })
    }

    /// Re-enter an exact set of scopes after installing a durable image.
    /// A checkpoint cannot grant service. Observe current admission.
    pub fn observe_since(
        &self,
        checkpoint: &MemoryCheckpoint,
        scopes: &[LocalFenceScope],
    ) -> Option<LocalFenceObservation> {
        self.observe_since_inner(checkpoint, scopes, false)
    }

    /// Observe an installed image without reserving delivery. A later
    /// delivery must acquire its own registration and recheck the observation.
    pub(crate) fn observe_since_pending(
        &self,
        checkpoint: &MemoryCheckpoint,
        scopes: &[LocalFenceScope],
    ) -> Option<LocalFenceObservation> {
        self.observe_since_inner(checkpoint, scopes, true)
    }

    fn observe_since_inner(
        &self,
        checkpoint: &MemoryCheckpoint,
        scopes: &[LocalFenceScope],
        pending: bool,
    ) -> Option<LocalFenceObservation> {
        if !Arc::ptr_eq(&checkpoint.snapshot_owner, &self.owner) {
            return None;
        }
        let observed = if pending {
            self.observe_pending(scopes).ok()?
        } else {
            self.observe(scopes).ok()?
        };
        let current = self.snapshot.load();
        if current.node_generation != checkpoint.generation
            || current.owner_generation != checkpoint.owner
            || (!pending
                && (checkpoint.delivery_epoch != observed.delivery_epoch
                    || Instant::now() >= checkpoint.deadline))
        {
            return None;
        }
        for (scope, generation) in observed.scopes.iter() {
            let prior = checkpoint.scopes.get(scope);
            if prior.is_some_and(|e| !e.operations.is_empty())
                || prior.map_or(0, |e| e.generation) != *generation
            {
                return None;
            }
        }
        self.recheck(&observed).ok()?;
        Some(observed)
    }

    pub fn seal_memory(
        &self,
        checkpoint: MemoryCheckpoint,
        scopes: &[LocalFenceScope],
    ) -> Option<MemoryStamp> {
        // Reuse the canonical scope expansion, including tenant and global
        // rule-set dependencies. Never pin an active request for the slot TTL.
        if !Arc::ptr_eq(&checkpoint.snapshot_owner, &self.owner) {
            return None;
        }
        let observed = self.observe(scopes).ok()?;
        if observed.delivery_epoch != checkpoint.delivery_epoch {
            return None;
        }
        for (scope, generation) in observed.scopes.iter() {
            let prior = checkpoint.scopes.get(scope);
            if prior.is_some_and(|e| !e.operations.is_empty())
                || prior.map_or(0, |e| e.generation) != *generation
            {
                return None;
            }
        }
        let stamp = MemoryStamp {
            group: observed.registration.group.clone(),
            requested: scopes.into(),
            generation: checkpoint.generation,
            owner: checkpoint.owner,
            deadline: checkpoint.deadline.min(observed.service_deadline?),
            scopes: observed.scopes.clone(),
        };
        (self.memory_service_deadline(&stamp).is_some() && Instant::now() < stamp.deadline)
            .then_some(stamp)
    }

    /// Only a negative check for an already issued, process-local token.
    /// A different boot, seal, scope, or intervening Cut makes it stale.
    /// The evaluating engine still registers the complete action read set.
    pub fn stamp_current(&self, stamp: &MemoryStamp, scopes: &[LocalFenceScope]) -> bool {
        stamp.group.belongs_to(&self.snapshot)
            && stamp.requested.as_ref() == scopes
            && self
                .memory_service_deadline(stamp)
                .is_some_and(|d| d > Instant::now())
    }

    pub(crate) fn observe_memory(
        &self,
        stamp: &MemoryStamp,
        scopes: &[LocalFenceScope],
    ) -> Result<LocalFenceObservation, LocalFenceError> {
        if !stamp.group.belongs_to(&self.snapshot) || stamp.requested.as_ref() != scopes {
            return Err(LocalFenceError::Changed);
        }
        let registration = stamp.group.enter()?;
        std::sync::atomic::fence(Ordering::SeqCst);
        let (deadline, delivery_epoch) = self
            .memory_eligibility(stamp)
            .ok_or(LocalFenceError::Blocked)?;
        let observed = LocalFenceObservation {
            owner: self.owner.clone(),
            node_generation: stamp.generation,
            delivery_epoch,
            service_deadline: Some(deadline),
            scopes: stamp.scopes.clone(),
            registration,
            owned_operation: None,
            review: None,
        };
        self.recheck(&observed)?;
        Ok(observed)
    }

    pub(crate) fn memory_service_deadline(&self, stamp: &MemoryStamp) -> Option<Instant> {
        self.memory_eligibility(stamp).map(|(deadline, _)| deadline)
    }
    // Capture the time horizon and the delivery epoch from the same view.
    fn memory_eligibility(&self, stamp: &MemoryStamp) -> Option<(Instant, u64)> {
        let state = self.snapshot.load();
        let deadline = state.service_deadline()?;
        (!self.writer_unavailable()
            && !state.isolated
            && self.qualified(&state)
            && state.delivery_epoch & 1 == 0
            && state.node_generation == stamp.generation
            && state.owner_generation == stamp.owner
            && stamp.scopes.iter().all(|(scope, generation)| {
                let entry = state.scopes.get(scope);
                entry.is_none_or(|e| e.operations.is_empty())
                    && entry.map_or(0, |e| e.generation) == *generation
            })
            && !self.writer_unavailable())
        .then_some((deadline, state.delivery_epoch))
    }
}

/// Receipt of a single isolated recovery. It is invalidated by isolation and is not
/// an external membership, content, broker or writer proof.
pub struct RecoveredGeneration {
    owner: Arc<()>,
    node_generation: u64,
    owner_generation: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LocalFenceBegin {
    Opened(LocalFenceLease),
    AlreadyOpen,
}

/// Non-cloneable capability for one local attempt. Dropping it does not close
/// a fence: a timeout or unknown COMMIT must leave the scope fenced.
#[derive(Debug)]
pub struct LocalFenceLease {
    owner: Arc<()>,
    operation: AuthorizationId,
    digest: [u8; 32],
    attempt: u64,
}

/// A scoped policy-evaluation capability. It deliberately exposes no method
/// to abort, finish, or otherwise release the installed fence.
#[derive(Clone)]
pub struct LocalFenceEvaluationPermit {
    lease: Arc<LocalFenceLease>,
    plan_digest: [u8; 32],
}

impl LocalFenceEvaluationPermit {
    pub(crate) fn lease(&self) -> Arc<LocalFenceLease> {
        Arc::clone(&self.lease)
    }
}

/// A process-local drain observation, not a durable or remote acknowledgement.
/// It remains valid only while the exact operation and node generation remain
/// active and no affected request is registered.
pub struct LocalDrainEvidence {
    owner: Arc<()>,
    operation: AuthorizationId,
    batch_digest: [u8; 32],
    attempt: u64,
    node_generation: u64,
    service_deadline: Option<Instant>,
    plan_digest: [u8; 32],
    evidence_digest: [u8; 32],
}

impl LocalDrainEvidence {
    pub fn node_generation(&self) -> u64 {
        self.node_generation
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
}

/// Local request-drain evidence for one session-lifecycle plan. The node
/// owner must recheck it, authenticate its own identity and durably record a
/// matching acknowledgement; this value does not prove those operations.
pub struct LocalSessionDrainEvidence {
    owner: Arc<()>,
    operation: AuthorizationId,
    plan_digest: [u8; 32],
    attempt: u64,
    node_generation: u64,
    service_deadline: Option<Instant>,
    evidence_digest: [u8; 32],
}

impl LocalSessionDrainEvidence {
    pub fn node_generation(&self) -> u64 {
        self.node_generation
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
}

impl PartialEq for LocalFenceLease {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner)
            && self.operation == other.operation
            && self.digest == other.digest
            && self.attempt == other.attempt
    }
}
impl Eq for LocalFenceLease {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalFenceOperation {
    Missing,
    Active,
    RolledBack,
    Completed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LocalFenceError {
    #[error("invalid scope, operation, or empty dependency set")]
    Invalid,
    #[error("node is isolated or a required scope is changing")]
    Blocked,
    #[error("operation identity is already bound to different scopes")]
    Conflict,
    #[error("unknown operation or fence has changed")]
    Changed,
    #[error("fence capacity or generation is exhausted")]
    Capacity,
    #[error("local fence writer is unavailable")]
    Unavailable,
}

/// One process-local fence registry. Its state must not be used to claim that
/// remote nodes are fenced, or that a database mutation is durable.
pub struct LocalRequestFence {
    // One generation consumer. Notifications may coalesce: the exact
    // operation state is always read back from the immutable view.
    source_ready: tokio::sync::Notify,
    terminal: Arc<TerminalGate>,
    owner: Arc<()>,
    boot_nonce: [u8; 16],
    snapshot: Arc<ArcSwap<State>>,
    writer_failed: AtomicBool,
    next_request_id: AtomicU64,
    max_scopes: usize,
    max_operations: usize,
    require_generation: bool,
}

impl LocalRequestFence {
    /// Starts isolated. Explicit external reconciliation is required before a
    /// caller may mark the local registry ready for observation.
    pub fn new(max_scopes: usize, max_operations: usize) -> Result<Self, LocalFenceError> {
        if max_scopes == 0 || max_operations == 0 {
            return Err(LocalFenceError::Invalid);
        }
        Ok(Self {
            source_ready: tokio::sync::Notify::new(),
            terminal: Arc::default(),
            owner: Arc::new(()),
            boot_nonce: *uuid::Uuid::new_v4().as_bytes(),
            snapshot: Arc::new(ArcSwap::from_pointee(State {
                isolated: true,
                ..State::default()
            })),
            writer_failed: AtomicBool::new(false),
            next_request_id: AtomicU64::new(1),
            max_scopes,
            max_operations,
            require_generation: false,
        })
    }

    /// Construct a deny-only fence whose service lifetime is also bounded by
    /// a short monotonic deadline. This alone does not issue a service permit:
    /// the caller must independently verify writer, membership and continuity.
    pub fn new_generation_bound(
        max_scopes: usize,
        max_operations: usize,
    ) -> Result<Self, LocalFenceError> {
        let mut fence = Self::new(max_scopes, max_operations)?;
        fence.require_generation = true;
        Ok(fence)
    }

    /// Whether delivery requires a current generation and trusted horizon.
    pub fn requires_generation(&self) -> bool {
        self.require_generation
    }

    fn qualified(&self, state: &State) -> bool {
        !self.require_generation
            || state
                .service_deadline()
                .is_some_and(|deadline| Instant::now() < deadline)
    }

    fn recovery_limit(
        observed_at: Instant,
        valid_for: Duration,
    ) -> Result<Instant, LocalFenceError> {
        let now = Instant::now();
        if valid_for.is_zero() || valid_for > MAX_RECOVERY_WINDOW || observed_at > now {
            return Err(LocalFenceError::Invalid);
        }
        let deadline = observed_at
            .checked_add(valid_for)
            .ok_or(LocalFenceError::Invalid)?;
        if deadline <= now {
            return Err(LocalFenceError::Blocked);
        }
        Ok(deadline)
    }

    /// Install a bounded candidate deadline against the exact isolated
    /// checkpoint. `observed_at` must precede the external proof acquisition;
    /// this method cannot validate that proof or clear isolation.
    pub fn install_recovery_window(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
        observed_at: Instant,
        valid_for: Duration,
    ) -> Result<(), LocalFenceError> {
        if !self.require_generation
            || !Arc::ptr_eq(&self.owner, &checkpoint.owner)
            || observed_at < checkpoint.captured_at
        {
            return Err(LocalFenceError::Invalid);
        }
        let deadline = Self::recovery_limit(observed_at, valid_for)?;
        self.transform(|next| {
            if !next.isolated || next.node_generation != checkpoint.node_generation {
                return Err(LocalFenceError::Changed);
            }
            if Instant::now() >= deadline {
                return Err(LocalFenceError::Blocked);
            }
            next.recovery_deadline = Some(deadline);

            Ok(())
        })?;
        metrics::counter!("astral_local_recovery_window_installed_total").increment(1);
        Ok(())
    }

    /// Local continuity check only; this does not establish membership,
    /// external ownership or a current database observation.
    pub fn recovery_is_current(&self, epoch: &RecoveredGeneration) -> bool {
        if !self.require_generation
            || !Arc::ptr_eq(&self.owner, &epoch.owner)
            || self.writer_unavailable()
        {
            return false;
        }
        let state = self.snapshot.load();
        !state.isolated
            && state.node_generation == epoch.node_generation
            && state.owner_generation == epoch.owner_generation
            && self.qualified(&state)
            && !self.writer_unavailable()
    }

    /// Convert an expired candidate deadline into local isolation.
    /// Readers already fail closed without waiting for this maintenance step.
    pub fn isolate_on_qualification_loss(&self) -> Result<bool, LocalFenceError> {
        if !self.require_generation {
            return Ok(false);
        }
        let current = self.snapshot.load();
        if current.isolated || self.qualified(&current) {
            return Ok(false);
        }
        drop(current);
        let _cut = self.cut()?;
        let expired = self
            .transform(|next| {
                if next.isolated || self.qualified(next) {
                    return Ok(false);
                }
                next.isolated = true;
                next.qualification = None;
                next.recovery_deadline = None;

                let Some(generation) = next.node_generation.checked_add(1) else {
                    self.writer_failed.store(true, Ordering::Release);
                    return Err(LocalFenceError::Capacity);
                };
                next.node_generation = generation;
                Ok(true)
            })
            .inspect_err(|_| {
                self.writer_failed.store(true, Ordering::Release);
            })?;
        if !expired {
            return Ok(false);
        }
        metrics::counter!("astral_local_qualification_lost_total").increment(1);
        Ok(true)
    }

    /// Locally isolate the node, invalidating every outstanding observation.
    pub fn isolate(&self) -> Result<(), LocalFenceError> {
        let _cut = self.cut()?;
        self.transform(|next| {
            next.qualification = None;
            next.recovery_deadline = None;

            // Even an already-isolated node may have experienced a new failure.
            let Some(generation) = next.node_generation.checked_add(1) else {
                return Err(LocalFenceError::Capacity);
            };
            next.node_generation = generation;
            next.isolated = true;
            Ok(())
        })
        .inspect_err(|_| {
            self.writer_failed.store(true, Ordering::Release);
        })
    }

    /// Capture the local state before the external recovery owner starts.
    pub fn recovery_checkpoint(&self) -> Result<LocalRecoveryCheckpoint, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if !state.isolated {
            return Err(LocalFenceError::Conflict);
        }
        Ok(LocalRecoveryCheckpoint {
            owner: Arc::clone(&self.owner),
            node_generation: state.node_generation,
            captured_at: Instant::now(),
        })
    }

    /// Observe continuity of one delivery on this particular fence. Isolation
    /// and recovery both advance this value even if the node rejoins before
    /// the next observation. It cannot grant access or stand in for a drain.
    pub fn delivery_generation(&self) -> Result<u64, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if state.isolated || !self.qualified(&state) || self.writer_unavailable() {
            return Err(LocalFenceError::Blocked);
        }
        Ok(state.node_generation)
    }

    /// Local state observation only; it is not service readiness or proof of
    /// membership, broker connectivity, or database reconciliation.
    pub fn is_isolated(&self) -> Result<bool, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let isolated = self.snapshot.load().isolated;
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(isolated)
    }

    /// A non-mutating check only. Callers cannot use it as an atomic release
    /// of isolation or as evidence of database and membership recovery.
    pub fn recovery_checkpoint_is_current(&self, checkpoint: &LocalRecoveryCheckpoint) -> bool {
        if self.writer_unavailable() || !Arc::ptr_eq(&self.owner, &checkpoint.owner) {
            return false;
        }
        let state = self.snapshot.load();
        state.isolated
            && state.node_generation == checkpoint.node_generation
            && !self.writer_unavailable()
    }

    /// Check that every registered request from before isolation has exited.
    /// Isolation prevents new registrations; the checkpoint invalidates this
    /// observation if isolation or the restored fences change. This covers
    /// only requests that retain their registration through their side effects.
    pub fn recovery_requests_drained(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
    ) -> Result<bool, LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &checkpoint.owner) {
            return Err(LocalFenceError::Changed);
        }
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if !state.isolated || state.node_generation != checkpoint.node_generation {
            return Err(LocalFenceError::Changed);
        }
        let drained = state.effects.pending.is_empty() && state.active().next().is_none();
        if !self.recovery_checkpoint_is_current(checkpoint) {
            return Err(LocalFenceError::Changed);
        }
        Ok(drained)
    }

    /// Compare the complete locally active operation set with an already
    /// verified durable snapshot while isolated. Extra local operations are
    /// rejected as well as missing ones: their outcome must be reconciled by
    /// their owner before this observation can be used for node recovery.
    /// This is a local equality check, not authority or permission to serve.
    pub fn recovery_active_plans_match(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
        plans: &[LocalGovernanceFencePlan],
    ) -> Result<bool, LocalFenceError> {
        self.recovery_mixed_active_plans_match(checkpoint, plans, &[])
    }

    /// Compare one exact union of independently verified governance and
    /// session plans. This remains an isolated local check, not READY proof.
    pub fn recovery_mixed_active_plans_match(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
        governance: &[LocalGovernanceFencePlan],
        sessions: &[LocalSessionFencePlan],
    ) -> Result<bool, LocalFenceError> {
        let plans = recovery_plan_refs(governance, sessions);
        if !Arc::ptr_eq(&self.owner, &checkpoint.owner) {
            return Err(LocalFenceError::Changed);
        }
        if plans.len() > self.max_operations {
            return Err(LocalFenceError::Capacity);
        }
        let mut seen = BTreeSet::new();
        if plans.iter().any(|plan| {
            plan.operation.as_bytes() == &[0; 16]
                || plan.digest == [0; 32]
                || plan.scopes.is_empty()
                || plan.scopes.iter().any(|scope| !scope.valid())
                || !seen.insert(plan.operation)
        }) {
            return Err(LocalFenceError::Invalid);
        }
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if !state.isolated || state.node_generation != checkpoint.node_generation {
            return Err(LocalFenceError::Changed);
        }
        let matches = state
            .operations
            .iter()
            .filter(|(_, operation)| operation.state == OperationState::Active)
            .count()
            == plans.len()
            && plans.iter().all(|expected| {
                state
                    .operations
                    .get(&expected.operation)
                    .is_some_and(|actual| {
                        actual.state == OperationState::Active
                            && actual.digest == expected.digest
                            && actual.scopes.as_slice() == expected.scopes
                            && expected.scopes.iter().all(|scope| {
                                state.scopes.get(scope).is_some_and(|entry| {
                                    entry.generation > 0
                                        && entry.operations.contains(&expected.operation)
                                })
                            })
                    })
            })
            && state.scopes.iter().all(|(scope, entry)| {
                entry.operations.iter().all(|operation| {
                    state.operations.get(operation).is_some_and(|actual| {
                        actual.state == OperationState::Active && actual.scopes.contains(scope)
                    })
                })
            });
        if !self.recovery_checkpoint_is_current(checkpoint) {
            return Err(LocalFenceError::Changed);
        }
        Ok(matches)
    }

    /// Observe one exact restored plan after all pre-isolation registrations
    /// have drained. The caller must hold and verify the complete durable
    /// barrier snapshot and recheck this observation before publishing it.
    pub fn recovery_drain_evidence(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
        plan: &FencePlan,
    ) -> Result<LocalRecoveryDrainEvidence, LocalFenceError> {
        if !self.recovery_requests_drained(checkpoint)? {
            return Err(LocalFenceError::Blocked);
        }
        let expected = LocalGovernanceFencePlan::from_fence_plan(plan)?;
        let state = self.snapshot.load();
        if !state.isolated || state.node_generation != checkpoint.node_generation {
            return Err(LocalFenceError::Changed);
        }
        let entry = state
            .operations
            .get(&expected.operation)
            .ok_or(LocalFenceError::Changed)?;
        if entry.state != OperationState::Active
            || entry.digest != expected.digest
            || entry.scopes != expected.scopes
            || state.active().next().is_some()
        {
            return Err(LocalFenceError::Changed);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/local-recovery-drain/1\0");
        hash.update(self.boot_nonce);
        hash.update(plan.digest());
        hash.update(expected.operation.as_bytes());
        hash.update(expected.digest);
        hash.update(entry.attempt.to_be_bytes());
        hash.update(state.node_generation.to_be_bytes());
        let next_generation = state
            .node_generation
            .checked_add(1)
            .filter(|value| *value < u64::MAX)
            .ok_or(LocalFenceError::Capacity)?;
        let next_live_digest = self.local_drain_digest(
            plan,
            expected.operation,
            expected.digest,
            entry.attempt,
            next_generation,
        );
        let evidence = LocalRecoveryDrainEvidence {
            owner: Arc::clone(&self.owner),
            node_generation: state.node_generation,
            operation: expected.operation,
            batch_digest: expected.digest,
            plan_digest: *plan.digest(),
            attempt: entry.attempt,
            digest: hash.finalize().into(),
            next_live_digest,
        };
        drop(state);
        self.recheck_recovery_drain_evidence(checkpoint, plan, &evidence)?;
        Ok(evidence)
    }

    pub fn recheck_recovery_drain_evidence(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
        plan: &FencePlan,
        evidence: &LocalRecoveryDrainEvidence,
    ) -> Result<(), LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &evidence.owner)
            || evidence.node_generation != checkpoint.node_generation
            || evidence.operation != plan.batch_id()
            || &evidence.batch_digest != plan.batch_digest()
            || &evidence.plan_digest != plan.digest()
        {
            return Err(LocalFenceError::Changed);
        }
        if !self.recovery_requests_drained(checkpoint)? {
            return Err(LocalFenceError::Blocked);
        }
        let expected = LocalGovernanceFencePlan::from_fence_plan(plan)?;
        let state = self.snapshot.load();
        let entry = state
            .operations
            .get(&evidence.operation)
            .ok_or(LocalFenceError::Changed)?;
        if !state.isolated
            || state.node_generation != evidence.node_generation
            || state.active().next().is_some()
            || entry.state != OperationState::Active
            || entry.digest != evidence.batch_digest
            || entry.attempt != evidence.attempt
            || entry.scopes != expected.scopes
            || !self.recovery_checkpoint_is_current(checkpoint)
        {
            return Err(LocalFenceError::Changed);
        }
        Ok(())
    }

    /// Clear isolation after the caller supplies a durable completion bound to
    /// this checkpoint. The caller must prove database membership, content
    /// equality, request drain and exclusive ownership outside this method;
    /// this transition is rejected for any stale checkpoint or generation.
    pub fn record_recovery_completed(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
        next_node_generation: u64,
        reconciled_digest: &[u8; 32],
    ) -> Result<RecoveredGeneration, LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &checkpoint.owner)
            || *reconciled_digest == [0; 32]
            || next_node_generation != checkpoint.next_local_generation()?
        {
            return Err(LocalFenceError::Changed);
        }
        let epoch = self.transform(|next| {
            if !next.isolated
                || next.node_generation != checkpoint.node_generation
                || next.active().next().is_some()
                || !self.qualified(next)
            {
                return Err(LocalFenceError::Blocked);
            }
            next.node_generation = next_node_generation;
            next.isolated = false;
            next.owner_generation = next
                .owner_generation
                .checked_add(1)
                .ok_or(LocalFenceError::Capacity)?;
            let epoch = RecoveredGeneration {
                owner: Arc::clone(&self.owner),
                node_generation: next.node_generation,
                owner_generation: next.owner_generation,
            };
            Ok(epoch)
        })?;
        metrics::counter!("astral_local_verified_recovery_release_total").increment(1);
        Ok(epoch)
    }

    /// Test fixture only: simulate an externally verified recovery without
    /// proving database, membership or content reconciliation. Production
    /// recovery needs its own evidence-bound admission and release protocol.
    #[cfg(any(test, feature = "test-support"))]
    pub fn record_externally_reconciled(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
    ) -> Result<(), LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &checkpoint.owner) {
            return Err(LocalFenceError::Changed);
        }
        self.transform(|next| {
            if !next.isolated || next.node_generation != checkpoint.node_generation {
                return Err(LocalFenceError::Changed);
            }
            if !self.qualified(next) {
                return Err(LocalFenceError::Blocked);
            }
            next.node_generation = next
                .node_generation
                .checked_add(1)
                .ok_or(LocalFenceError::Capacity)?;
            next.isolated = false;
            Ok(())
        })
    }

    /// Atomically install a complete externally verified batch of pending
    /// plans while this process remains isolated. This only publishes local
    /// deny-only fences: it does not verify the database snapshot, content
    /// equality, in-flight effects, membership or release service admission.
    /// The caller must retain the authoritative snapshot lock during this call
    /// and independently fence subsequent changes before considering recovery.
    pub fn restore_plans_while_isolated(
        &self,
        plans: &[LocalGovernanceFencePlan],
    ) -> Result<(), LocalFenceError> {
        self.restore_mixed_plans_while_isolated(plans, &[])
    }

    /// Atomically install both independently verified fence families while
    /// isolated. Cross-family operation identity reuse is rejected.
    pub fn restore_mixed_plans_while_isolated(
        &self,
        governance: &[LocalGovernanceFencePlan],
        sessions: &[LocalSessionFencePlan],
    ) -> Result<(), LocalFenceError> {
        let plans = recovery_plan_refs(governance, sessions);
        let mut seen = BTreeSet::new();
        if plans.len() > self.max_operations
            || plans.iter().any(|plan| !seen.insert(plan.operation))
        {
            return Err(LocalFenceError::Invalid);
        }
        self.transform(|next| {
            if !next.isolated {
                return Err(LocalFenceError::Conflict);
            }
            for plan in &plans {
                if plan.operation.as_bytes() == &[0; 16]
                    || plan.digest == [0; 32]
                    || plan.scopes.is_empty()
                    || plan.scopes.iter().any(|scope| !scope.valid())
                {
                    return Err(LocalFenceError::Invalid);
                }
                let attempt = match next.operations.get(&plan.operation) {
                    Some(existing)
                        if existing.digest != plan.digest
                            || existing.scopes.as_slice() != plan.scopes =>
                    {
                        return Err(LocalFenceError::Conflict);
                    }
                    Some(existing) if existing.state == OperationState::Active => continue,
                    Some(existing) if existing.state == OperationState::RolledBack => existing
                        .attempt
                        .checked_add(1)
                        .ok_or(LocalFenceError::Capacity)?,
                    Some(_) => return Err(LocalFenceError::Conflict),
                    None => {
                        if next.operations.len() >= self.max_operations {
                            return Err(LocalFenceError::Capacity);
                        }
                        1
                    }
                };
                let new_scopes = plan
                    .scopes
                    .iter()
                    .filter(|scope| !next.scopes.contains_key(scope))
                    .count();
                if next.scopes.len().saturating_add(new_scopes) > self.max_scopes {
                    return Err(LocalFenceError::Capacity);
                }
                for scope in plan.scopes {
                    let mut entry = next.scopes.get(scope).cloned().unwrap_or_default();
                    entry.generation = entry
                        .generation
                        .checked_add(1)
                        .ok_or(LocalFenceError::Capacity)?;
                    entry.operations.insert(plan.operation);
                    next.scopes.insert(*scope, entry);
                }
                next.operations.insert(
                    plan.operation,
                    Operation {
                        digest: plan.digest,
                        scopes: plan.scopes.to_vec(),
                        state: OperationState::Active,
                        attempt,
                    },
                );
            }
            next.node_generation = next
                .node_generation
                .checked_add(1)
                .ok_or(LocalFenceError::Capacity)?;
            next.qualification = None;
            next.recovery_deadline = None;

            Ok(())
        })
    }

    /// Atomically open a local fence for all scopes of an operation. Exact
    /// duplicate delivery is idempotent; reuse with other scopes is rejected.
    pub fn begin(
        &self,
        operation: AuthorizationId,
        digest: [u8; 32],
        scopes: &[LocalFenceScope],
    ) -> Result<LocalFenceBegin, LocalFenceError> {
        self.begin_checked(operation, digest, scopes, None, None)
    }

    fn begin_checked(
        &self,
        operation: AuthorizationId,
        digest: [u8; 32],
        scopes: &[LocalFenceScope],
        owner: Option<(&GenerationOwner, &[&LocalFenceObservation])>,
        proposal: Option<[u8; 32]>,
    ) -> Result<LocalFenceBegin, LocalFenceError> {
        if operation.as_bytes() == &[0; 16]
            || digest == [0; 32]
            || scopes.is_empty()
            || scopes.iter().any(|s| !s.valid())
        {
            return Err(LocalFenceError::Invalid);
        }
        let unique: BTreeSet<_> = scopes.iter().copied().collect();
        if unique.len() != scopes.len() || unique.len() > self.max_scopes {
            return Err(LocalFenceError::Invalid);
        }
        let scopes: Vec<_> = unique.into_iter().collect();
        let _cut = self.cut()?;
        self.transform(|next| {
            if let Some((generation, observations)) = owner {
                if !generation.current(next) {
                    return Err(LocalFenceError::Blocked);
                }
                for &observation in observations {
                    if observation.review.is_some() || observation.owned_operation.is_some() {
                        return Err(LocalFenceError::Changed);
                    }
                    self.recheck_in(next, observation)?;
                }
                let hold = next
                    .holds
                    .entry(operation)
                    .or_insert_with(|| GenerationHold {
                        installation: None,
                        digest,
                        proposal,
                        cut: Instant::now(),
                    });
                if hold.digest != digest {
                    return Err(LocalFenceError::Conflict);
                }
                if let Some(bound) = proposal {
                    if bound == [0; 32] || hold.proposal.is_some_and(|p| p != bound) {
                        return Err(LocalFenceError::Conflict);
                    }
                    hold.proposal = Some(bound);
                }
            }
            let attempt = match next.operations.get(&operation) {
                Some(existing) if existing.digest != digest || existing.scopes != scopes => {
                    return Err(LocalFenceError::Conflict);
                }
                Some(existing) if existing.state == OperationState::Active => {
                    return Ok(LocalFenceBegin::AlreadyOpen);
                }
                Some(existing)
                    if existing.state == OperationState::RolledBack && owner.is_none() =>
                {
                    existing
                        .attempt
                        .checked_add(1)
                        .ok_or(LocalFenceError::Capacity)?
                }
                Some(_) => return Err(LocalFenceError::Conflict),
                None => {
                    if next.operations.len() >= self.max_operations {
                        return Err(LocalFenceError::Capacity);
                    }
                    1
                }
            };
            let new_scopes = scopes
                .iter()
                .filter(|scope| !next.scopes.contains_key(scope))
                .count();
            if next.scopes.len().saturating_add(new_scopes) > self.max_scopes {
                return Err(LocalFenceError::Capacity);
            }
            if next.isolated {
                next.qualification = None;
                next.recovery_deadline = None;

                next.node_generation = next
                    .node_generation
                    .checked_add(1)
                    .ok_or(LocalFenceError::Capacity)?;
            }
            for scope in &scopes {
                let mut entry = next.scopes.get(scope).cloned().unwrap_or_default();
                entry.generation = entry
                    .generation
                    .checked_add(1)
                    .ok_or(LocalFenceError::Capacity)?;
                entry.operations.insert(operation);
                next.scopes.insert(*scope, entry);
            }
            next.operations.insert(
                operation,
                Operation {
                    digest,
                    scopes: scopes.clone(),
                    state: OperationState::Active,
                    attempt,
                },
            );
            Ok(LocalFenceBegin::Opened(LocalFenceLease {
                owner: Arc::clone(&self.owner),
                operation,
                digest,
                attempt,
            }))
        })
    }

    /// Inspect only this process's exact operation binding. A matching entry
    /// cannot prove commit, publication, or the state of any remote node.
    pub fn operation_status(
        &self,
        operation: AuthorizationId,
        digest: [u8; 32],
    ) -> Result<LocalFenceOperation, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        if operation.as_bytes() == &[0; 16] || digest == [0; 32] {
            return Err(LocalFenceError::Invalid);
        }
        let state = self.snapshot.load();
        match state.operations.get(&operation) {
            None => Ok(LocalFenceOperation::Missing),
            Some(entry) if entry.digest != digest => Err(LocalFenceError::Conflict),
            Some(entry) => Ok(match entry.state {
                OperationState::Active => LocalFenceOperation::Active,
                OperationState::RolledBack => LocalFenceOperation::RolledBack,
                OperationState::Completed => LocalFenceOperation::Completed,
            }),
        }
    }

    /// Whether all requests that touched this operation's scopes have dropped
    /// their observations. New overlapping observations cannot register while
    /// this operation stays active. This is a local observation, not a durable
    /// cluster acknowledgement or a guarantee about code that dropped its
    /// request guard before completing a business side effect.
    pub fn operation_drained(
        &self,
        operation: AuthorizationId,
        digest: [u8; 32],
    ) -> Result<bool, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if state.isolated || !self.qualified(&state) {
            return Err(LocalFenceError::Blocked);
        }
        let entry = state
            .operations
            .get(&operation)
            .ok_or(LocalFenceError::Changed)?;
        if entry.digest != digest || entry.state != OperationState::Active {
            return Err(LocalFenceError::Changed);
        }
        let drained = !state.has_readers(&entry.scopes, |_| false);
        if self.writer_unavailable() || !self.qualified(&state) {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(drained)
    }

    /// Capture a drained session operation without releasing its local fence.
    /// This is not a signed or durable node acknowledgement.
    pub fn session_drain_evidence(
        &self,
        lease: &LocalFenceLease,
        plan: &LocalSessionFencePlan,
    ) -> Result<LocalSessionDrainEvidence, LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &lease.owner)
            || lease.operation != plan.operation
            || lease.digest != plan.digest
        {
            return Err(LocalFenceError::Changed);
        }
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if state.isolated || !self.qualified(&state) {
            return Err(LocalFenceError::Blocked);
        }
        let operation = state
            .operations
            .get(&lease.operation)
            .ok_or(LocalFenceError::Changed)?;
        if operation.state != OperationState::Active
            || operation.digest != plan.digest
            || operation.attempt != lease.attempt
            || operation.scopes != plan.scopes
            || !plan.scopes.iter().all(|scope| {
                state.scopes.get(scope).is_some_and(|entry| {
                    entry.generation > 0 && entry.operations.contains(&plan.operation)
                })
            })
        {
            return Err(LocalFenceError::Changed);
        }
        if state.has_readers(&operation.scopes, |_| false) {
            return Err(LocalFenceError::Blocked);
        }
        if state.node_generation == 0 || self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/local-session-drain/1\0");
        hash.update(self.boot_nonce);
        hash.update(plan.operation.as_bytes());
        hash.update(plan.digest);
        hash.update(lease.attempt.to_be_bytes());
        hash.update(state.node_generation.to_be_bytes());
        let evidence = LocalSessionDrainEvidence {
            owner: Arc::clone(&self.owner),
            operation: plan.operation,
            plan_digest: plan.digest,
            attempt: lease.attempt,
            node_generation: state.node_generation,
            service_deadline: state.service_deadline(),
            evidence_digest: hash.finalize().into(),
        };
        drop(state);
        self.recheck_session_drain_evidence(&evidence, plan)?;
        Ok(evidence)
    }

    /// Recheck the exact operation, request set and original service deadline
    /// before a node owner persists a signed session-fence acknowledgement.
    pub fn recheck_session_drain_evidence(
        &self,
        evidence: &LocalSessionDrainEvidence,
        plan: &LocalSessionFencePlan,
    ) -> Result<(), LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &evidence.owner)
            || evidence.operation != plan.operation
            || evidence.plan_digest != plan.digest
        {
            return Err(LocalFenceError::Changed);
        }
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if state.isolated
            || !self.qualified(&state)
            || evidence
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Blocked);
        }
        let operation = state
            .operations
            .get(&evidence.operation)
            .ok_or(LocalFenceError::Changed)?;
        if state.node_generation != evidence.node_generation
            || operation.state != OperationState::Active
            || operation.digest != plan.digest
            || operation.attempt != evidence.attempt
            || operation.scopes != plan.scopes
            || !plan.scopes.iter().all(|scope| {
                state.scopes.get(scope).is_some_and(|entry| {
                    entry.generation > 0 && entry.operations.contains(&plan.operation)
                })
            })
        {
            return Err(LocalFenceError::Changed);
        }
        if state.has_readers(&operation.scopes, |_| false) {
            return Err(LocalFenceError::Blocked);
        }
        if self.writer_unavailable()
            || !self.qualified(&state)
            || evidence
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(())
    }

    /// Check whether a local transaction is blocked by any request other than
    /// its explicitly supplied, still-current preflight observations. Every
    /// excluded observation must belong to this exact active lease and remain
    /// registered. This is not drain evidence and must never be used as a
    /// node FENCED acknowledgement; normal drain checks still count these
    /// requests, including for every other operation.
    pub fn operation_drained_except_owned(
        &self,
        lease: &LocalFenceLease,
        excluded: &[&LocalFenceObservation],
    ) -> Result<bool, LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &lease.owner)
            || excluded.is_empty()
            || excluded.len() > MAX_ACTIVE_REQUESTS
        {
            return Err(LocalFenceError::Invalid);
        }
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if state.isolated || !self.qualified(&state) {
            return Err(LocalFenceError::Blocked);
        }
        let operation = state
            .operations
            .get(&lease.operation)
            .ok_or(LocalFenceError::Changed)?;
        if operation.state != OperationState::Active
            || operation.digest != lease.digest
            || operation.attempt != lease.attempt
        {
            return Err(LocalFenceError::Changed);
        }
        let mut excluded_ids = BTreeSet::new();
        for observation in excluded {
            let expected = OwnedFenceStamp {
                operation: lease.operation,
                digest: lease.digest,
                attempt: lease.attempt,
            };
            if !Arc::ptr_eq(&self.owner, &observation.owner)
                || observation.owned_operation.as_ref() != Some(&expected)
                || observation.node_generation != state.node_generation
                || state.delivery_epoch & 1 != 0
                || observation.delivery_epoch != state.delivery_epoch
                || observation
                    .service_deadline
                    .is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Err(LocalFenceError::Changed);
            }
            let registered = state
                .active_requests
                .get(&observation.registration.group.id)
                .ok_or(LocalFenceError::Changed)?;
            if !Arc::ptr_eq(registered, &observation.registration.group.active)
                || !registered.active()
                || registered.scopes.len() != observation.scopes.len()
                || registered
                    .scopes
                    .iter()
                    .zip(observation.scopes.iter())
                    .any(|(scope, (seen, _))| scope != seen)
            {
                return Err(LocalFenceError::Changed);
            }
            for (scope, generation) in observation.scopes.iter() {
                let entry = state.scopes.get(scope);
                if entry.is_some_and(|entry| has_other_operations(entry, Some(&expected)))
                    || entry.map_or(0, |entry| entry.generation) != *generation
                {
                    return Err(LocalFenceError::Changed);
                }
            }
            excluded_ids.insert(observation.registration.group.id);
        }
        let drained = !state.has_readers(&operation.scopes, |id| excluded_ids.contains(id));
        if self.writer_unavailable()
            || !self.qualified(&state)
            || excluded.iter().any(|observation| {
                observation
                    .service_deadline
                    .is_some_and(|deadline| Instant::now() >= deadline)
            })
        {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(drained)
    }

    /// Bind a local drain observation to the exact distributed plan. The
    /// caller must verify membership, sign with its pinned node key, recheck
    /// this evidence, and persist the acknowledgement through the barrier
    /// owner; constructing this value alone has no external effect.
    pub fn drain_evidence(
        &self,
        lease: &LocalFenceLease,
        plan: &FencePlan,
    ) -> Result<LocalDrainEvidence, LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &lease.owner)
            || lease.operation != plan.batch_id()
            || &lease.digest != plan.batch_digest()
        {
            return Err(LocalFenceError::Changed);
        }
        let expected: Vec<_> = plan
            .scopes()
            .items()
            .iter()
            .map(|scope| match *scope {
                FenceScope::Card { tenant, card } => LocalFenceScope::Card { tenant, card },
                FenceScope::SharedRuleSet { rule_set } => {
                    LocalFenceScope::GlobalRuleSet { rule_set }
                }
            })
            .collect();
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if state.isolated || !self.qualified(&state) {
            return Err(LocalFenceError::Blocked);
        }
        let operation = state
            .operations
            .get(&lease.operation)
            .ok_or(LocalFenceError::Changed)?;
        if operation.state != OperationState::Active
            || operation.digest != lease.digest
            || operation.attempt != lease.attempt
            || operation.scopes != expected
        {
            return Err(LocalFenceError::Changed);
        }
        if state.has_readers(&operation.scopes, |_| false) {
            return Err(LocalFenceError::Blocked);
        }
        if state.node_generation == 0 || self.writer_unavailable() || !self.qualified(&state) {
            return Err(LocalFenceError::Unavailable);
        }
        let evidence_digest = self.local_drain_digest(
            plan,
            lease.operation,
            lease.digest,
            lease.attempt,
            state.node_generation,
        );
        if self.writer_unavailable() || !self.qualified(&state) {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(LocalDrainEvidence {
            owner: Arc::clone(&self.owner),
            operation: lease.operation,
            batch_digest: lease.digest,
            attempt: lease.attempt,
            node_generation: state.node_generation,
            service_deadline: state.service_deadline(),
            plan_digest: *plan.digest(),
            evidence_digest,
        })
    }

    fn local_drain_digest(
        &self,
        plan: &FencePlan,
        operation: AuthorizationId,
        digest: [u8; 32],
        attempt: u64,
        node_generation: u64,
    ) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"astrallight/local-governance-drain/1\0");
        hash.update(self.boot_nonce);
        hash.update(plan.digest());
        hash.update(operation.as_bytes());
        hash.update(digest);
        hash.update(attempt.to_be_bytes());
        hash.update(node_generation.to_be_bytes());
        hash.finalize().into()
    }

    /// Re-observe an already installed exact plan without handing a caller a
    /// capability to close it. This supports duplicate notice reconciliation;
    /// the recovered evidence is local and is not a durable acknowledgement.
    pub fn drain_active_plan(
        &self,
        plan: &FencePlan,
    ) -> Result<LocalDrainEvidence, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let expected = LocalGovernanceFencePlan::from_fence_plan(plan)?;
        let state = self.snapshot.load();
        if state.isolated || !self.qualified(&state) {
            return Err(LocalFenceError::Blocked);
        }
        let entry = state
            .operations
            .get(&expected.operation)
            .ok_or(LocalFenceError::Changed)?;
        if entry.state != OperationState::Active
            || entry.digest != expected.digest
            || entry.scopes != expected.scopes
        {
            return Err(LocalFenceError::Changed);
        }
        let lease = LocalFenceLease {
            owner: Arc::clone(&self.owner),
            operation: expected.operation,
            digest: expected.digest,
            attempt: entry.attempt,
        };
        drop(state);
        self.drain_evidence(&lease, plan)
    }

    /// Re-observe an already installed session plan without handing out a
    /// capability to release it. Duplicate notices can reconstruct a local
    /// drain observation, but still need an independent durable node ACK.
    pub fn drain_active_session_plan(
        &self,
        plan: &LocalSessionFencePlan,
    ) -> Result<LocalSessionDrainEvidence, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if state.isolated || !self.qualified(&state) {
            return Err(LocalFenceError::Blocked);
        }
        let entry = state
            .operations
            .get(&plan.operation)
            .ok_or(LocalFenceError::Changed)?;
        if entry.state != OperationState::Active
            || entry.digest != plan.digest
            || entry.scopes != plan.scopes
        {
            return Err(LocalFenceError::Changed);
        }
        let lease = LocalFenceLease {
            owner: Arc::clone(&self.owner),
            operation: plan.operation,
            digest: plan.digest,
            attempt: entry.attempt,
        };
        drop(state);
        self.session_drain_evidence(&lease, plan)
    }

    /// Produce an evaluation-only handle for the exact active and drained
    /// plan. Callers must independently prove durable node acknowledgement;
    /// this handle alone is never an authorization or commit proof.
    pub fn evaluation_permit_for_plan(
        &self,
        plan: &FencePlan,
    ) -> Result<LocalFenceEvaluationPermit, LocalFenceError> {
        let evidence = self.drain_active_plan(plan)?;
        self.recheck_drain_evidence(&evidence, plan)?;
        Ok(LocalFenceEvaluationPermit {
            lease: Arc::new(LocalFenceLease {
                owner: Arc::clone(&self.owner),
                operation: evidence.operation,
                digest: evidence.batch_digest,
                attempt: evidence.attempt,
            }),
            plan_digest: *plan.digest(),
        })
    }

    pub fn drain_evidence_for_permit(
        &self,
        permit: &LocalFenceEvaluationPermit,
        plan: &FencePlan,
    ) -> Result<LocalDrainEvidence, LocalFenceError> {
        if &permit.plan_digest != plan.digest() {
            return Err(LocalFenceError::Changed);
        }
        self.drain_evidence(&permit.lease, plan)
    }

    /// Recheck the exact local observation before the node owner acknowledges
    /// it. The durable protocol must control fence closure after this returns.
    pub fn recheck_drain_evidence(
        &self,
        evidence: &LocalDrainEvidence,
        plan: &FencePlan,
    ) -> Result<(), LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &evidence.owner)
            || &evidence.plan_digest != plan.digest()
            || evidence.operation != plan.batch_id()
            || &evidence.batch_digest != plan.batch_digest()
        {
            return Err(LocalFenceError::Changed);
        }
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let state = self.snapshot.load();
        if state.isolated
            || !self.qualified(&state)
            || evidence
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Blocked);
        }
        if state.node_generation != evidence.node_generation {
            return Err(LocalFenceError::Changed);
        }
        let operation = state
            .operations
            .get(&evidence.operation)
            .ok_or(LocalFenceError::Changed)?;
        if operation.state != OperationState::Active
            || operation.digest != evidence.batch_digest
            || operation.attempt != evidence.attempt
        {
            return Err(LocalFenceError::Changed);
        }
        if state.has_readers(&operation.scopes, |_| false) {
            return Err(LocalFenceError::Blocked);
        }
        if self.writer_unavailable()
            || !self.qualified(&state)
            || evidence
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(())
    }

    /// A background delivery can outlive the original observation. Obtain
    /// independent live proof of the exact same drain. This neither extends
    /// the old proof nor refreshes a caller's permit, deadline or response.
    pub fn confirm_delivery_drain(
        &self,
        prior: &LocalDrainEvidence,
        plan: &FencePlan,
    ) -> Result<(), LocalFenceError> {
        let live = self.drain_active_plan(plan)?;
        if !Arc::ptr_eq(&prior.owner, &live.owner)
            || prior.operation != live.operation
            || prior.plan_digest != live.plan_digest
            || prior.batch_digest != live.batch_digest
            || prior.attempt != live.attempt
            || prior.node_generation != live.node_generation
            || prior.digest() != live.digest()
        {
            return Err(LocalFenceError::Changed);
        }
        self.recheck_drain_evidence(&live, plan)
    }

    // PREPARE has no owned operation yet. Require a fresh registration
    // over the exact scope generations, retaining the prior one throughout.
    pub(crate) fn observe_prepare(
        &self,
        prior: &LocalFenceObservation,
    ) -> Result<LocalFenceObservation, LocalFenceError> {
        if prior.owned_operation.is_some() || !Arc::ptr_eq(&prior.owner, &self.owner) {
            return Err(LocalFenceError::Changed);
        }
        let scopes: Vec<_> = prior.scopes.iter().map(|(scope, _)| *scope).collect();
        let live = self.observe(&scopes)?;
        if live.node_generation != prior.node_generation
            || live.delivery_epoch != prior.delivery_epoch
            || live.scopes != prior.scopes
            || !prior.registration.group.active.active()
        {
            return Err(LocalFenceError::Changed);
        }
        self.recheck(&live)?;
        Ok(live)
    }

    // Internal to the transaction check. A renewal may span a locked write,
    // but a generation change, isolation or a new attempt invalidates it.
    // Never replace the observation used for delivering the response.
    pub(crate) fn observe_owned_write(
        &self,
        prior: &LocalDrainEvidence,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        readers: &mut [LocalFenceObservation],
    ) -> Result<LocalDrainEvidence, LocalFenceError> {
        let state = self.snapshot.load();
        if state.isolated
            || !self.qualified(&state)
            || prior.node_generation != state.node_generation
            || prior.evidence_digest
                != self.local_drain_digest(
                    plan,
                    prior.operation,
                    prior.batch_digest,
                    prior.attempt,
                    state.node_generation,
                )
        {
            return Err(LocalFenceError::Changed);
        }
        let live = LocalDrainEvidence {
            owner: Arc::clone(&prior.owner),
            operation: prior.operation,
            batch_digest: prior.batch_digest,
            attempt: prior.attempt,
            node_generation: prior.node_generation,
            service_deadline: state.service_deadline(),
            plan_digest: prior.plan_digest,
            evidence_digest: prior.evidence_digest,
        };
        for reader in readers.iter_mut() {
            reader.service_deadline = live.service_deadline;
        }
        self.recheck_drain_for_owned_commit(
            &live,
            plan,
            permit,
            &readers.iter().collect::<Vec<_>>(),
        )?;
        Ok(live)
    }

    /// Session notices follow the same owner, generation and attempt rule.
    pub fn confirm_session_delivery_drain(
        &self,
        prior: &LocalSessionDrainEvidence,
        plan: &LocalSessionFencePlan,
    ) -> Result<(), LocalFenceError> {
        let live = self.drain_active_session_plan(plan)?;
        if !Arc::ptr_eq(&prior.owner, &live.owner)
            || prior.operation != live.operation
            || prior.plan_digest != live.plan_digest
            || prior.attempt != live.attempt
            || prior.node_generation != live.node_generation
            || prior.digest() != live.digest()
        {
            return Err(LocalFenceError::Changed);
        }
        self.recheck_session_drain_evidence(&live, plan)
    }

    /// Validate an earlier strict drain observation for its own source
    /// transaction while retaining only that transaction's preflight
    /// observations. This cannot issue or reissue a FENCED acknowledgement;
    /// `recheck_drain_evidence` remains strict for that purpose.
    pub fn recheck_drain_for_owned_commit(
        &self,
        evidence: &LocalDrainEvidence,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        preflight: &[&LocalFenceObservation],
    ) -> Result<(), LocalFenceError> {
        let lease = &permit.lease;
        if !Arc::ptr_eq(&self.owner, &evidence.owner)
            || !Arc::ptr_eq(&self.owner, &lease.owner)
            || &evidence.plan_digest != plan.digest()
            || &permit.plan_digest != plan.digest()
            || evidence.operation != plan.batch_id()
            || &evidence.batch_digest != plan.batch_digest()
            || lease.operation != evidence.operation
            || lease.digest != evidence.batch_digest
            || lease.attempt != evidence.attempt
            || preflight
                .iter()
                .any(|observation| observation.node_generation != evidence.node_generation)
        {
            return Err(LocalFenceError::Changed);
        }
        if evidence
            .service_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        if !self.operation_drained_except_owned(lease, preflight)? {
            return Err(LocalFenceError::Blocked);
        }
        if evidence
            .service_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(())
    }

    /// Validate an earlier strict session drain observation for its own source
    /// transaction while retaining only that transaction's preflight
    /// observations. This cannot issue or reissue a FENCED acknowledgement;
    /// `recheck_session_drain_evidence` remains strict for that purpose.
    pub fn recheck_session_drain_for_owned_commit(
        &self,
        evidence: &LocalSessionDrainEvidence,
        plan: &LocalSessionFencePlan,
        preflight: &[&LocalFenceObservation],
    ) -> Result<(), LocalFenceError> {
        let lease = LocalFenceLease {
            owner: Arc::clone(&evidence.owner),
            operation: evidence.operation,
            digest: evidence.plan_digest,
            attempt: evidence.attempt,
        };
        if !Arc::ptr_eq(&self.owner, &evidence.owner)
            || evidence.operation != plan.operation
            || &evidence.plan_digest != plan.digest()
            || lease.digest != *plan.digest()
            || preflight
                .iter()
                .any(|observation| observation.node_generation != evidence.node_generation)
        {
            return Err(LocalFenceError::Changed);
        }
        if evidence
            .service_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        if !self.operation_drained_except_owned(&lease, preflight)? {
            return Err(LocalFenceError::Blocked);
        }
        if evidence
            .service_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(())
    }

    /// Close only the exact locally installed operation after its external
    /// outcome has been verified. Failure or an unknown outcome must leave it
    /// open. This method itself does not verify durable state.
    pub fn finish_after_external_reconciliation(
        &self,
        operation: AuthorizationId,
        digest: [u8; 32],
    ) -> Result<(), LocalFenceError> {
        self.close_operation(
            operation,
            digest,
            None,
            OperationState::Completed,
            || Ok(()),
        )
    }

    /// Close a reconciled publication only if this exact local attempt is
    /// still drained at the closing CAS. The caller must have independently
    /// checked durable APPLIED receipts and the signed local drain digest.
    pub fn finish_drained_plan_after_external_reconciliation(
        &self,
        plan: &FencePlan,
        drain: &LocalDrainEvidence,
    ) -> Result<(), LocalFenceError> {
        self.close_operation(
            plan.batch_id(),
            *plan.batch_digest(),
            Some(drain.attempt),
            OperationState::Completed,
            || self.recheck_drain_evidence(drain, plan),
        )
    }

    /// Release only this exact attempt after its transaction owner has
    /// confirmed rollback without sending COMMIT. The attempt token prevents a
    /// late rollback from closing a newer attempt of the same operation.
    pub fn abort_after_confirmed_rollback(
        &self,
        lease: &LocalFenceLease,
    ) -> Result<(), LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &lease.owner) {
            return Err(LocalFenceError::Changed);
        }
        self.close_operation(
            lease.operation,
            lease.digest,
            Some(lease.attempt),
            OperationState::RolledBack,
            || Ok(()),
        )
    }

    fn close_operation(
        &self,
        operation: AuthorizationId,
        digest: [u8; 32],
        attempt: Option<u64>,
        terminal: OperationState,
        check: impl Fn() -> Result<(), LocalFenceError>,
    ) -> Result<(), LocalFenceError> {
        self.transform(|next| {
            let mut existing = next
                .operations
                .get(&operation)
                .cloned()
                .ok_or(LocalFenceError::Changed)?;
            if existing.state != OperationState::Active
                || existing.digest != digest
                || attempt.is_some_and(|value| value != existing.attempt)
            {
                return Err(LocalFenceError::Changed);
            }
            if next.isolated {
                next.qualification = None;
                next.recovery_deadline = None;

                next.node_generation = next
                    .node_generation
                    .checked_add(1)
                    .ok_or(LocalFenceError::Capacity)?;
            }
            if next.holds.contains_key(&operation) {
                // The source callback proved application or rollback locally.
                // Keep the deny-only scope until the replicated conclusion.
                existing.state = terminal;
                next.operations.insert(operation, existing);
                next.changed_sources.insert(operation);
                return check();
            }
            for scope in &existing.scopes {
                let mut entry = next
                    .scopes
                    .get(scope)
                    .cloned()
                    .ok_or(LocalFenceError::Changed)?;
                if !entry.operations.remove(&operation) {
                    return Err(LocalFenceError::Changed);
                }
                entry.generation = entry
                    .generation
                    .checked_add(1)
                    .ok_or(LocalFenceError::Capacity)?;
                next.scopes.insert(*scope, entry);
            }
            existing.state = terminal;
            next.operations.insert(operation, existing);
            // Only a replicated hold needs the binding after local closure.
            next.prepared.remove(&operation);
            check()
        })?;
        self.source_ready.notify_one();
        Ok(())
    }

    /// Scheduling hint only. Admission still requires observe and final validation.
    pub fn rule_set_publication_pending(
        &self,
        tenant: AuthorizationId,
        rule_set: AuthorizationId,
    ) -> Result<bool, LocalFenceError> {
        let state = self.snapshot.load();
        if self.writer_unavailable() || state.isolated || !self.qualified(&state) {
            return Err(LocalFenceError::Blocked);
        }
        Ok([
            LocalFenceScope::GlobalRuleSet { rule_set },
            LocalFenceScope::RuleSet { tenant, rule_set },
        ]
        .iter()
        .any(|scope| {
            state
                .scopes
                .get(scope)
                .is_some_and(|entry| has_other_operations(entry, None))
        }))
    }

    /// Capture the complete dependency set supplied by the policy owner.
    /// An empty or incomplete dependency set must never establish admission.
    pub fn observe(
        &self,
        scopes: &[LocalFenceScope],
    ) -> Result<LocalFenceObservation, LocalFenceError> {
        self.observe_inner(scopes, None, false)
    }

    /// Register a candidate read without holding up a writer. Before any
    /// response can be emitted, the owner must call `admit_delivery` and
    /// retain its token through the actual emission.
    pub(crate) fn observe_pending(
        &self,
        scopes: &[LocalFenceScope],
    ) -> Result<LocalFenceObservation, LocalFenceError> {
        self.observe_inner(scopes, None, true)
    }

    /// Publish a delivery registration before rechecking the candidate.
    /// A concurrent writer either sees this registration during its drain,
    /// or its barrier is visible to the recheck. Failure drops the token.
    pub(crate) fn admit_delivery(
        &self,
        observation: &LocalFenceObservation,
    ) -> Result<LocalDeliveryRegistration, LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &observation.owner) {
            return Err(LocalFenceError::Changed);
        }
        let delivery = observation.registration.group.enter_delivery()?;
        std::sync::atomic::fence(Ordering::SeqCst);
        self.recheck(observation)?;
        Ok(delivery)
    }

    /// Observe while holding the exact active writer attempt. This only
    /// excludes that attempt's own local fence; every other fence still blocks.
    /// The caller must independently bind this capability to the authenticated
    /// governance request and perform the existing authoritative rechecks.
    pub fn observe_for_owned_operation(
        &self,
        scopes: &[LocalFenceScope],
        lease: &LocalFenceLease,
    ) -> Result<LocalFenceObservation, LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &lease.owner) {
            return Err(LocalFenceError::Changed);
        }
        self.observe_inner(
            scopes,
            Some(OwnedFenceStamp {
                operation: lease.operation,
                digest: lease.digest,
                attempt: lease.attempt,
            }),
            false,
        )
    }

    fn observe_inner(
        &self,
        scopes: &[LocalFenceScope],
        owned_operation: Option<OwnedFenceStamp>,
        pending: bool,
    ) -> Result<LocalFenceObservation, LocalFenceError> {
        self.register_observation(scopes, owned_operation, pending, None)
    }
    fn register_observation(
        &self,
        scopes: &[LocalFenceScope],
        owned_operation: Option<OwnedFenceStamp>,
        pending: bool,
        review: Option<Arc<BTreeSet<AuthorizationId>>>,
    ) -> Result<LocalFenceObservation, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        if scopes.is_empty()
            || scopes.len() > self.max_scopes
            || scopes.iter().any(|scope| !scope.valid())
        {
            return Err(LocalFenceError::Invalid);
        }
        // Every card/rule-set observation also depends on its tenant. This
        // does not infer shared rules or other owner-managed dependencies.
        let mut dependencies: BTreeSet<_> = scopes.iter().copied().collect();
        for scope in scopes {
            if let Some(tenant) = scope.tenant() {
                dependencies.insert(LocalFenceScope::Tenant { tenant });
            }
            if let LocalFenceScope::RuleSet { rule_set, .. } = scope {
                dependencies.insert(LocalFenceScope::GlobalRuleSet {
                    rule_set: *rule_set,
                });
            }
        }
        if dependencies.len() > self.max_scopes {
            return Err(LocalFenceError::Capacity);
        }
        let dependencies: Arc<[LocalFenceScope]> =
            dependencies.into_iter().collect::<Vec<_>>().into();
        // This counter is only a process-local registration key. It is never a
        // durable operation identity, and exhaustion fails closed rather than
        // recycling an ID while a forgotten request may still exist.
        let mut current = self.next_request_id.load(Ordering::Relaxed);
        let id = loop {
            let next = current.checked_add(1).ok_or(LocalFenceError::Capacity)?;
            match self.next_request_id.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break current,
                Err(actual) => current = actual,
            }
        };
        for _ in 0..MAX_SNAPSHOT_RETRIES {
            if self.writer_unavailable() {
                return Err(LocalFenceError::Unavailable);
            }
            let state = self.snapshot.load_full();
            if state.isolated || !self.qualified(&state) {
                return Err(LocalFenceError::Blocked);
            }
            if !owned_fence_is_current(&state, owned_operation.as_ref()) {
                return Err(LocalFenceError::Changed);
            }
            if state.active_requests.len() >= MAX_ACTIVE_REQUESTS {
                return Err(LocalFenceError::Capacity);
            }
            let mut observed = Vec::with_capacity(dependencies.len());
            for scope in dependencies.iter() {
                let entry = state.scopes.get(scope);
                if blocked_observation(entry, owned_operation.as_ref(), review.as_deref()) {
                    return Err(LocalFenceError::Blocked);
                }
                observed.push((*scope, entry.map_or(0, |entry| entry.generation)));
            }
            if state.active_requests.contains_key(&id) {
                return Err(LocalFenceError::Unavailable);
            }
            let mut next = (*state).clone();
            let active = Arc::new(ActiveGroup::new(dependencies.clone(), !pending));
            next.track_group(id, active.clone());
            let previous = self.snapshot.compare_and_swap(&state, Arc::new(next));
            if Arc::ptr_eq(&*previous, &state) {
                let registration = Arc::new(RequestRegistration {
                    group: Arc::new(RegistrationGroup {
                        id,
                        active,
                        snapshot: Arc::downgrade(&self.snapshot),
                    }),
                    eager: !pending,
                });
                if self.writer_unavailable() {
                    return Err(LocalFenceError::Unavailable);
                }
                let observation = LocalFenceObservation {
                    owner: Arc::clone(&self.owner),
                    node_generation: state.node_generation,
                    delivery_epoch: state.delivery_epoch,
                    service_deadline: state.service_deadline(),
                    scopes: observed.into(),
                    registration,
                    owned_operation,
                    review,
                };
                self.recheck(&observation)?;
                return Ok(observation);
            }
        }
        Err(LocalFenceError::Unavailable)
    }

    pub fn terminal_gate(&self) -> Arc<TerminalGate> {
        self.terminal.clone()
    }

    fn cut(&self) -> Result<terminal::Cut<'_>, LocalFenceError> {
        self.terminal
            .cut()
            .inspect_err(|_| self.writer_failed.store(true, Ordering::Release))
    }

    /// Registration retains drain ownership, never a right to finish after Cut.
    pub fn can_finish_response(&self, observation: &LocalFenceObservation) -> bool {
        self.recheck(observation).is_ok()
    }

    /// Recheck before returning a candidate decision. This is an additional
    /// deny-only condition, not a replacement for the authoritative rechecks.
    pub fn recheck(&self, observation: &LocalFenceObservation) -> Result<(), LocalFenceError> {
        self.recheck_in(&self.snapshot.load(), observation)
    }

    fn recheck_in(
        &self,
        state: &State,
        observation: &LocalFenceObservation,
    ) -> Result<(), LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        if !Arc::ptr_eq(&self.owner, &observation.owner) {
            return Err(LocalFenceError::Changed);
        }
        if state.isolated
            || !self.qualified(state)
            || observation
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Blocked);
        }
        if state.node_generation != observation.node_generation
            || state.delivery_epoch & 1 != 0
            || observation.delivery_epoch != state.delivery_epoch
        {
            return Err(LocalFenceError::Changed);
        }
        if !owned_fence_is_current(state, observation.owned_operation.as_ref()) {
            return Err(LocalFenceError::Changed);
        }
        for (scope, generation) in observation.scopes.iter() {
            let entry = state.scopes.get(scope);
            if blocked_observation(
                entry,
                observation.owned_operation.as_ref(),
                observation.review.as_deref(),
            ) {
                return Err(LocalFenceError::Blocked);
            }
            if entry.map_or(0, |entry| entry.generation) != *generation {
                return Err(LocalFenceError::Changed);
            }
        }
        if self.writer_unavailable()
            || !self.qualified(state)
            || observation
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(())
    }

    // Only pure in-memory transformations are retried. Registration changes
    // also replace this pointer, so drain conditions are rechecked on collision.
    fn transform<T>(
        &self,
        mut apply: impl FnMut(&mut State) -> Result<T, LocalFenceError>,
    ) -> Result<T, LocalFenceError> {
        let _failure = FailOnPanic(&self.writer_failed);
        for _ in 0..MAX_SNAPSHOT_RETRIES {
            if self.writer_unavailable() {
                return Err(LocalFenceError::Unavailable);
            }
            let current = self.snapshot.load_full();
            let mut next = (*current).clone();
            let result = apply(&mut next)?;
            if Arc::ptr_eq(
                &current,
                &*self.snapshot.compare_and_swap(&current, Arc::new(next)),
            ) {
                return Ok(result);
            }
        }
        Err(LocalFenceError::Unavailable)
    }

    fn writer_unavailable(&self) -> bool {
        self.writer_failed.load(Ordering::Acquire)
    }
}

struct FailOnPanic<'a>(&'a AtomicBool);
impl Drop for FailOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(true, Ordering::Release);
        }
    }
}

fn owned_fence_is_current(state: &State, owned: Option<&OwnedFenceStamp>) -> bool {
    let Some(owned) = owned else { return true };
    state
        .operations
        .get(&owned.operation)
        .is_some_and(|operation| {
            operation.state == OperationState::Active
                && operation.digest == owned.digest
                && operation.attempt == owned.attempt
        })
}

fn blocked_observation(
    entry: Option<&Entry>,
    owned: Option<&OwnedFenceStamp>,
    review: Option<&BTreeSet<AuthorizationId>>,
) -> bool {
    match review {
        Some(exact) => {
            exact.is_empty()
                || owned.is_some()
                || entry.is_none_or(|item| &item.operations != exact)
        }
        None => entry.is_some_and(|item| has_other_operations(item, owned)),
    }
}

fn has_other_operations(entry: &Entry, owned: Option<&OwnedFenceStamp>) -> bool {
    entry
        .operations
        .iter()
        .any(|operation| owned.is_none_or(|owned| *operation != owned.operation))
}

#[cfg(test)]
mod tests;
