//! Process-local, deny-only fencing for request-scoped authorization.
//!
//! This is a building block, not a cluster membership, publication, recovery,
//! or authorization proof. The current database and owner rechecks remain
//! mandatory. An adopting owner must establish the complete dependency set,
//! install every affected scope before acknowledging a fence, and release it
//! only after the corresponding authoritative outcome has been reconciled.
//!
//! Reads use an immutable snapshot and do not acquire the writer mutex. Writes
//! serialize publication of the complete batch. Scope generations are retained
//! after release to detect a fence that opened and closed during a request.
//! Completed operation identities are retained as well: capacity exhaustion
//! fails closed and must be handled by the external owner. A restarted process
//! must reconstruct its state through authoritative recovery before serving.

use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, MutexGuard, OnceLock,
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

mod registration;
pub use registration::PendingPublication;
use registration::{ActiveGroup, RegistrationGroup, RequestRegistration};

const MAX_ACTIVE_REQUESTS: usize = 65_536;
const MAX_SNAPSHOT_RETRIES: usize = 128;
/// Maximum time any local service deadline may extend from its observation.
/// Distributed ownership handover must wait at least this interval after the
/// previous owner's exclusion before a new incarnation can serve.
pub const MAX_LOCAL_SERVICE_LEASE: Duration = Duration::from_secs(5);

/// A renewal publishes all new barriers immediately. Until the publisher
/// proves continuity *after* publication, readers may use only the preceding
/// interval. Captured observations retain their own, immutable deadline.
pub(crate) struct LeaseDeadline {
    previous: Instant,
    confirmed: OnceLock<Instant>,
}

impl LeaseDeadline {
    pub(crate) fn initial(deadline: Instant) -> Self {
        Self {
            previous: deadline,
            confirmed: OnceLock::from(deadline),
        }
    }

    pub(crate) fn pending(previous: Instant) -> Self {
        Self {
            previous,
            confirmed: OnceLock::new(),
        }
    }

    pub(crate) fn confirmed(&self) -> Option<Instant> {
        self.confirmed.get().copied()
    }

    pub(crate) fn current(&self) -> Instant {
        self.confirmed().unwrap_or(self.previous)
    }

    pub(crate) fn confirm(&self, until: Instant) -> bool {
        until > self.previous && Instant::now() < self.previous && self.confirmed.set(until).is_ok()
    }
}

/// A scope identified by its tenant and owning authorization object.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LocalFenceScope {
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
    fn valid(self) -> bool {
        let nonzero = |id: AuthorizationId| id.as_bytes() != &[0; 16];
        match self {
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
            Self::Tenant { tenant } | Self::Card { tenant, .. } | Self::RuleSet { tenant, .. } => {
                Some(tenant)
            }
            Self::GlobalRuleSet { .. }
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

#[derive(Clone, Default)]
struct State {
    isolated: bool,
    node_generation: u64,
    service_lease: Option<Arc<LeaseDeadline>>,
    service_observed_at: Option<Instant>,
    service_owner_generation: u64,
    scopes: OrdMap<LocalFenceScope, Entry>,
    operations: OrdMap<AuthorizationId, Operation>,
    active_requests: OrdMap<u64, Arc<ActiveGroup>>,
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
        self.service_lease.as_ref().map(|lease| lease.current())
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
    node_generation: u64,
    service_deadline: Option<Instant>,
    scopes: Arc<[(LocalFenceScope, u64)]>,
    registration: Arc<RequestRegistration>,
    owned_operation: Option<OwnedFenceStamp>,
}

impl LocalFenceObservation {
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
            && self.service_deadline == other.service_deadline
            && self.scopes == other.scopes
            && Arc::ptr_eq(&self.registration, &other.registration)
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
pub(crate) struct MemoryCheckpoint {
    generation: u64,
    owner: u64,
    scopes: OrdMap<LocalFenceScope, Entry>,
    deadline: Instant,
}

pub(crate) struct MemoryStamp {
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
        if !self.require_service_lease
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
            && self.service_lease_is_current(&state)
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

    pub(crate) fn memory_checkpoint(&self) -> Option<MemoryCheckpoint> {
        let state = self.snapshot.load();
        if !self.require_service_lease
            || self.writer_unavailable()
            || state.isolated
            || !self.service_lease_is_current(&state)
        {
            return None;
        }
        Some(MemoryCheckpoint {
            generation: state.node_generation,
            owner: state.service_owner_generation,
            scopes: state.scopes.clone(),
            deadline: state.service_deadline()?,
        })
    }

    pub(crate) fn seal_memory(
        &self,
        checkpoint: MemoryCheckpoint,
        scopes: &[LocalFenceScope],
    ) -> Option<MemoryStamp> {
        // Reuse the canonical scope expansion, including tenant and global
        // rule-set dependencies. Never pin an active request for the slot TTL.
        let observed = self.observe(scopes).ok()?;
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

    pub(crate) fn observe_memory(
        &self,
        stamp: &MemoryStamp,
        scopes: &[LocalFenceScope],
    ) -> Result<LocalFenceObservation, LocalFenceError> {
        if !Arc::ptr_eq(&stamp.group.snapshot, &self.snapshot) || stamp.requested.as_ref() != scopes
        {
            return Err(LocalFenceError::Changed);
        }
        let registration = stamp.group.enter()?;
        std::sync::atomic::fence(Ordering::SeqCst);
        let deadline = self
            .memory_service_deadline(stamp)
            .ok_or(LocalFenceError::Blocked)?;
        let observed = LocalFenceObservation {
            owner: self.owner.clone(),
            node_generation: stamp.generation,
            service_deadline: Some(deadline),
            scopes: stamp.scopes.clone(),
            registration,
            owned_operation: None,
        };
        self.recheck(&observed)?;
        Ok(observed)
    }

    // A later service deadline is only a ceiling. The image owner must still
    // prove the uninterrupted external lease before advancing its own limit.
    pub(crate) fn memory_service_deadline(&self, stamp: &MemoryStamp) -> Option<Instant> {
        let state = self.snapshot.load();
        let deadline = state.service_deadline()?;
        (!self.writer_unavailable()
            && !state.isolated
            && self.service_lease_is_current(&state)
            && state.node_generation == stamp.generation
            && state.service_owner_generation == stamp.owner
            && stamp.scopes.iter().all(|(scope, generation)| {
                let entry = state.scopes.get(scope);
                entry.is_none_or(|e| e.operations.is_empty())
                    && entry.map_or(0, |e| e.generation) == *generation
            })
            && !self.writer_unavailable())
        .then_some(deadline)
    }
}

/// Process-local renewal identity. It is invalidated by isolation and is not
/// an external membership, content, broker or writer proof.
pub struct LocalServiceLeaseEpoch {
    owner: Arc<()>,
    node_generation: u64,
    owner_generation: u64,
    captured_at: Instant,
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
    owner: Arc<()>,
    boot_nonce: [u8; 16],
    snapshot: Arc<ArcSwap<State>>,
    writer: Mutex<()>,
    writer_failed: AtomicBool,
    next_request_id: AtomicU64,
    publication_changed: tokio::sync::watch::Sender<()>,
    max_scopes: usize,
    max_operations: usize,
    require_service_lease: bool,
}

impl LocalRequestFence {
    /// Starts isolated. Explicit external reconciliation is required before a
    /// caller may mark the local registry ready for observation.
    pub fn new(max_scopes: usize, max_operations: usize) -> Result<Self, LocalFenceError> {
        if max_scopes == 0 || max_operations == 0 {
            return Err(LocalFenceError::Invalid);
        }
        Ok(Self {
            owner: Arc::new(()),
            boot_nonce: *uuid::Uuid::new_v4().as_bytes(),
            snapshot: Arc::new(ArcSwap::from_pointee(State {
                isolated: true,
                ..State::default()
            })),
            writer: Mutex::new(()),
            writer_failed: AtomicBool::new(false),
            next_request_id: AtomicU64::new(1),
            publication_changed: tokio::sync::watch::Sender::new(()),
            max_scopes,
            max_operations,
            require_service_lease: false,
        })
    }

    /// Construct a deny-only fence whose service lifetime is also bounded by
    /// a short monotonic deadline. This alone does not issue a service permit:
    /// the caller must independently verify writer, membership and continuity.
    pub fn new_with_required_service_lease(
        max_scopes: usize,
        max_operations: usize,
    ) -> Result<Self, LocalFenceError> {
        let mut fence = Self::new(max_scopes, max_operations)?;
        fence.require_service_lease = true;
        Ok(fence)
    }

    /// Whether this fence fails closed when its bounded service lease expires.
    pub fn requires_service_lease(&self) -> bool {
        self.require_service_lease
    }

    fn service_lease_is_current(&self, state: &State) -> bool {
        !self.require_service_lease
            || state
                .service_deadline()
                .is_some_and(|deadline| Instant::now() < deadline)
    }

    fn lease_deadline(
        observed_at: Instant,
        valid_for: Duration,
    ) -> Result<Instant, LocalFenceError> {
        let now = Instant::now();
        if valid_for.is_zero() || valid_for > MAX_LOCAL_SERVICE_LEASE || observed_at > now {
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
    pub fn install_recovery_service_lease(
        &self,
        checkpoint: &LocalRecoveryCheckpoint,
        observed_at: Instant,
        valid_for: Duration,
    ) -> Result<(), LocalFenceError> {
        if !self.require_service_lease
            || !Arc::ptr_eq(&self.owner, &checkpoint.owner)
            || observed_at < checkpoint.captured_at
        {
            return Err(LocalFenceError::Invalid);
        }
        let deadline = Self::lease_deadline(observed_at, valid_for)?;
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
        if !next.isolated || next.node_generation != checkpoint.node_generation {
            return Err(LocalFenceError::Changed);
        }
        if Instant::now() >= deadline {
            return Err(LocalFenceError::Blocked);
        }
        next.service_lease = Some(Arc::new(LeaseDeadline::initial(deadline)));
        next.service_observed_at = Some(observed_at);
        self.publish_writer_state(next)?;
        metrics::counter!("astral_local_service_lease_install_total").increment(1);
        Ok(())
    }

    /// Replace the process-local renewal owner, invalidating older handles.
    /// External ownership and membership/continuity still need their own proof.
    pub fn service_lease_epoch(&self) -> Result<LocalServiceLeaseEpoch, LocalFenceError> {
        if !self.require_service_lease || self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
        if next.isolated || !self.service_lease_is_current(&next) {
            return Err(LocalFenceError::Blocked);
        }
        next.service_owner_generation = next
            .service_owner_generation
            .checked_add(1)
            .ok_or(LocalFenceError::Capacity)?;
        let result = LocalServiceLeaseEpoch {
            owner: Arc::clone(&self.owner),
            node_generation: next.node_generation,
            owner_generation: next.service_owner_generation,
            captured_at: Instant::now(),
        };
        self.publish_writer_state(next.clone())?;
        if !self.service_lease_is_current(&next) || self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(result)
    }

    /// Local continuity check only; this does not establish membership,
    /// external ownership or a current database observation.
    pub fn service_lease_epoch_is_current(&self, epoch: &LocalServiceLeaseEpoch) -> bool {
        if !self.require_service_lease
            || !Arc::ptr_eq(&self.owner, &epoch.owner)
            || self.writer_unavailable()
        {
            return false;
        }
        let state = self.snapshot.load();
        !state.isolated
            && state.node_generation == epoch.node_generation
            && state.service_owner_generation == epoch.owner_generation
            && self.service_lease_is_current(&state)
            && !self.writer_unavailable()
    }

    /// Extend a still-live deadline only while all supplied plans remain
    /// installed under the same local writer lock. The caller must provide the
    /// complete verified database set while retaining its authoritative lock;
    /// this method cannot prove the supplied list or the deployment coverage.
    pub fn renew_service_lease_for_plans(
        &self,
        epoch: &LocalServiceLeaseEpoch,
        observed_at: Instant,
        valid_for: Duration,
        plans: &[&FencePlan],
    ) -> Result<(), LocalFenceError> {
        if !self.require_service_lease
            || !Arc::ptr_eq(&self.owner, &epoch.owner)
            || observed_at < epoch.captured_at
            || plans.len() > self.max_operations
        {
            return Err(LocalFenceError::Invalid);
        }
        let mut seen = BTreeSet::new();
        let mut expected = Vec::with_capacity(plans.len());
        for plan in plans {
            let local = LocalGovernanceFencePlan::from_fence_plan(plan)?;
            if !seen.insert(local.operation) {
                return Err(LocalFenceError::Invalid);
            }
            expected.push(local);
        }
        let deadline = Self::lease_deadline(observed_at, valid_for)?;
        let _guard = self.lock_writer()?;
        let next = (**self.snapshot.load()).clone();
        if next.isolated || !self.service_lease_is_current(&next) {
            return Err(LocalFenceError::Blocked);
        }
        if next.node_generation != epoch.node_generation
            || next.service_owner_generation != epoch.owner_generation
            || next
                .service_observed_at
                .is_none_or(|previous| observed_at <= previous)
        {
            return Err(LocalFenceError::Changed);
        }
        for plan in &expected {
            let Some(current) = next.operations.get(&plan.operation) else {
                return Err(LocalFenceError::Changed);
            };
            if current.state != OperationState::Active
                || current.digest != plan.digest
                || current.scopes != plan.scopes
            {
                return Err(LocalFenceError::Changed);
            }
        }
        self.publish_service_renewal(next, observed_at, deadline)
    }

    /// Renew only after the caller supplies the complete authoritative set of
    /// active governance and session plans. Missing local plans are installed
    /// in the same snapshot as the renewed deadline, so a committed PREPARE
    /// cannot cause whole-node isolation while its MQ notice is in flight.
    /// Existing extra local plans remain fenced until separately reconciled.
    /// The caller must retain database locks for the complete-set read; this
    /// method cannot establish that external fact by itself.
    pub fn renew_service_lease_for_mixed_plans(
        &self,
        epoch: &LocalServiceLeaseEpoch,
        observed_at: Instant,
        valid_for: Duration,
        governance: &[&FencePlan],
        sessions: &[&SessionFenceMaterial],
        published: &BTreeSet<AuthorizationId>,
    ) -> Result<(), LocalFenceError> {
        if !self.require_service_lease
            || !Arc::ptr_eq(&self.owner, &epoch.owner)
            || observed_at < epoch.captured_at
            || governance.len().saturating_add(sessions.len()) > self.max_operations
        {
            return Err(LocalFenceError::Invalid);
        }

        let mut seen = BTreeSet::new();
        let mut expected = Vec::with_capacity(governance.len() + sessions.len());
        for plan in governance {
            let local = LocalGovernanceFencePlan::from_fence_plan(plan)?;
            if !seen.insert(local.operation) {
                return Err(LocalFenceError::Invalid);
            }
            expected.push((local.operation, local.digest, local.scopes));
        }
        for material in sessions {
            let local = LocalSessionFencePlan::from_material(material)?;
            if !seen.insert(local.operation) {
                return Err(LocalFenceError::Invalid);
            }
            expected.push((local.operation, local.digest, local.scopes));
        }

        if !published.is_subset(&seen) {
            return Err(LocalFenceError::Invalid);
        }
        let deadline = Self::lease_deadline(observed_at, valid_for)?;
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
        if next.isolated || !self.service_lease_is_current(&next) {
            return Err(LocalFenceError::Blocked);
        }
        if next.node_generation != epoch.node_generation
            || next.service_owner_generation != epoch.owner_generation
            || next
                .service_observed_at
                .is_none_or(|previous| observed_at <= previous)
        {
            return Err(LocalFenceError::Changed);
        }

        for (operation_id, digest, scopes) in &expected {
            let attempt = match next.operations.get(operation_id) {
                Some(current)
                    if current.digest != *digest
                        || current.scopes.as_slice() != scopes.as_slice() =>
                {
                    return Err(LocalFenceError::Conflict);
                }
                Some(current) if current.state == OperationState::Active => continue,
                // A durable publication can outlive local reconciliation. Only
                // the exact completed plan may stay released during renewal.
                Some(current)
                    if current.state == OperationState::Completed
                        && published.contains(operation_id) =>
                {
                    continue;
                }
                Some(current) if current.state == OperationState::RolledBack => current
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
            let new_scopes = scopes
                .iter()
                .filter(|scope| !next.scopes.contains_key(scope))
                .count();
            if next.scopes.len().saturating_add(new_scopes) > self.max_scopes {
                return Err(LocalFenceError::Capacity);
            }
            for scope in scopes {
                let mut entry = next.scopes.get(scope).cloned().unwrap_or_default();
                entry.generation = entry
                    .generation
                    .checked_add(1)
                    .ok_or(LocalFenceError::Capacity)?;
                entry.operations.insert(*operation_id);
                next.scopes.insert(*scope, entry);
            }
            next.operations.insert(
                *operation_id,
                Operation {
                    digest: *digest,
                    scopes: scopes.to_vec(),
                    state: OperationState::Active,
                    attempt,
                },
            );
        }

        self.publish_service_renewal(next, observed_at, deadline)
    }

    // Both renewal paths hold the writer lock across the scope update,
    // publication and continuity check. Concurrent registration CAS operations
    // carry the same lease object into their snapshots.
    fn publish_service_renewal(
        &self,
        mut next: State,
        observed_at: Instant,
        deadline: Instant,
    ) -> Result<(), LocalFenceError> {
        let old = next.service_deadline().ok_or(LocalFenceError::Blocked)?;
        if deadline <= old || Instant::now() >= old {
            return Err(LocalFenceError::Changed);
        }
        let lease = Arc::new(LeaseDeadline::pending(old));
        next.service_lease = Some(lease.clone());
        next.service_observed_at = Some(observed_at);
        self.publish_writer_state(next)?;
        if !lease.confirm(deadline) {
            self.writer_failed.store(true, Ordering::Release);
            metrics::counter!("astral_local_service_lease_late_renewal_total").increment(1);
            return Err(LocalFenceError::Unavailable);
        }
        metrics::counter!("astral_local_service_lease_renew_total").increment(1);
        Ok(())
    }

    /// Test fixture for renewal when the authoritative active set is empty.
    #[cfg(any(test, feature = "test-support"))]
    pub fn renew_service_lease(
        &self,
        epoch: &LocalServiceLeaseEpoch,
        observed_at: Instant,
        valid_for: Duration,
    ) -> Result<(), LocalFenceError> {
        self.renew_service_lease_for_plans(epoch, observed_at, valid_for, &[])
    }

    /// Convert an expired candidate deadline into local isolation.
    /// Readers already fail closed without waiting for this maintenance step.
    pub fn isolate_if_service_lease_expired(&self) -> Result<bool, LocalFenceError> {
        if !self.require_service_lease {
            return Ok(false);
        }
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
        if next.isolated || self.service_lease_is_current(&next) {
            return Ok(false);
        }
        next.isolated = true;
        next.service_lease = None;
        next.service_observed_at = None;
        let Some(generation) = next.node_generation.checked_add(1) else {
            self.writer_failed.store(true, Ordering::Release);
            return Err(LocalFenceError::Capacity);
        };
        next.node_generation = generation;
        self.publish_writer_state(next).inspect_err(|_| {
            self.writer_failed.store(true, Ordering::Release);
        })?;
        metrics::counter!("astral_local_service_lease_expired_total").increment(1);
        Ok(true)
    }

    /// Locally isolate the node, invalidating every outstanding observation.
    pub fn isolate(&self) -> Result<(), LocalFenceError> {
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
        next.service_lease = None;
        next.service_observed_at = None;
        // Even an already-isolated node may have experienced a new failure.
        let Some(generation) = next.node_generation.checked_add(1) else {
            // Exhaustion must never leave an active node serving old state.
            next.isolated = true;
            if self.publish_writer_state(next).is_err() {
                self.writer_failed.store(true, Ordering::Release);
            }
            return Err(LocalFenceError::Capacity);
        };
        next.node_generation = generation;
        next.isolated = true;
        let result = self.publish_writer_state(next).inspect_err(|_| {
            self.writer_failed.store(true, Ordering::Release);
        });
        self.publication_changed.send_replace(());
        result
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
        let drained = state.active().next().is_none();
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
    ) -> Result<LocalServiceLeaseEpoch, LocalFenceError> {
        if !Arc::ptr_eq(&self.owner, &checkpoint.owner)
            || *reconciled_digest == [0; 32]
            || next_node_generation != checkpoint.next_local_generation()?
        {
            return Err(LocalFenceError::Changed);
        }
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
        if !next.isolated
            || next.node_generation != checkpoint.node_generation
            || next.active().next().is_some()
            || !self.service_lease_is_current(&next)
        {
            return Err(LocalFenceError::Blocked);
        }
        next.node_generation = next_node_generation;
        next.isolated = false;
        next.service_owner_generation = next
            .service_owner_generation
            .checked_add(1)
            .ok_or(LocalFenceError::Capacity)?;
        let epoch = LocalServiceLeaseEpoch {
            owner: Arc::clone(&self.owner),
            node_generation: next.node_generation,
            owner_generation: next.service_owner_generation,
            captured_at: Instant::now(),
        };
        self.publish_writer_state(next)?;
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
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
        if !next.isolated || next.node_generation != checkpoint.node_generation {
            return Err(LocalFenceError::Changed);
        }
        if !self.service_lease_is_current(&next) {
            return Err(LocalFenceError::Blocked);
        }
        next.node_generation = next
            .node_generation
            .checked_add(1)
            .ok_or(LocalFenceError::Capacity)?;
        next.isolated = false;
        self.publish_writer_state(next)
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
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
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
        next.service_lease = None;
        next.service_observed_at = None;
        self.publish_writer_state(next)
    }

    /// Atomically open a local fence for all scopes of an operation. Exact
    /// duplicate delivery is idempotent; reuse with other scopes is rejected.
    pub fn begin(
        &self,
        operation: AuthorizationId,
        digest: [u8; 32],
        scopes: &[LocalFenceScope],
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
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
        let attempt = match next.operations.get(&operation) {
            Some(existing) if existing.digest != digest || existing.scopes != scopes => {
                return Err(LocalFenceError::Conflict);
            }
            Some(existing) if existing.state == OperationState::Active => {
                return Ok(LocalFenceBegin::AlreadyOpen);
            }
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
        let new_scopes = scopes
            .iter()
            .filter(|scope| !next.scopes.contains_key(scope))
            .count();
        if next.scopes.len().saturating_add(new_scopes) > self.max_scopes {
            return Err(LocalFenceError::Capacity);
        }
        if next.isolated {
            next.service_lease = None;
            next.service_observed_at = None;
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
                scopes,
                state: OperationState::Active,
                attempt,
            },
        );
        self.publish_writer_state(next)?;
        Ok(LocalFenceBegin::Opened(LocalFenceLease {
            owner: Arc::clone(&self.owner),
            operation,
            digest,
            attempt,
        }))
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
        if state.isolated || !self.service_lease_is_current(&state) {
            return Err(LocalFenceError::Blocked);
        }
        let entry = state
            .operations
            .get(&operation)
            .ok_or(LocalFenceError::Changed)?;
        if entry.digest != digest || entry.state != OperationState::Active {
            return Err(LocalFenceError::Changed);
        }
        let drained = !state.active().any(|(_, scopes)| {
            entry
                .scopes
                .iter()
                .any(|scope| scopes.binary_search(scope).is_ok())
        });
        if self.writer_unavailable() || !self.service_lease_is_current(&state) {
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
        if state.isolated || !self.service_lease_is_current(&state) {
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
        if state.active().any(|(_, scopes)| {
            operation
                .scopes
                .iter()
                .any(|scope| scopes.binary_search(scope).is_ok())
        }) {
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
            || !self.service_lease_is_current(&state)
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
        if state.active().any(|(_, scopes)| {
            operation
                .scopes
                .iter()
                .any(|scope| scopes.binary_search(scope).is_ok())
        }) {
            return Err(LocalFenceError::Blocked);
        }
        if self.writer_unavailable()
            || !self.service_lease_is_current(&state)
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
        if state.isolated || !self.service_lease_is_current(&state) {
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
        let drained = !state.active().any(|(id, scopes)| {
            !excluded_ids.contains(id)
                && operation
                    .scopes
                    .iter()
                    .any(|scope| scopes.binary_search(scope).is_ok())
        });
        if self.writer_unavailable()
            || !self.service_lease_is_current(&state)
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
        if state.isolated || !self.service_lease_is_current(&state) {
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
        if state.active().any(|(_, scopes)| {
            operation
                .scopes
                .iter()
                .any(|scope| scopes.binary_search(scope).is_ok())
        }) {
            return Err(LocalFenceError::Blocked);
        }
        if state.node_generation == 0
            || self.writer_unavailable()
            || !self.service_lease_is_current(&state)
        {
            return Err(LocalFenceError::Unavailable);
        }
        let evidence_digest = self.local_drain_digest(
            plan,
            lease.operation,
            lease.digest,
            lease.attempt,
            state.node_generation,
        );
        if self.writer_unavailable() || !self.service_lease_is_current(&state) {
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
        if state.isolated || !self.service_lease_is_current(&state) {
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
        if state.isolated || !self.service_lease_is_current(&state) {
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
            || !self.service_lease_is_current(&state)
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
        if state.active().any(|(_, scopes)| {
            operation
                .scopes
                .iter()
                .any(|scope| scopes.binary_search(scope).is_ok())
        }) {
            return Err(LocalFenceError::Blocked);
        }
        if self.writer_unavailable()
            || !self.service_lease_is_current(&state)
            || evidence
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(())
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
        let _guard = self.lock_writer()?;
        let mut next = (**self.snapshot.load()).clone();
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
            next.service_lease = None;
            next.service_observed_at = None;
            next.node_generation = next
                .node_generation
                .checked_add(1)
                .ok_or(LocalFenceError::Capacity)?;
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
        self.publish_checked_writer_state(next, check)?;
        self.publication_changed.send_replace(());
        Ok(())
    }

    /// Scheduling hint only. Admission still requires observe and final validation.
    pub fn rule_set_publication_pending(
        &self,
        tenant: AuthorizationId,
        rule_set: AuthorizationId,
    ) -> Result<bool, LocalFenceError> {
        let state = self.snapshot.load();
        if self.writer_unavailable() || state.isolated || !self.service_lease_is_current(&state) {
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
        self.observe_inner(scopes, None)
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
        )
    }

    fn observe_inner(
        &self,
        scopes: &[LocalFenceScope],
        owned_operation: Option<OwnedFenceStamp>,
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
            if state.isolated || !self.service_lease_is_current(&state) {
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
                if entry.is_some_and(|entry| has_other_operations(entry, owned_operation.as_ref()))
                {
                    return Err(LocalFenceError::Blocked);
                }
                observed.push((*scope, entry.map_or(0, |entry| entry.generation)));
            }
            if state.active_requests.contains_key(&id) {
                return Err(LocalFenceError::Unavailable);
            }
            let mut next = (*state).clone();
            let active = Arc::new(ActiveGroup::new(dependencies.clone()));
            next.active_requests.insert(id, active.clone());
            let previous = self.snapshot.compare_and_swap(&state, Arc::new(next));
            if Arc::ptr_eq(&*previous, &state) {
                let registration = Arc::new(RequestRegistration {
                    group: Arc::new(RegistrationGroup {
                        id,
                        active,
                        snapshot: Arc::clone(&self.snapshot),
                    }),
                });
                if self.writer_unavailable() {
                    return Err(LocalFenceError::Unavailable);
                }
                let observation = LocalFenceObservation {
                    owner: Arc::clone(&self.owner),
                    node_generation: state.node_generation,
                    service_deadline: state.service_deadline(),
                    scopes: observed.into(),
                    registration,
                    owned_operation,
                };
                self.recheck(&observation)?;
                return Ok(observation);
            }
        }
        Err(LocalFenceError::Unavailable)
    }

    /// Recheck before returning a candidate decision. This is an additional
    /// deny-only condition, not a replacement for the authoritative rechecks.
    pub fn recheck(&self, observation: &LocalFenceObservation) -> Result<(), LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        if !Arc::ptr_eq(&self.owner, &observation.owner) {
            return Err(LocalFenceError::Changed);
        }
        let state = self.snapshot.load();
        if state.isolated
            || !self.service_lease_is_current(&state)
            || observation
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Blocked);
        }
        if state.node_generation != observation.node_generation {
            return Err(LocalFenceError::Changed);
        }
        if !owned_fence_is_current(&state, observation.owned_operation.as_ref()) {
            return Err(LocalFenceError::Changed);
        }
        for (scope, generation) in observation.scopes.iter() {
            let entry = state.scopes.get(scope);
            if entry.is_some_and(|entry| {
                has_other_operations(entry, observation.owned_operation.as_ref())
            }) {
                return Err(LocalFenceError::Blocked);
            }
            if entry.map_or(0, |entry| entry.generation) != *generation {
                return Err(LocalFenceError::Changed);
            }
        }
        if self.writer_unavailable()
            || !self.service_lease_is_current(&state)
            || observation
                .service_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(LocalFenceError::Unavailable);
        }
        Ok(())
    }

    // Writers serialize scope changes with the mutex. Group installation and
    // removal use CAS. Resident requests only change the group counter.
    fn publish_writer_state(&self, next: State) -> Result<(), LocalFenceError> {
        self.publish_checked_writer_state(next, || Ok(()))
    }

    fn publish_checked_writer_state(
        &self,
        mut next: State,
        check: impl Fn() -> Result<(), LocalFenceError>,
    ) -> Result<(), LocalFenceError> {
        for _ in 0..MAX_SNAPSHOT_RETRIES {
            let current = self.snapshot.load_full();
            next.active_requests = current.active_requests.clone();
            // Registrations racing the check change the snapshot pointer and
            // force another check, including the captured service deadline.
            check()?;
            let previous = self
                .snapshot
                .compare_and_swap(&current, Arc::new(next.clone()));
            if Arc::ptr_eq(&*previous, &current) {
                return Ok(());
            }
        }
        Err(LocalFenceError::Unavailable)
    }

    fn lock_writer(&self) -> Result<MutexGuard<'_, ()>, LocalFenceError> {
        if self.writer_unavailable() {
            return Err(LocalFenceError::Unavailable);
        }
        self.writer.lock().map_err(|_| {
            self.writer_failed.store(true, Ordering::Release);
            LocalFenceError::Unavailable
        })
    }

    fn writer_unavailable(&self) -> bool {
        if self.writer_failed.load(Ordering::Acquire) || self.writer.is_poisoned() {
            self.writer_failed.store(true, Ordering::Release);
            return true;
        }
        false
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

fn has_other_operations(entry: &Entry, owned: Option<&OwnedFenceStamp>) -> bool {
    entry
        .operations
        .iter()
        .any(|operation| owned.is_none_or(|owned| *operation != owned.operation))
}

#[cfg(test)]
mod tests;
