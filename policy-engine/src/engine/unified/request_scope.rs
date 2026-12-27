//! One process-local read phase per dispatched request. The task owns the
//! phase, including cancellation. It cannot be cloned into detached tasks or
//! sent across a transport. No locks or borrowed facts cross an await.
use astral_authorization_root::{
    memory_v1_request::RequestRootExtension,
    memory_v1_root::{RequestRootReader, RootMetadata},
    memory_v1_session::{RequestSessionExtension, SessionFinalCheck, VerifiedSessionFacts},
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Weak,
};
use std::{cell::RefCell, collections::BTreeMap, future::Future, time::Instant};

use super::{
    CandidateDependencySnapshot, DecisionLocalFence, DecisionProof, LocalFenceScope,
    LocalRequestFence, UnifiedPendingReason, UnifiedPolicyEvidence, UnifiedPolicyRequest,
    MAX_TIMEOUT,
};

tokio::task_local! {
    static PHASE: RefCell<ReadPhase>;
}

/// Bind the complete handler future once. Nested modules share its phase.
/// Response emission and commit remain subject to their own retained guards.
pub async fn with_unified_request_scope<F: Future>(work: F) -> F::Output {
    if PHASE.try_with(|_| ()).is_ok() {
        return work.await;
    }
    #[cfg(feature = "test-support")]
    tracing::event!(name: "scope", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    let phase = ReadPhase::new();
    let mut cancellation = CancelOnDrop(Some(phase.guard.clone()));
    let result = PHASE.scope(RefCell::new(phase), work).await;
    // Only a normal return can hand validity to the response body.
    #[cfg(feature = "test-support")]
    tracing::event!(name: "release", target: "astral::read_phase", tracing::Level::TRACE, boundary=true);
    cancellation.0 = None;
    result
}

struct CancelOnDrop(Option<PhaseGuard>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(guard) = &self.0 {
            guard.invalidate();
        }
    }
}

/// A response can retain this signal without retaining the analysis directory.
#[derive(Debug, Clone)]
pub(super) struct PhaseGuard(Arc<AtomicBool>);

impl PartialEq for PhaseGuard {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for PhaseGuard {}

impl PhaseGuard {
    pub(super) fn current(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    fn invalidate(&self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Keep each capture, audit and recheck within the original request budget.
pub(super) fn deadline(timeout: std::time::Duration) -> tokio::time::Instant {
    let limit = tokio::time::Instant::now() + timeout;
    PHASE
        .try_with(|phase| {
            limit.min(tokio::time::Instant::from_std(
                phase.borrow().started + MAX_TIMEOUT,
            ))
        })
        .unwrap_or(limit)
}

pub(super) fn guard(deadline: &mut Instant) -> Option<PhaseGuard> {
    PHASE
        .try_with(|phase| {
            let phase = phase.borrow();
            *deadline = (*deadline).min(phase.started + MAX_TIMEOUT);
            phase.guard.clone()
        })
        .ok()
}

/// Response guards may outlive their handler. A new authority recheck,
/// however, must run in the phase that produced the candidate.
pub(super) fn owns(original: Option<&PhaseGuard>) -> bool {
    PHASE
        .try_with(|phase| {
            let phase = phase.borrow();
            Some(&phase.guard) == original && phase.guard.current()
        })
        .unwrap_or_else(|_| original.is_none())
}

// A process-local adapter pins a weak scope identity plus owned descriptors.
// Never retain a reader or a session lock in the task-local directory.
struct RootObservation {
    root: RequestRootExtension,
    metadata: RootMetadata,
    actor: VerifiedSessionFacts,
}

struct ReadPhase {
    root: Option<Box<RootObservation>>,
    started: Instant,
    actor: Option<CandidateDependencySnapshot>,
    authority: Option<[u8; 32]>,
    issuer: Option<Arc<()>>,
    registrations: BTreeMap<Vec<LocalFenceScope>, Weak<DecisionLocalFence>>,
    observed_at: i64,
    guard: PhaseGuard,
    analyses: BTreeMap<[u8; 32], DecisionProof>,
}

impl ReadPhase {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            root: None,
            actor: None,
            authority: None,
            issuer: None,
            registrations: BTreeMap::new(),
            observed_at: 0,
            guard: PhaseGuard(Arc::new(AtomicBool::new(true))),
            analyses: BTreeMap::new(),
        }
    }

    fn observe(
        &mut self,
        authority: [u8; 32],
        issuer: Option<&Arc<()>>,
        evidence: &UnifiedPolicyEvidence,
    ) -> Result<(), UnifiedPendingReason> {
        if self.root.is_some()
            || !self.guard.current()
            || self.started.elapsed() >= MAX_TIMEOUT
            || evidence.observed_at < self.observed_at
        {
            return Err(UnifiedPendingReason::Changed);
        }
        if self.actor.is_none() {
            self.issuer = issuer.cloned();
        } else {
            match (&self.issuer, issuer) {
                (None, None) => {}
                (Some(a), Some(b)) if Arc::ptr_eq(a, b) => {}
                _ => return Err(UnifiedPendingReason::Changed),
            }
        }
        let actor = self
            .actor
            .get_or_insert_with(|| evidence.dependencies.clone());
        if *self.authority.get_or_insert(authority) != authority
            || !actor.same_actor_view(&evidence.dependencies)
        {
            return Err(UnifiedPendingReason::Changed);
        }
        self.observed_at = evidence.observed_at;
        Ok(())
    }
}

/// Bind local evidence to the same lifecycle as signed observations. Mixing
/// the two sources or rotating request roots poisons the entire phase.
/// Direct synchronous callers still own a request root and its final check.
pub(crate) fn with_root_context<T>(
    root: &RequestRootExtension,
    session: &RequestSessionExtension,
    work: impl for<'a> FnOnce(
        &'a VerifiedSessionFacts,
        &'a RequestRootReader,
        Option<SessionFinalCheck<'a>>,
    ) -> T,
) -> Result<T, ()> {
    session
        .with_authoritative_context(root, |facts, reader, check| {
            let current = PHASE
                .try_with(|phase| {
                    let Ok(mut phase) = phase.try_borrow_mut() else {
                        return false;
                    };
                    let valid = check.is_some()
                        && phase.guard.current()
                        && phase.started.elapsed() < MAX_TIMEOUT
                        && phase.actor.is_none()
                        && phase.root.as_ref().is_none_or(|prior| {
                            session.is_bound_to(&prior.root)
                                && prior.metadata == reader.metadata()
                                && prior.actor == *facts
                        });
                    if !valid {
                        phase.guard.invalidate();
                        return false;
                    }
                    phase.root.get_or_insert_with(|| {
                        Box::new(RootObservation {
                            root: root.clone(),
                            metadata: reader.metadata(),
                            actor: facts.clone(),
                        })
                    });
                    true
                })
                .unwrap_or(true);
            if !current {
                return Err(());
            }
            let output = work(facts, reader, check);
            let live = PHASE
                .try_with(|phase| {
                    let phase = phase.borrow();
                    phase.guard.current() && phase.started.elapsed() < MAX_TIMEOUT
                })
                .unwrap_or(true);
            live.then_some(output).ok_or(())
        })
        .map_err(|_| invalidate_on_change(&UnifiedPendingReason::Changed))?
}

/// Local policy clocks may advance across actions, never go backwards.
pub(crate) fn observe_root_time(now: i64) -> Option<i64> {
    PHASE
        .try_with(|phase| {
            let mut phase = phase.try_borrow_mut().ok()?;
            if !phase.guard.current() || phase.root.is_none() || now < phase.observed_at {
                phase.guard.invalidate();
                return None;
            }
            phase.observed_at = now;
            Some(now)
        })
        .unwrap_or(Some(now))
}

/// Only reached after fresh authority authentication and index validation.
/// The key includes the entire typed operation and verified evidence. A hit
/// saves rule matching only; never reuse a verdict, audit receipt or fence.
/// Replica reads share actor and clock invariants, never signed proof keys.
pub(super) fn observe_replica(
    authority: [u8; 32],
    issuer: &Arc<()>,
    evidence: &UnifiedPolicyEvidence,
) -> Result<(), UnifiedPendingReason> {
    PHASE
        .try_with(|phase| {
            let mut phase = phase
                .try_borrow_mut()
                .map_err(|_| UnifiedPendingReason::Changed)?;
            let result = phase.observe(authority, Some(issuer), evidence);
            if result.is_err() {
                phase.guard.invalidate();
            }
            result
        })
        .unwrap_or(Ok(()))
}

pub(super) fn observe_group(
    authority: [u8; 32],
    evidence: &UnifiedPolicyEvidence,
) -> Result<(), UnifiedPendingReason> {
    PHASE
        .try_with(|phase| {
            phase
                .try_borrow_mut()
                .map_err(|_| UnifiedPendingReason::Changed)?
                .observe(authority, None, evidence)
        })
        .unwrap_or(Ok(()))
}

pub(super) fn analyze(
    request: &UnifiedPolicyRequest,
    evidence: &UnifiedPolicyEvidence,
    authority: [u8; 32],
    state: [u8; 32],
    prior: Option<&DecisionProof>,
    key: impl FnOnce() -> [u8; 32],
) -> Result<DecisionProof, UnifiedPendingReason> {
    PHASE
        .try_with(|phase| {
            let mut phase = phase
                .try_borrow_mut()
                .map_err(|_| UnifiedPendingReason::Changed)?;
            if let Err(error) = phase.observe(authority, None, evidence) {
                phase.guard.invalidate();
                return Err(error);
            }
            if prior.is_some() {
                return DecisionProof::verify_or_analyze(
                    request, evidence, authority, state, prior,
                );
            }
            let key = key();
            let cached = phase.analyses.get(&key);
            let proof =
                DecisionProof::verify_or_analyze(request, evidence, authority, state, cached)?;
            // Saturation only disables the optimization. Never evict the pinned actor.
            if phase.analyses.len() < 256 {
                phase.analyses.insert(key, proof);
            }
            Ok(proof)
        })
        .unwrap_or_else(|_| {
            DecisionProof::verify_or_analyze(request, evidence, authority, state, prior)
        })
}

pub(super) fn invalidate_on_change(reason: &UnifiedPendingReason) {
    if *reason == UnifiedPendingReason::Changed {
        let _ = PHASE.try_with(|phase| phase.borrow().guard.invalidate());
    }
}

/// Share only ordinary signed read registrations with identical dependencies.
/// The request does not keep a discarded decision alive. Resident readers
/// must enter their image group and owned operations require distinct IDs.
pub(super) fn register_read(
    fence: &Arc<LocalRequestFence>,
    scopes: Vec<LocalFenceScope>,
) -> Result<Arc<DecisionLocalFence>, UnifiedPendingReason> {
    let register = || {
        let observation = fence
            .observe(&scopes)
            .map_err(|_| UnifiedPendingReason::Changed)?;
        Ok(Arc::new(DecisionLocalFence {
            owner: Arc::clone(fence),
            observation,
            owned_lease: None,
        }))
    };
    PHASE
        .try_with(|phase| {
            let mut phase = phase
                .try_borrow_mut()
                .map_err(|_| UnifiedPendingReason::Changed)?;
            if let Some(existing) = phase.registrations.get(&scopes).and_then(Weak::upgrade) {
                if !Arc::ptr_eq(fence, &existing.owner) || !existing.unchanged() {
                    phase.guard.invalidate();
                    return Err(UnifiedPendingReason::Changed);
                }
                return Ok(existing);
            }
            let guard = register()?;
            if phase.registrations.len() < 256 || phase.registrations.contains_key(&scopes) {
                phase
                    .registrations
                    .insert(scopes.clone(), Arc::downgrade(&guard));
            }
            Ok(guard)
        })
        .unwrap_or_else(|_| register())
}
