//! Publish one immutable dependency set per resident image. The directory
//! retains its group, never a live request. Only the last response clone
//! releases a reader. Owned operations keep distinct, non-shareable IDs.
use super::{LocalFenceError, LocalFenceScope, State};
use arc_swap::ArcSwap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

pub(super) struct ActiveGroup {
    pub(super) scopes: Arc<[LocalFenceScope]>,
    readers: AtomicUsize,
}

impl ActiveGroup {
    pub(super) fn new(scopes: Arc<[LocalFenceScope]>) -> Self {
        Self {
            scopes,
            readers: AtomicUsize::new(1),
        }
    }

    pub(super) fn active(&self) -> bool {
        self.readers.load(Ordering::SeqCst) != 0
    }
}

// Keep the owner out of State to avoid a cycle through the snapshot.
pub(super) struct RegistrationGroup {
    pub(super) id: u64,
    pub(super) snapshot: Arc<ArcSwap<State>>,
    pub(super) active: Arc<ActiveGroup>,
}

impl RegistrationGroup {
    pub(super) fn enter(self: &Arc<Self>) -> Result<Arc<RequestRegistration>, LocalFenceError> {
        // Publish before looking for a barrier. A writer publishes its
        // barrier before sampling active groups. Either the writer counts
        // this reader or the reader must reject the changed stamp.
        self.active
            .readers
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .map_err(|_| LocalFenceError::Capacity)?;
        Ok(Arc::new(RequestRegistration {
            group: self.clone(),
        }))
    }
}

pub(super) struct RequestRegistration {
    pub(super) group: Arc<RegistrationGroup>,
}

impl std::fmt::Debug for RequestRegistration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequestRegistration")
            .field("group", &self.group.id)
            .finish()
    }
}

impl Drop for RequestRegistration {
    fn drop(&mut self) {
        self.group.active.readers.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for RegistrationGroup {
    fn drop(&mut self) {
        for _ in 0..super::MAX_SNAPSHOT_RETRIES {
            let current = self.snapshot.load_full();
            if !current.active_requests.contains_key(&self.id) {
                return;
            }
            let mut next = (*current).clone();
            next.active_requests.remove(&self.id);
            let previous = self.snapshot.compare_and_swap(&current, Arc::new(next));
            if Arc::ptr_eq(&*previous, &current) {
                return;
            }
        }
        // No reader can reuse the ID. Capacity remains charged on contention.
        metrics::counter!("astral_local_fence_request_release_exhausted_total").increment(1);
    }
}

/// A wake-up hint for a previously resident key. Holds neither policy facts,
/// a request registration nor an old decision. Admission requires a fresh
/// image, the original authenticated request and a full engine evaluation.
#[derive(Clone)]
pub struct PendingPublication {
    change: tokio::sync::watch::Receiver<()>,
    owner: std::sync::Weak<super::LocalRequestFence>,
    generation: u64,
    service_owner: u64,
    operation: super::AuthorizationId,
    digest: [u8; 32],
    attempt: Option<u64>,
}

impl super::LocalRequestFence {
    /// A verified PREPARE in the membership transaction may arrive before
    /// the local message. Subscribe even when no operation exists locally.
    /// The only effect is to allow a future fresh observation.
    pub fn watch_publication(
        self: &Arc<Self>,
        operation: super::AuthorizationId,
        digest: [u8; 32],
    ) -> Option<PendingPublication> {
        let change = self.publication_changed.subscribe();
        let state = self.snapshot.load();
        if self.writer_unavailable()
            || state.isolated
            || !self.service_lease_is_current(&state)
            || operation.as_bytes() == &[0; 16]
            || digest == [0; 32]
        {
            return None;
        }
        let attempt = match state.operations.get(&operation) {
            Some(entry) if entry.digest != digest => return None,
            Some(entry) => Some(entry.attempt),
            None => None,
        };
        Some(PendingPublication {
            change,
            owner: Arc::downgrade(self),
            generation: state.node_generation,
            service_owner: state.service_owner_generation,
            operation,
            digest,
            attempt,
        })
    }

    pub(crate) fn pending_publication(
        self: &Arc<Self>,
        stamp: &super::MemoryStamp,
    ) -> Option<PendingPublication> {
        // Subscribe before sampling the state to avoid a missed close.
        let change = self.publication_changed.subscribe();
        let state = self.snapshot.load();
        if self.writer_unavailable()
            || state.isolated
            || !self.service_lease_is_current(&state)
            || state.node_generation != stamp.generation
            || state.service_owner_generation != stamp.owner
            || !Arc::ptr_eq(&stamp.group.snapshot, &self.snapshot)
        {
            return None;
        }
        let operation = stamp.scopes.iter().find_map(|(scope, _)| {
            if !matches!(
                scope,
                LocalFenceScope::GlobalRuleSet { .. } | LocalFenceScope::RuleSet { .. }
            ) {
                return None;
            }
            state.scopes.get(scope)?.operations.first().copied()
        })?;
        let entry = state.operations.get(&operation)?;
        (entry.state == super::OperationState::Active).then(|| PendingPublication {
            change,
            owner: Arc::downgrade(self),
            generation: state.node_generation,
            operation,
            service_owner: state.service_owner_generation,
            digest: entry.digest,
            attempt: Some(entry.attempt),
        })
    }
}

impl PendingPublication {
    /// Scheduling signal only. Check the exact attempt after a notification
    /// and when an otherwise idle partition publisher runs maintenance.
    pub fn is_resolved(&self) -> Result<bool, LocalFenceError> {
        let owner = self.owner.upgrade().ok_or(LocalFenceError::Unavailable)?;
        let state = owner.snapshot.load();
        if owner.writer_unavailable()
            || state.isolated
            || !owner.service_lease_is_current(&state)
            || state.node_generation != self.generation
            || state.service_owner_generation != self.service_owner
        {
            return Err(LocalFenceError::Blocked);
        }
        let Some(op) = state.operations.get(&self.operation) else {
            return if self.attempt.is_none() {
                Ok(false)
            } else {
                Err(LocalFenceError::Changed)
            };
        };
        if op.digest != self.digest || self.attempt.is_some_and(|expected| op.attempt != expected) {
            return Err(LocalFenceError::Changed);
        }
        Ok(op.state != super::OperationState::Active)
    }

    /// Caller bounds the wait by its original deadline. A wake-up can only
    /// schedule a load, including after a confirmed rollback.
    pub async fn resolved(mut self) -> bool {
        loop {
            match self.is_resolved() {
                Ok(true) => return true,
                Err(_) => return false,
                Ok(false) => {}
            }
            if self.change.changed().await.is_err() {
                return false;
            }
        }
    }
}
