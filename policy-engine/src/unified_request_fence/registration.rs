//! A local session stamp retains its registration group without holding
//! an active request. Only the last response clone
//! releases a reader. Owned operations keep distinct, non-shareable IDs.
use super::{LocalFenceError, LocalFenceScope, State};
use arc_swap::ArcSwap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Weak,
};

pub(super) struct ActiveGroup {
    pub(super) scopes: Arc<[LocalFenceScope]>,
    readers: AtomicUsize,
    deliveries: AtomicUsize,
}

impl ActiveGroup {
    pub(super) fn new(scopes: Arc<[LocalFenceScope]>, eager: bool) -> Self {
        Self {
            scopes,
            readers: AtomicUsize::new(usize::from(eager)),
            deliveries: AtomicUsize::new(0),
        }
    }

    pub(super) fn active(&self) -> bool {
        self.readers.load(Ordering::SeqCst) != 0 || self.deliveries.load(Ordering::SeqCst) != 0
    }
}

impl State {
    pub(super) fn track_group(&mut self, id: u64, group: Arc<ActiveGroup>) {
        for &scope in group.scopes.iter() {
            self.by_scope.insert((scope, id), group.clone());
        }
        self.active_requests.insert(id, group);
    }
    fn forget_group(&mut self, id: u64, group: &ActiveGroup) {
        for &scope in group.scopes.iter() {
            self.by_scope.remove(&(scope, id));
        }
        self.active_requests.remove(&id);
    }
    /// The immutable reverse index and group directory are installed in
    /// the very same CAS. Only the affected scopes need to be drained.
    pub(super) fn has_readers(
        &self,
        scopes: &[LocalFenceScope],
        excluded: impl Fn(&u64) -> bool,
    ) -> bool {
        std::sync::atomic::fence(Ordering::SeqCst);
        scopes.iter().any(|&scope| {
            self.by_scope
                .range((scope, 0)..=(scope, u64::MAX))
                .any(|((_, id), group)| !excluded(id) && group.active())
        })
    }
}

// Sessions live inside State.view. A weak back-reference avoids a cycle
// through the current image, while keeping this allocation identity unique.
pub(super) struct RegistrationGroup {
    pub(super) id: u64,
    pub(super) snapshot: Weak<ArcSwap<State>>,
    pub(super) active: Arc<ActiveGroup>,
}

impl RegistrationGroup {
    pub(super) fn belongs_to(&self, snapshot: &Arc<ArcSwap<State>>) -> bool {
        std::ptr::eq(self.snapshot.as_ptr(), Arc::as_ptr(snapshot))
    }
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
            eager: true,
        }))
    }

    pub(super) fn enter_delivery(
        self: &Arc<Self>,
    ) -> Result<LocalDeliveryRegistration, LocalFenceError> {
        self.active
            .deliveries
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .map_err(|_| LocalFenceError::Capacity)?;
        Ok(LocalDeliveryRegistration {
            group: self.clone(),
        })
    }
}

pub(super) struct RequestRegistration {
    pub(super) group: Arc<RegistrationGroup>,
    pub(super) eager: bool,
}

/// A delivery that has entered the local fence. The owner checks the
/// observation after registration and releases this token on failure or drop.
pub struct LocalDeliveryRegistration {
    group: Arc<RegistrationGroup>,
}

impl Drop for LocalDeliveryRegistration {
    fn drop(&mut self) {
        self.group.active.deliveries.fetch_sub(1, Ordering::SeqCst);
    }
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
        if self.eager {
            self.group.active.readers.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for RegistrationGroup {
    fn drop(&mut self) {
        let Some(snapshot) = self.snapshot.upgrade() else {
            return;
        };
        for _ in 0..super::MAX_SNAPSHOT_RETRIES {
            let current = snapshot.load_full();
            if !current.active_requests.contains_key(&self.id) {
                return;
            }
            let mut next = (*current).clone();
            next.forget_group(self.id, &self.active);
            let previous = snapshot.compare_and_swap(&current, Arc::new(next));
            if Arc::ptr_eq(&*previous, &current) {
                return;
            }
        }
        // No reader can reuse the ID. Capacity remains charged on contention.
        metrics::counter!("astral_local_fence_request_release_exhausted_total").increment(1);
    }
}
