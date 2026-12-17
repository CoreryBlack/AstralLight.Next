//! Single writer, immutable tenant views. Expiry and activity use monotonic
//! time. Neither a queued request nor a reader may renew its own permissions.
use super::PartitionMember;
use super::{Id, Key, Loaded, PartitionLease, Payload, Slot, MAX_PER_TENANT, MAX_TENANTS, REFRESH};
use arc_swap::ArcSwap;
use policy_engine::unified_request_fence::PendingPublication;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const IDLE: Duration = Duration::from_secs(30);

pub(super) struct Entry {
    pub(super) slot: Arc<Slot>,
    pub(super) payload: Payload,
    created: Instant,
    last_used: AtomicU64,
}

impl Entry {
    fn touch(&self) {
        let age = self.created.elapsed().as_secs();
        if self.last_used.load(Ordering::Relaxed) < age {
            self.last_used.fetch_max(age, Ordering::Relaxed);
        }
    }
    fn idle(&self) -> bool {
        self.created
            .elapsed()
            .as_secs()
            .saturating_sub(self.last_used.load(Ordering::Relaxed))
            >= IDLE.as_secs()
    }
}

#[derive(Clone, Default)]
pub(super) struct Partition {
    pub(super) lease: Option<PartitionLease>,
    pub(super) entries: BTreeMap<Key, Arc<Entry>>,
}

impl Partition {
    fn invalidate(&self) {
        for entry in self.entries.values() {
            entry.slot.invalidate();
        }
    }

    fn admits(&self, next: Option<PartitionLease>) -> bool {
        match (self.lease, next) {
            (None, None) => true,
            (None, Some(_)) => self.entries.is_empty(),
            (Some(_), None) => false,
            (Some(old), Some(new)) => {
                if new.epoch == old.epoch {
                    super::same_term(old, new)
                        && new.issued_us >= old.issued_us
                        && new.session_revision >= old.session_revision
                        && new.observed_us >= old.observed_us
                } else {
                    new.epoch > old.epoch
                        && new.revision >= old.revision
                        && new.session_revision >= old.session_revision
                        && (new.head.checkpoint.generation > old.head.checkpoint.generation
                            || new.head == old.head)
                }
            }
        }
    }
}

// Only retain a wake-up after eviction, never the slot, user facts or rule
// body. This also lets an idle publisher progress when only followers read.
struct Retired {
    until: Instant,
    change: PendingPublication,
    writer: Option<(PartitionMember, u64)>,
}

#[derive(Default)]
pub(super) struct Directory {
    retired: Mutex<BTreeMap<Key, Retired>>,
    pub(super) tenants: ArcSwap<BTreeMap<Id, Arc<Partition>>>,
}

impl Directory {
    pub(super) fn get(&self, key: Key) -> Option<Arc<Entry>> {
        let view = self.tenants.load();
        let entry = view.get(&key.tenant)?.entries.get(&key)?;
        entry.slot.refresh_deadline()?;
        entry.touch();
        Some(entry.clone())
    }

    fn retire(
        &self,
        key: Key,
        entry: &Entry,
        lease: Option<PartitionLease>,
        preparing: Option<&PendingPublication>,
    ) {
        if let Some(change) = entry
            .slot
            .pending_publication()
            .or_else(|| preparing.cloned())
        {
            if let Ok(mut hints) = self.retired.lock() {
                if hints.len() < MAX_PER_TENANT * MAX_TENANTS {
                    let now = Instant::now();
                    hints.insert(
                        key,
                        Retired {
                            until: now + super::admission::CUTOVER_BUDGET,
                            change,
                            writer: lease
                                .filter(|term| term.deadline > now)
                                .map(|term| (term.writer, term.epoch)),
                        },
                    );
                }
            }
        }
        entry.slot.invalidate();
    }

    pub(super) fn pending_publication(&self, key: Key) -> Option<(PendingPublication, Instant)> {
        let current = self.tenants.load();
        if let Some(entry) = current.get(&key.tenant).and_then(|p| p.entries.get(&key)) {
            if let Some(change) = entry.slot.pending_publication() {
                return Some((change, Instant::now() + super::admission::CUTOVER_BUDGET));
            }
        }
        let hint = self.retired.lock().ok()?.remove(&key)?;
        (Instant::now() < hint.until).then_some((hint.change, hint.until))
    }

    // The worker subscribes to one unresolved change per tenant, then
    // rechecks the exact writer and epoch here after every notification.
    pub(super) fn retiring_writers(
        &self,
        member: PartitionMember,
    ) -> (Vec<Id>, Vec<PendingPublication>) {
        let mut waiting = BTreeMap::new();
        let Ok(mut hints) = self.retired.lock() else {
            return (Vec::new(), Vec::new());
        };
        let now = Instant::now();
        let view = self.tenants.load();
        let mut due = std::collections::BTreeSet::new();
        hints.retain(|key, hint| {
            if now >= hint.until {
                return false;
            }
            if let Some((writer, epoch)) = hint.writer {
                if writer != member
                    || view
                        .get(&key.tenant)
                        .and_then(|p| p.lease)
                        .is_some_and(|current| current.epoch > epoch)
                {
                    hint.writer = None;
                } else {
                    match hint.change.is_resolved() {
                        Ok(true) => {
                            due.insert(key.tenant);
                            hint.writer = None;
                        }
                        Ok(false) => {
                            waiting
                                .entry(key.tenant)
                                .or_insert_with(|| hint.change.clone());
                        }
                        Err(_) => return false,
                    }
                }
            }
            true
        });
        (due.into_iter().collect(), waiting.into_values().collect())
    }

    pub(super) fn has_room(&self, key: Key) -> bool {
        let view = self.tenants.load();
        match view.get(&key.tenant) {
            None => view.len() < MAX_TENANTS,
            Some(p) => p.entries.len() < MAX_PER_TENANT || p.entries.contains_key(&key),
        }
    }

    fn store(&self, tenant: Id, partition: Partition) {
        let mut tenants = (**self.tenants.load()).clone();
        if partition.entries.is_empty() {
            tenants.remove(&tenant);
        } else {
            tenants.insert(tenant, Arc::new(partition));
        }
        self.tenants.store(Arc::new(tenants));
    }

    pub(super) fn install(&self, key: Key, mut image: Loaded) -> bool {
        if !self.has_room(key)
            || !image.matches(key)
            || image
                .lease
                .is_some_and(|l| l.tenant != key.tenant || l.deadline <= Instant::now())
        {
            return false;
        }
        let mut partition = self
            .tenants
            .load()
            .get(&key.tenant)
            .map(|p| (**p).clone())
            .unwrap_or_default();
        if !partition.admits(image.lease) {
            return false;
        }
        if let (Some(a), Some(b)) = (partition.lease, image.lease) {
            if let Some(deadline) = a.continuous_deadline(&b) {
                // Installing a different key must not let a duplicate sample
                // extend the deadline used to renew existing slots.
                image.lease = Some(PartitionLease { deadline, ..b });
            } else {
                // A verified new baseline may start after a gap, but it cannot
                // carry earlier scopes across the discontinuity.
                partition.invalidate();
                partition.entries.clear();
            }
        }
        // Actors at the same exact boundary share one immutable response body.
        if let Payload::Detail(detail) = &mut image.payload {
            for entry in partition.entries.values() {
                let Payload::Detail(old) = &entry.payload else {
                    continue;
                };
                if old.same_object(detail) {
                    if !old.same_publication(detail) {
                        return false;
                    }
                    *detail = old.clone();
                    break;
                }
            }
        }
        partition.lease = image.lease;
        let entry = Arc::new(Entry {
            slot: image.slot,
            payload: image.payload,
            created: Instant::now(),
            last_used: AtomicU64::new(0),
        });
        if let Some(old) = partition.entries.insert(key, entry) {
            old.slot.invalidate();
        }
        self.store(key.tenant, partition);
        if let Ok(mut hints) = self.retired.lock() {
            hints.remove(&key);
        }
        true
    }

    // Exactly one external observation serves every eligible slot of this
    // partition. A gap, a changed prefix, or a different writer cannot reseal
    // earlier facts. A fresh baseline is required after a discontinuity.
    pub(super) fn renew(&self, tenant: Id, next: PartitionLease) -> usize {
        let Some(partition) = self.tenants.load().get(&tenant).cloned() else {
            return 0;
        };
        let Some(old) = partition.lease else {
            return 0;
        };
        let Some(deadline) = old.continuous_deadline(&next) else {
            tracing::debug!(
                prior_expired = old.deadline <= Instant::now(),
                epoch_changed = old.epoch != next.epoch,
                head_changed = old.head != next.head,
                "partition read continuity lost"
            );
            self.withdraw(tenant, None);
            return 0;
        };
        let mut count = 0;
        for entry in partition.entries.values() {
            let slot = &entry.slot;
            if let Some(previous) = slot.refresh_deadline() {
                if deadline > previous
                    && slot
                        .renew_verified(
                            next.epoch,
                            next.head.checkpoint.generation.get(),
                            previous,
                            deadline,
                        )
                        .is_ok()
                {
                    count += 1;
                }
            }
        }
        let mut updated = (*partition).clone();
        updated.lease = Some(PartitionLease { deadline, ..next });
        self.store(tenant, updated);
        count
    }

    pub(super) fn withdraw(&self, tenant: Id, preparing: Option<&PendingPublication>) {
        if let Some(p) = self.tenants.load().get(&tenant) {
            for (key, entry) in &p.entries {
                self.retire(*key, entry, p.lease, preparing);
            }
        }
        self.store(tenant, Partition::default());
    }

    pub(super) fn maintain(&self) -> Vec<Id> {
        let now = Instant::now();
        let mut snapshot = self.tenants.load_full();
        let mut changed = false;
        let mut due = Vec::new();
        for (tenant, partition) in self.tenants.load().iter() {
            let mut kept = partition.clone();
            let mut first = None;
            for (key, entry) in &partition.entries {
                match entry.slot.refresh_deadline() {
                    Some(until) if !entry.idle() => {
                        if partition.lease.is_some() && until <= now + REFRESH {
                            first = Some(first.map_or(until, |f: Instant| f.min(until)));
                        }
                    }
                    _ => {
                        self.retire(*key, entry, partition.lease, None);
                        Arc::make_mut(&mut kept).entries.remove(key);
                    }
                }
            }
            if let Some(first) = first {
                due.push((first, *tenant));
            }
            if kept.entries.len() != partition.entries.len() {
                changed = true;
                if kept.entries.is_empty() {
                    Arc::make_mut(&mut snapshot).remove(tenant);
                } else {
                    Arc::make_mut(&mut snapshot).insert(*tenant, kept);
                }
            }
        }
        if changed {
            self.tenants.store(snapshot);
        }
        due.sort_unstable();
        due.into_iter().map(|(_, id)| id).collect()
    }

    pub(super) fn clear(&self) {
        if let Ok(mut hints) = self.retired.lock() {
            hints.clear();
        }
        for partition in self.tenants.swap(Arc::default()).values() {
            partition.invalidate();
        }
    }
}
