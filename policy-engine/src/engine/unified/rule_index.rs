//! Per-authority, bounded storage for immutable parsed rules. No decisions,
//! user cards, scopes or proof of freshness are cached here.
use super::{
    AuthorizationId, IntegrityCheckedRuleSetVersion, PublicationBoundary, RuleVersionRead,
    ScopeKey, UnifiedLoadedRow, UnifiedPendingReason, UnifiedPolicyEvidence,
};
use arc_swap::ArcSwap;
use astral_types::unified_authorization::RuleSetContent;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Key = (AuthorizationId, AuthorizationId);
const MAX_SETS: usize = 1024;
const MAX_BYTES: usize = 128 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(600);

type Slots = BTreeMap<Key, Arc<ArcSwap<Entry>>>;

#[derive(Clone)]
struct Entry {
    head: PublicationBoundary,
    // Retirement retains the publication boundary but drops both wire and parsed data.
    version: Option<IntegrityCheckedRuleSetVersion>,
    installed: Instant,
    ready: bool,
    bytes: usize,
}

#[derive(Default)]
struct Directory {
    entries: Slots,
    age: BTreeSet<(Instant, Key)>,
    bytes: usize,
}

impl Directory {
    // Keep a bounded revision marker. Return the heavy data to the caller so
    // destruction never runs inside the shared directory's critical section.
    fn unload(&mut self, key: Key, head: PublicationBoundary) -> Arc<Entry> {
        let slot = &self.entries[&key];
        let old = slot.swap(Arc::new(Entry {
            head,
            ready: false,
            bytes: 0,
            installed: slot.load().installed,
            version: None,
        }));
        self.bytes -= old.bytes;
        old
    }
}

/// A deployment's local publication owner may adopt the immutable parsed
/// objects. It cannot supply rules, alter the signed version or admit a request.
pub trait VerifiedRuleConsumer: Send + Sync {
    fn share_verified(
        &self,
        head: &PublicationBoundary,
        rules: &RuleSetContent,
    ) -> Result<(), UnifiedPendingReason>;
}

/// Share one index between engines belonging to the same configured authority.
/// Its only insertion path accepts integrity-checked versions after attestation.
#[derive(Default)]
pub struct UnifiedRuleIndex {
    // Only the writer updates accounting. Readers follow one stable slot.
    directory: Mutex<Directory>,
    slots: ArcSwap<Slots>,
    consumer: Option<Arc<dyn VerifiedRuleConsumer>>,
}

/// The database selects columns per set using the current row in its own
/// transaction. A hint cannot grant access or override the final signed head.
#[derive(Clone)]
pub struct UnifiedRuleReadPlan {
    pub(super) mode: RuleVersionRead,
    pub(super) index: Option<Arc<UnifiedRuleIndex>>,
}

impl From<RuleVersionRead> for UnifiedRuleReadPlan {
    fn from(mode: RuleVersionRead) -> Self {
        Self { mode, index: None }
    }
}

impl UnifiedRuleReadPlan {
    pub fn for_set(
        &self,
        tenant: AuthorizationId,
        set: AuthorizationId,
        generation: u64,
        version: &[u8],
    ) -> RuleVersionRead {
        let Some(index) = &self.index else {
            return self.mode;
        };
        if index
            .lookup((tenant, set))
            .ok()
            .flatten()
            .is_some_and(|entry| {
                entry.ready
                    && entry.installed.elapsed() < TTL
                    && entry.head.source_generation.get() == generation
                    && entry
                        .version
                        .as_ref()
                        .is_some_and(|cached| cached.version() == version)
            })
        {
            RuleVersionRead::Metadata
        } else {
            RuleVersionRead::Full
        }
    }
}

impl UnifiedRuleIndex {
    /// Only hints which body columns a trusted owner needs. The snapshot
    /// must still prove the full publication boundary and version metadata.
    pub fn read_plan(self: &Arc<Self>) -> UnifiedRuleReadPlan {
        UnifiedRuleReadPlan {
            mode: RuleVersionRead::Full,
            index: Some(self.clone()),
        }
    }

    pub(super) fn resident(&self, head: &PublicationBoundary) -> bool {
        self.lookup((head.scope.tenant_id, head.scope.aggregate_id))
            .ok()
            .flatten()
            .is_some_and(|entry| {
                entry.ready
                    && entry.installed.elapsed() < TTL
                    && entry.head == *head
                    && entry.version.is_some()
            })
    }

    fn lookup(&self, key: Key) -> Result<Option<Arc<Entry>>, UnifiedPendingReason> {
        if self.directory.is_poisoned() {
            return Err(UnifiedPendingReason::Unavailable);
        }
        Ok(self.slots.load().get(&key).map(|slot| slot.load_full()))
    }

    // Never compare a directory epoch: unrelated publications are independent.
    // A local head can veto stale evidence, never establish freshness on its own.
    pub(super) fn check_local_heads(
        &self,
        heads: &BTreeMap<ScopeKey, PublicationBoundary>,
    ) -> Result<(), UnifiedPendingReason> {
        for (&(kind, tenant, set), head) in heads {
            if kind != 2 {
                continue;
            }
            if let Some(local) = self.lookup((tenant, set))? {
                if local.head.publication_revision > head.publication_revision
                    || local.head.source_generation > head.source_generation
                    || ((local.head.publication_revision == head.publication_revision
                        || local.head.source_generation == head.source_generation)
                        && local.head != *head)
                {
                    return Err(UnifiedPendingReason::Changed);
                }
            }
        }
        Ok(())
    }

    pub fn with_consumer(consumer: Arc<dyn VerifiedRuleConsumer>) -> Self {
        Self {
            consumer: Some(consumer),
            ..Self::default()
        }
    }

    /// Retire the previous payload synchronously, without waiting for a new
    /// request. Keep the verified boundary so a late capture cannot refill it.
    /// Dropping a full version and any last rule references happens outside the lock.
    pub fn publication_installed(
        &self,
        head: PublicationBoundary,
    ) -> Result<(), UnifiedPendingReason> {
        if head.scope.kind != super::PublicationScopeKind::SharedRuleSet {
            return Err(UnifiedPendingReason::Incomplete);
        }
        let key = (head.scope.tenant_id, head.scope.aggregate_id);
        let revision = head.publication_revision.get();
        let mut dir = self
            .directory
            .lock()
            .map_err(|_| UnifiedPendingReason::Unavailable)?;
        let Some(entry) = dir.entries.get(&key).map(|slot| slot.load_full()) else {
            return Ok(());
        };
        if entry.head.publication_revision > head.publication_revision {
            return Ok(());
        }
        if entry.head.publication_revision < head.publication_revision {
            if entry.head.source_generation >= head.source_generation {
                return Err(UnifiedPendingReason::Changed);
            }
            let retired = dir.unload(key, head);
            drop(dir);
            drop(retired);
            return Ok(());
        }
        if entry.head != head {
            return Err(UnifiedPendingReason::Changed);
        }
        drop(dir);
        self.share_current(key.0, key.1, revision)
    }

    /// Also used when a publisher installs after the first verified read.
    /// Never call the consumer with the directory locked.
    pub fn share_current(
        &self,
        tenant: AuthorizationId,
        set: AuthorizationId,
        revision: u64,
    ) -> Result<(), UnifiedPendingReason> {
        let Some(consumer) = self.consumer.as_ref() else {
            return Ok(());
        };
        let (head, rules, installed) = {
            let Some(entry) = self.lookup((tenant, set))? else {
                return Ok(());
            };
            if entry.head.publication_revision.get() != revision || entry.installed.elapsed() >= TTL
            {
                return Ok(());
            }
            let Some(version) = &entry.version else {
                return Ok(());
            };
            (entry.head.clone(), version.rules().clone(), entry.installed)
        };
        let result = consumer.share_verified(&head, &rules);
        let mut dir = self
            .directory
            .lock()
            .map_err(|_| UnifiedPendingReason::Unavailable)?;
        let key = (tenant, set);
        let slot = dir.entries.get(&key).ok_or(UnifiedPendingReason::Changed)?;
        let entry = slot.load_full();
        if entry.installed != installed || entry.head != head || entry.version.is_none() {
            return Err(UnifiedPendingReason::Changed);
        }
        if result.is_ok() {
            if !entry.ready {
                slot.store(Arc::new(Entry {
                    ready: true,
                    ..(*entry).clone()
                }));
            }
        } else {
            let retired = dir.unload(key, head);
            drop(dir);
            drop(retired);
        }
        result
    }

    // Resolve after signature verification. Any eviction or publication race
    // fails this observation instead of reading from a different snapshot.
    pub(super) fn resolve(
        &self,
        evidence: &mut UnifiedPolicyEvidence,
        heads: &BTreeMap<ScopeKey, PublicationBoundary>,
    ) -> Result<bool, UnifiedPendingReason> {
        let mut cold = false;
        let tenant = evidence.tenant.tenant_id;
        for row in &mut evidence.bindings {
            let UnifiedLoadedRow::Loaded(row) = row else {
                return Err(UnifiedPendingReason::Incomplete);
            };
            if row.binding.removal.is_some() {
                continue;
            }
            let Some(header) = row.metadata.as_ref() else {
                cold = true;
                continue;
            };
            let key = (tenant, header.rule_set_id);
            let head = heads
                .get(&(2, key.0, key.1))
                .ok_or(UnifiedPendingReason::Incomplete)?;
            let Some(entry) = self.lookup(key)? else {
                return Err(UnifiedPendingReason::Incomplete);
            };
            if !entry.ready || entry.installed.elapsed() >= TTL || entry.head != *head {
                return Err(UnifiedPendingReason::Changed);
            }
            let version = entry
                .version
                .as_ref()
                .ok_or(UnifiedPendingReason::Changed)?;
            if version.version() != header.version
                || version.hash() != &header.hash
                || version.timestamp() != header.timestamp
            {
                // Same exact publication cannot name a different version.
                return Err(UnifiedPendingReason::Changed);
            }
            row.version = Some(version.clone());
            row.metadata = None;
            drop(entry);
            metrics::counter!("astral_unified_rule_index_total", "result" => "hit").increment(1);
        }
        Ok(cold)
    }

    pub(super) fn remember(
        &self,
        evidence: &mut UnifiedPolicyEvidence,
        heads: &BTreeMap<ScopeKey, PublicationBoundary>,
    ) -> Result<(), UnifiedPendingReason> {
        let tenant = evidence.tenant.tenant_id;
        for row in &mut evidence.bindings {
            let UnifiedLoadedRow::Loaded(row) = row else {
                continue;
            };
            if row.binding.removal.is_some() {
                continue;
            }
            let id = row.binding.rule_set_id;
            let Some(version) = &row.version else {
                continue;
            };
            let Some(head) = heads.get(&(2, tenant, id)) else {
                continue;
            };
            let Some(dep) = evidence.dependencies.rule_sets().get(&id) else {
                continue;
            };
            if row.version_rule_set_id != Some(id)
                || version.version() != dep.version
                || version.hash() != &dep.content_hash
            {
                return Err(UnifiedPendingReason::Incomplete);
            }
            // Bound raw wire storage and parsed strings / positions together.
            let bytes = 2 * version.content().len() + 256 * version.rules().rules().len() + 1024;
            if bytes > MAX_BYTES {
                return Err(UnifiedPendingReason::Incomplete);
            }
            let key = (tenant, id);
            let mut dir = self
                .directory
                .lock()
                .map_err(|_| UnifiedPendingReason::Unavailable)?;
            if let Some(old) = dir.entries.get(&key).map(|slot| slot.load_full()) {
                if old.head.publication_revision > head.publication_revision
                    || old.head.source_generation > head.source_generation
                {
                    return Err(UnifiedPendingReason::Changed);
                }
                if old.head.publication_revision == head.publication_revision {
                    if old.head != *head
                        || old
                            .version
                            .as_ref()
                            .is_some_and(|v| v.hash() != version.hash())
                    {
                        return Err(UnifiedPendingReason::Changed);
                    }
                    if let Some(cached) = old
                        .version
                        .as_ref()
                        .filter(|_| old.installed.elapsed() < TTL)
                    {
                        // Concurrent cold readers converge on the winner's allocation.
                        let shared = cached.clone();
                        let ready = old.ready;
                        drop(dir);
                        row.version = Some(shared);
                        if !ready {
                            self.share_current(tenant, id, head.publication_revision.get())?;
                        }
                        continue;
                    }
                }
            }
            let mut retired = Vec::new();
            let existing = dir.entries.remove(&key);
            if let Some(slot) = &existing {
                let old = slot.load_full();
                dir.age.remove(&(old.installed, key));
                dir.bytes -= old.bytes;
                retired.push(old);
            }
            while dir.entries.len() >= MAX_SETS || dir.bytes + bytes > MAX_BYTES {
                let (_, oldest) = dir
                    .age
                    .pop_first()
                    .ok_or(UnifiedPendingReason::Incomplete)?;
                let old = dir
                    .entries
                    .remove(&oldest)
                    .ok_or(UnifiedPendingReason::Incomplete)?;
                let old = old.load_full();
                dir.bytes -= old.bytes;
                retired.push(old);
            }
            let installed = Instant::now();
            dir.age.insert((installed, key));
            let next = Arc::new(Entry {
                head: head.clone(),
                version: Some(version.clone()),
                installed,
                ready: self.consumer.is_none(),
                bytes,
            });
            let refresh = existing.is_none() || retired.len() > 1;
            let slot = if let Some(slot) = existing {
                slot.store(next);
                slot
            } else {
                Arc::new(ArcSwap::from(next))
            };
            dir.entries.insert(key, slot);
            dir.bytes += bytes;
            if refresh {
                self.slots.store(Arc::new(dir.entries.clone()));
            }
            drop(dir);
            drop(retired);
            self.share_current(tenant, id, head.publication_revision.get())?;
            metrics::counter!("astral_unified_rule_index_total", "result" => "cold").increment(1);
        }
        Ok(())
    }
}
