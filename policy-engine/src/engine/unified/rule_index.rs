//! Per-authority, bounded storage for immutable parsed rules. No decisions,
//! user cards, scopes or proof of freshness are cached here.
use super::{
    AuthorizationId, IntegrityCheckedRuleSetVersion, PublicationBoundary, RuleVersionRead,
    ScopeKey, UnifiedLoadedRow, UnifiedPendingReason, UnifiedPolicyEvidence,
};
use arc_swap::ArcSwap;
use astral_types::unified_authorization::RuleSetContent;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

type Key = (AuthorizationId, AuthorizationId);
const MAX_SETS: usize = 1024;
const MAX_BYTES: usize = 128 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(600);

type Slots = im::HashMap<Key, Arc<Entry>>;

#[derive(Clone)]
struct Entry {
    head: PublicationBoundary,
    // Retirement retains the publication boundary but drops both wire and parsed data.
    version: Option<IntegrityCheckedRuleSetVersion>,
    installed: Instant,
    ready: bool,
    bytes: usize,
}

#[derive(Clone, Default)]
struct Directory {
    entries: Slots,
    age: im::OrdSet<(Instant, Key)>,
    bytes: usize,
}

impl Directory {
    fn unload(&mut self, key: Key, head: PublicationBoundary) {
        let old = &self.entries[&key];
        self.bytes -= old.bytes;
        self.entries.insert(
            key,
            Arc::new(Entry {
                head,
                ready: false,
                bytes: 0,
                installed: old.installed,
                version: None,
            }),
        );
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
    directory: ArcSwap<Directory>,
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

    fn lookup(&self, key: Key) -> Result<Option<Arc<Entry>>, UnifiedPendingReason> {
        Ok(self.directory.load().entries.get(&key).cloned())
    }

    // Revision, byte accounting and age index are published together. No
    // callback, metric or database operation is repeated by the CAS loop.
    fn update<T>(
        &self,
        apply: impl Fn(&mut Directory) -> Result<T, UnifiedPendingReason>,
    ) -> Result<T, UnifiedPendingReason> {
        for _ in 0..64 {
            let old = self.directory.load_full();
            let mut next = (*old).clone();
            let value = apply(&mut next)?;
            if Arc::ptr_eq(
                &old,
                &*self.directory.compare_and_swap(&old, Arc::new(next)),
            ) {
                return Ok(value);
            }
        }
        Err(UnifiedPendingReason::Unavailable)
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
    pub fn publication_installed(
        &self,
        head: PublicationBoundary,
    ) -> Result<(), UnifiedPendingReason> {
        if head.scope.kind != super::PublicationScopeKind::SharedRuleSet {
            return Err(UnifiedPendingReason::Incomplete);
        }
        let key = (head.scope.tenant_id, head.scope.aggregate_id);
        let revision = head.publication_revision.get();
        let share = self.update(|dir| {
            let Some(entry) = dir.entries.get(&key) else {
                return Ok(false);
            };
            if entry.head.publication_revision > head.publication_revision {
                return Ok(false);
            }
            if entry.head.publication_revision < head.publication_revision {
                if entry.head.source_generation >= head.source_generation {
                    return Err(UnifiedPendingReason::Changed);
                }
                dir.unload(key, head.clone());
                return Ok(false);
            }
            if entry.head != head {
                return Err(UnifiedPendingReason::Changed);
            }
            Ok(true)
        })?;
        if share {
            self.share_current(key.0, key.1, revision)?;
        }
        Ok(())
    }

    /// Also used when a publisher installs after the first verified read.
    /// Consumer calls stay outside the publication loop.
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
        self.update(|dir| {
            let key = (tenant, set);
            let entry = dir.entries.get(&key).ok_or(UnifiedPendingReason::Changed)?;
            if entry.installed != installed || entry.head != head || entry.version.is_none() {
                return Err(UnifiedPendingReason::Changed);
            }
            if result.is_err() {
                dir.unload(key, head.clone());
            } else if !entry.ready {
                dir.entries.insert(
                    key,
                    Arc::new(Entry {
                        ready: true,
                        ..(**entry).clone()
                    }),
                );
            }
            Ok(())
        })?;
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
            let existing = self.update(|dir| {
                if let Some(old) = dir.entries.get(&key) {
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
                            return Ok(Some((cached.clone(), old.ready)));
                        }
                    }
                }
                if let Some(old) = dir.entries.remove(&key) {
                    dir.age.remove(&(old.installed, key));
                    dir.bytes -= old.bytes;
                }
                while dir.entries.len() >= MAX_SETS || dir.bytes + bytes > MAX_BYTES {
                    let oldest = *dir.age.get_min().ok_or(UnifiedPendingReason::Incomplete)?;
                    dir.age.remove(&oldest);
                    dir.bytes -= dir
                        .entries
                        .remove(&oldest.1)
                        .ok_or(UnifiedPendingReason::Incomplete)?
                        .bytes;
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
                dir.entries.insert(key, next);
                dir.bytes += bytes;
                Ok(None)
            })?;
            if let Some((shared, ready)) = existing {
                row.version = Some(shared);
                if !ready {
                    self.share_current(tenant, id, head.publication_revision.get())?;
                }
                continue;
            }
            self.share_current(tenant, id, head.publication_revision.get())?;
            metrics::counter!("astral_unified_rule_index_total", "result" => "cold").increment(1);
        }
        Ok(())
    }
}
