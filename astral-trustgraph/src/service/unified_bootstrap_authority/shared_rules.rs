//! Per-authority local publication state, never a policy admission source.
//! The directory is held for handle lookup only. All IDs in a batch are locked
//! in tenant/ID order before the first edit, with no await in the edit phase.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use astral_db::unified_atomic_commit::AtomicScopeCurrentObservation;
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBoundary, PublicationScope, PublicationScopeKind, Rule, RuleDelta,
    RuleSetContent, SignedRuleDelta,
};
use policy_engine::{UnifiedPendingReason, UnifiedRuleIndex, VerifiedRuleConsumer};
use tokio::sync::RwLock;

use super::governance_published_content::FenceContentApplyError as Error;

mod index;

type Key = (AuthorizationId, AuthorizationId);
type Slot = Arc<RwLock<Entry>>;
pub(super) const MAX_SETS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallMode {
    Publish,
    IsolatedRecovery,
}
const IDLE: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Slots {
    entries: Mutex<BTreeMap<Key, Slot>>,
}

pub(super) struct SharedRules {
    slots: Arc<Slots>,
    pub(super) read_index: Arc<UnifiedRuleIndex>,
}

impl Default for SharedRules {
    fn default() -> Self {
        let slots = Arc::new(Slots::default());
        let read_index = Arc::new(UnifiedRuleIndex::with_consumer(slots.clone()));
        Self { slots, read_index }
    }
}

impl VerifiedRuleConsumer for Slots {
    fn share_verified(
        &self,
        head: &PublicationBoundary,
        rules: &RuleSetContent,
    ) -> Result<(), UnifiedPendingReason> {
        if head.scope.kind != PublicationScopeKind::SharedRuleSet {
            return Err(UnifiedPendingReason::Incomplete);
        }
        let key = (head.scope.tenant_id, head.scope.aggregate_id);
        let slot = self
            .entries
            .lock()
            .map_err(|_| UnifiedPendingReason::Unavailable)?
            .get(&key)
            .cloned();
        let Some(slot) = slot else { return Ok(()) };
        let mut entry = slot
            .try_write()
            .map_err(|_| UnifiedPendingReason::Unavailable)?;
        let expected = Head {
            revision: head.publication_revision.get(),
            generation: head.source_generation.get(),
            artifact: head.artifact_hash,
            commitment: head.commitment_hash,
        };
        if let Some(current) = entry.head {
            if current.revision > expected.revision {
                return Err(UnifiedPendingReason::Changed);
            }
            if current.revision == expected.revision
                && (current != expected || !entry.index.share(rules))
            {
                return Err(UnifiedPendingReason::Changed);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Head {
    revision: u64,
    generation: u64,
    artifact: [u8; 32],
    commitment: [u8; 32],
}

struct Update {
    key: Key,
    before: Head,
    after: Head,
    rules: Vec<Rule>,
    removed: Option<Vec<String>>,
}

impl Update {
    fn verified(
        item: AtomicScopeCurrentObservation,
        patch: Option<RuleDelta>,
    ) -> Result<Self, Error> {
        let scope = item.scope();
        let change = item.change().ok_or(Error::Unknown)?;
        let after = Head {
            revision: item.publication_revision(),
            generation: item.generation(),
            artifact: *item.artifact_hash(),
            commitment: *item.commitment_hash(),
        };
        let before = Head {
            revision: after.revision.checked_sub(1).ok_or(Error::Conflict)?,
            generation: change.before_generation.get(),
            artifact: change.before_hash,
            commitment: change.before_commitment,
        };
        if scope != change.scope
            || after.generation != change.after_generation.get()
            || after.artifact != change.after_hash
            || before.generation >= after.generation
        {
            return Err(Error::Conflict);
        }
        if patch.as_ref().is_some_and(|p| {
            p.revision != after.revision
                || p.before_generation != before.generation
                || p.generation != after.generation
                || p.commitment != after.commitment
        }) {
            return Err(Error::Conflict);
        }
        let (rules, removed) = match item.into_rule_content() {
            Some(full) => (full.try_into_rules().ok_or(Error::Unknown)?, None),
            None => {
                let patch = patch.ok_or(Error::Unknown)?;
                (patch.upserts, Some(patch.removed))
            }
        };
        Ok(Self {
            key: (scope.tenant_id, scope.aggregate_id),
            before,
            after,
            rules,
            removed,
        })
    }
}

#[derive(Default)]
struct Entry {
    head: Option<Head>,
    index: index::Index,
    touched: Option<Instant>,
}

pub(super) struct Installed {
    slot: Slot,
    head: Head,
    root: [u8; 32],
}

impl Installed {
    pub(super) fn current(&self) -> bool {
        self.slot
            .try_read()
            .is_ok_and(|entry| entry.head == Some(self.head) && entry.index.root() == self.root)
    }
}

impl SharedRules {
    pub(super) fn has_base(&self, scope: PublicationScope) -> Result<bool, Error> {
        let slot = self
            .slots
            .entries
            .lock()
            .map_err(|_| Error::Unknown)?
            .get(&(scope.tenant_id, scope.aggregate_id))
            .cloned();
        match slot {
            Some(slot) => Ok(slot.try_read().map_err(|_| Error::Unknown)?.head.is_some()),
            None => Ok(false),
        }
    }

    fn slots_for(&self, updates: &[Update]) -> Result<Vec<Slot>, Error> {
        let mut retired = Vec::new();
        let mut slots = self.slots.entries.lock().map_err(|_| Error::Unknown)?;
        let missing = updates
            .iter()
            .filter(|item| !slots.contains_key(&item.key))
            .count();
        let needed = (slots.len() + missing).saturating_sub(MAX_SETS);
        if needed != 0 {
            // Do not discard a predecessor that this batch must compare.
            slots.retain(|key, slot| {
                if retired.len() < needed
                    && updates.binary_search_by_key(key, |item| item.key).is_err()
                    && Arc::strong_count(slot) == 1
                    && slot
                        .try_read()
                        .is_ok_and(|entry| entry.touched.is_none_or(|last| last.elapsed() >= IDLE))
                {
                    retired.push(Arc::clone(slot));
                    return false;
                }
                true
            });
            if retired.len() < needed {
                return Err(Error::Unknown);
            }
        }
        let handles = updates
            .iter()
            .map(|item| Arc::clone(slots.entry(item.key).or_default()))
            .collect();
        drop(slots);
        drop(retired);
        Ok(handles)
    }

    pub(super) async fn install(
        &self,
        checked: Vec<AtomicScopeCurrentObservation>,
        deltas: Vec<SignedRuleDelta>,
        mode: InstallMode,
        deadline: Instant,
        still_fenced: impl Fn() -> bool,
    ) -> Result<Vec<Installed>, Error> {
        let mut patches = BTreeMap::new();
        for signed in deltas {
            let p = signed.patch;
            if mode != InstallMode::Publish || patches.insert((p.tenant, p.rule_set), p).is_some() {
                return Err(Error::Conflict);
            }
        }
        let updates = checked
            .into_iter()
            .filter(|item| item.scope().kind == PublicationScopeKind::SharedRuleSet)
            .map(|item| {
                let scope = item.scope();
                let patch = patches.remove(&(scope.tenant_id, scope.aggregate_id));
                if mode == InstallMode::Publish && patch.is_none() {
                    return Err(Error::Conflict);
                }
                Update::verified(item, patch)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !patches.is_empty() {
            return Err(Error::Conflict);
        }
        self.apply(updates, mode, deadline, still_fenced).await
    }

    async fn apply(
        &self,
        mut updates: Vec<Update>,
        mode: InstallMode,
        deadline: Instant,
        still_fenced: impl Fn() -> bool,
    ) -> Result<Vec<Installed>, Error> {
        updates.sort_unstable_by_key(|item| item.key);
        if updates.windows(2).any(|pair| pair[0].key == pair[1].key) {
            return Err(Error::Conflict);
        }
        let slots = self.slots_for(&updates)?;
        let mut locked = Vec::with_capacity(slots.len());
        for slot in &slots {
            locked.push(
                tokio::time::timeout_at(deadline.into(), slot.write())
                    .await
                    .map_err(|_| Error::Unknown)?,
            );
        }
        // Cold entries can start from the complete verified current source.
        // Only an isolated node with an independently witnessed, complete
        // snapshot can bridge a gap. Never accept a same-revision fork.
        for (entry, item) in locked.iter().zip(&updates) {
            if let Some(removed) = &item.removed {
                if entry.head != Some(item.after)
                    && (entry.head != Some(item.before)
                        || !entry.index.can_patch(&item.rules, removed))
                {
                    return Err(Error::Conflict);
                }
            }
            if item.before.revision.checked_add(1) != Some(item.after.revision)
                || item.before.generation >= item.after.generation
                || entry.head.is_some_and(|h| {
                    let rebuild = mode == InstallMode::IsolatedRecovery
                        && h.revision < item.before.revision
                        && h.generation < item.before.generation;
                    h != item.before && h != item.after && !rebuild
                })
            {
                return Err(Error::Conflict);
            }
        }
        if Instant::now() >= deadline || !still_fenced() {
            return Err(Error::Unknown);
        }
        let mut heads = Vec::with_capacity(slots.len());
        let mut installed = Vec::with_capacity(slots.len());
        let mut changes = 0;
        #[cfg(feature = "test-support")]
        let mut observations = Vec::new();
        for ((entry, slot), item) in locked.iter_mut().zip(&slots).zip(updates) {
            if entry.head != Some(item.after) {
                #[cfg(feature = "test-support")]
                if std::env::var_os("ASTRAL_TEST_RULE_LIFETIME").is_some() {
                    eprintln!(
                        "RULE_INSTALL {} {} {}",
                        item.after.revision,
                        item.rules.len(),
                        item.removed.is_some()
                    );
                }
                #[cfg(feature = "test-support")]
                if let Some(sample) = entry.index.observe_replacement(&item.rules) {
                    observations.push((item.after.revision, sample));
                }
                changes += match item.removed {
                    Some(ids) => entry.index.patch(item.rules, ids),
                    None => entry.index.apply(item.rules),
                };
                entry.head = Some(item.after);
            }
            heads.push(PublicationBoundary {
                scope: PublicationScope {
                    tenant_id: item.key.0,
                    aggregate_id: item.key.1,
                    kind: PublicationScopeKind::SharedRuleSet,
                },
                publication_revision: item
                    .after
                    .revision
                    .try_into()
                    .expect("validated positive revision"),
                source_generation: item
                    .after
                    .generation
                    .try_into()
                    .expect("validated positive generation"),
                artifact_hash: item.after.artifact,
                commitment_hash: item.after.commitment,
            });
            entry.touched = Some(Instant::now());
            installed.push(Installed {
                slot: Arc::clone(slot),
                head: item.after,
                root: entry.index.root(),
            });
        }
        drop(locked);
        // Retire every affected payload even if one reconciliation fails.
        let mut failed = false;
        for head in heads {
            failed |= self.read_index.publication_installed(head).is_err();
        }
        #[cfg(feature = "test-support")]
        for (revision, (start, old)) in observations {
            let inline = old.strong_count() == 0;
            let report = move || {
                while old.strong_count() != 0 && start.elapsed() < Duration::from_secs(10) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                eprintln!(
                    "RULE_RELEASE {revision} {inline} {} {}",
                    old.strong_count(),
                    start.elapsed().as_micros()
                );
            };
            if inline {
                report();
            } else {
                std::thread::spawn(report);
            }
        }
        if failed {
            return Err(Error::Unknown);
        }
        metrics::counter!("astral_unified_local_rule_changes_total").increment(changes as u64);
        if Instant::now() >= deadline || !still_fenced() {
            return Err(Error::Unknown);
        }
        Ok(installed)
    }
}

#[cfg(test)]
mod tests;
