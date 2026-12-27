//! Per-authority local publication state, never a policy admission source.
//! Each batch transforms a persistent map and publishes every affected ID
//! in one CAS. Receipts pin only a slot identity, never old rule bodies.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use astral_db::unified_atomic_commit::AtomicScopeCurrentObservation;
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBoundary, PublicationScope, PublicationScopeKind, Rule, RuleDelta,
    RuleSetContent, SignedRuleDelta,
};
use policy_engine::{UnifiedPendingReason, UnifiedRuleIndex, VerifiedRuleConsumer};

use super::governance_published_content::FenceContentApplyError as Error;

mod index;

type Key = (AuthorizationId, AuthorizationId);
type Directory = im::HashMap<Key, Arc<Entry>>;
pub(super) const MAX_SETS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallMode {
    Publish,
    IsolatedRecovery,
}
const IDLE: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Slots {
    entries: ArcSwap<Directory>,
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
        let expected = Head {
            revision: head.publication_revision.get(),
            generation: head.source_generation.get(),
            artifact: head.artifact_hash,
            commitment: head.commitment_hash,
        };
        for _ in 0..64 {
            let base = self.entries.load_full();
            let Some(entry) = base.get(&key) else {
                return Ok(());
            };
            let Some(current) = entry.head else {
                return Ok(());
            };
            if current.revision < expected.revision {
                return Ok(());
            }
            if current != expected {
                return Err(UnifiedPendingReason::Changed);
            }
            let mut next = (*base).clone();
            let mut updated = (**entry).clone();
            if !updated.index.share(rules) {
                return Err(UnifiedPendingReason::Changed);
            }
            next.insert(key, Arc::new(updated));
            if Arc::ptr_eq(
                &base,
                &*self.entries.compare_and_swap(&base, Arc::new(next)),
            ) {
                return Ok(());
            }
        }
        Err(UnifiedPendingReason::Unavailable)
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

#[derive(Default, Clone)]
struct Entry {
    pin: Arc<()>,
    head: Option<Head>,
    index: index::Index,
    touched: Option<Instant>,
}

pub(super) struct Installed {
    slots: Arc<Slots>,
    key: Key,
    pin: Arc<()>,
    head: Head,
    root: [u8; 32],
}

impl Installed {
    pub(super) fn current(&self) -> bool {
        self.slots
            .entries
            .load()
            .get(&self.key)
            .is_some_and(|entry| {
                Arc::ptr_eq(&entry.pin, &self.pin)
                    && entry.head == Some(self.head)
                    && entry.index.root() == self.root
            })
    }
    #[cfg(test)]
    fn entry(&self) -> Arc<Entry> {
        self.slots.entries.load()[&self.key].clone()
    }
}

impl SharedRules {
    pub(super) fn has_base(&self, scope: PublicationScope) -> Result<bool, Error> {
        Ok(self
            .slots
            .entries
            .load()
            .get(&(scope.tenant_id, scope.aggregate_id))
            .is_some_and(|entry| entry.head.is_some()))
    }
    fn successor(base: &Directory, keys: &[Key]) -> Result<Directory, Error> {
        let mut next = base.clone();
        let missing = keys.iter().filter(|key| !base.contains_key(*key)).count();
        let needed = (base.len() + missing).saturating_sub(MAX_SETS);
        if needed > 0 {
            for (key, _) in base
                .iter()
                .filter(|(key, entry)| {
                    keys.binary_search(key).is_err()
                        && Arc::strong_count(&entry.pin) == 1
                        && entry.touched.is_none_or(|last| last.elapsed() >= IDLE)
                })
                .take(needed)
            {
                next.remove(key);
            }
            if next.len() + missing > MAX_SETS {
                return Err(Error::Unknown);
            }
        }
        for key in keys {
            next.entry(*key).or_default();
        }
        Ok(next)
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
        let base = self.slots.entries.load_full();
        let keys = updates.iter().map(|u| u.key).collect::<Vec<_>>();
        let mut next = Self::successor(&base, &keys)?;
        // Cold entries can start from the complete verified current source.
        // Only an isolated node with an independently witnessed, complete
        // snapshot can bridge a gap. Never accept a same-revision fork.
        for item in &updates {
            let entry = &next[&item.key];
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
        let mut heads = Vec::with_capacity(updates.len());
        let mut installed = Vec::with_capacity(updates.len());
        let mut changes = 0;
        #[cfg(feature = "test-support")]
        let mut observations = Vec::new();
        for item in updates {
            let entry = Arc::make_mut(next.get_mut(&item.key).ok_or(Error::Unknown)?);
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
                slots: self.slots.clone(),
                key: item.key,
                pin: entry.pin.clone(),
                head: item.after,
                root: entry.index.root(),
            });
        }
        if Instant::now() >= deadline || !still_fenced() {
            return Err(Error::Unknown);
        }
        // A concurrent publication for another tenant must not cause the
        // prepared batch to overwrite it or trigger a second rule calculation.
        let prepared = Arc::new(next);
        let mut expected = base.clone();
        let mut candidate = prepared.clone();
        let mut published = false;
        for _ in 0..64 {
            let winner = self.slots.entries.compare_and_swap(&expected, candidate);
            if Arc::ptr_eq(&expected, &*winner) {
                published = true;
                break;
            }
            if Instant::now() >= deadline || !still_fenced() {
                return Err(Error::Unknown);
            }
            let mut merged = Self::successor(&winner, &keys)?;
            for key in &keys {
                match (base.get(key), winner.get(key)) {
                    (None, None) => {}
                    (Some(left), Some(right)) if Arc::ptr_eq(left, right) => {}
                    _ => return Err(Error::Conflict),
                }
                merged.insert(*key, prepared[key].clone());
            }
            expected = arc_swap::Guard::into_inner(winner);
            candidate = Arc::new(merged);
        }
        if !published {
            return Err(Error::Unknown);
        }
        drop(expected);
        drop(prepared);
        drop(base);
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
