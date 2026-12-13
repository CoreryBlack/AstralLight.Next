//! Local semantic index. The signed wire SHA-256 remains the authority.
//! A rule ID always addresses the same bucket even when wire order changes.

use std::collections::{BTreeMap, BTreeSet};

use astral_types::unified_authorization::Rule;
use sha2::{Digest, Sha256};

type Hash = [u8; 32];
const BASE: usize = 4096;
const EMPTY: Hash = [0; 32];

#[derive(Default)]
pub(super) struct Index {
    // Boxes preserve the addresses of unrelated rules across B-tree splits.
    rules: BTreeMap<String, Box<Rule>>,
    actions: BTreeMap<(String, String), BTreeSet<String>>,
    buckets: BTreeMap<usize, BTreeMap<String, Hash>>,
    nodes: BTreeMap<usize, Hash>,
}

fn bucket(id: &str) -> usize {
    let hash = Sha256::digest(id.as_bytes());
    BASE + (usize::from(u16::from_be_bytes([hash[0], hash[1]])) % BASE)
}

#[cfg(test)]
thread_local! {
    static LEAVES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static BRANCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn leaf(rule: &Rule) -> Hash {
    #[cfg(test)]
    LEAVES.set(LEAVES.get() + 1);
    let mut hash = Sha256::new();
    hash.update(b"astrallight/local-rule/1\0");
    // Rule contains only strings, enums and bounded integer windows.
    hash.update(serde_json::to_vec(rule).expect("Rule serialization is infallible"));
    hash.finalize().into()
}

impl Index {
    pub(super) fn root(&self) -> Hash {
        self.node(1)
    }

    fn node(&self, index: usize) -> Hash {
        self.nodes.get(&index).copied().unwrap_or(EMPTY)
    }

    fn refresh(&mut self, dirty: BTreeSet<usize>) {
        let mut parents = BTreeSet::new();
        for key in dirty {
            match self.buckets.get(&key) {
                None => {
                    self.nodes.remove(&key);
                }
                Some(entries) => {
                    let mut hash = Sha256::new();
                    hash.update(b"astrallight/local-bucket/1\0");
                    for digest in entries.values() {
                        hash.update(digest);
                    }
                    self.nodes.insert(key, hash.finalize().into());
                }
            }
            parents.insert(key / 2);
        }
        while let Some(key) = parents.pop_last() {
            #[cfg(test)]
            BRANCHES.set(BRANCHES.get() + 1);
            let left = self.node(key * 2);
            let right = self.node(key * 2 + 1);
            if left == EMPTY && right == EMPTY {
                self.nodes.remove(&key);
            } else {
                let mut hash = Sha256::new();
                hash.update(b"astrallight/local-branch/1\0");
                hash.update(left);
                hash.update(right);
                self.nodes.insert(key, hash.finalize().into());
            }
            if key > 1 {
                parents.insert(key / 2);
            }
        }
    }

    pub(super) fn can_patch(&self, incoming: &[Rule], removed: &[String]) -> bool {
        if removed.iter().any(|id| !self.rules.contains_key(id)) {
            return false;
        }
        let mut count = self.rules.len() - removed.len();
        for rule in incoming {
            match self.rules.get(&rule.rule_id) {
                Some(old) if **old == *rule => return false,
                None => count += 1,
                _ => {}
            }
        }
        count <= 4096
    }

    /// Only cold starts and isolated recovery receive a complete snapshot.
    pub(super) fn apply(&mut self, mut incoming: Vec<Rule>) -> usize {
        incoming.sort_unstable_by(|a, b| a.rule_id.cmp(&b.rule_id));
        let removed = self
            .rules
            .keys()
            .filter(|id| incoming.binary_search_by(|r| r.rule_id.cmp(id)).is_err())
            .cloned()
            .collect();
        self.patch(incoming, removed)
    }

    pub(super) fn patch(&mut self, incoming: Vec<Rule>, removed: Vec<String>) -> usize {
        let mut dirty = BTreeSet::new();
        let mut changes = 0;
        for id in removed {
            let mut old = self
                .rules
                .remove(&id)
                .expect("prevalidated removal under write lock");
            changes += 1;
            let action = (
                std::mem::take(&mut old.resource),
                std::mem::take(&mut old.action),
            );
            if let Some(ids) = self.actions.get_mut(&action) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.actions.remove(&action);
                }
            }
            let key = bucket(&id);
            if let Some(entries) = self.buckets.get_mut(&key) {
                entries.remove(&id);
                if entries.is_empty() {
                    self.buckets.remove(&key);
                }
            }
            dirty.insert(key);
        }
        for rule in incoming {
            if let Some(old) = self.rules.get(&rule.rule_id) {
                if **old == rule {
                    continue;
                }
                if old.resource != rule.resource || old.action != rule.action {
                    let action = (old.resource.clone(), old.action.clone());
                    if let Some(ids) = self.actions.get_mut(&action) {
                        ids.remove(&rule.rule_id);
                        if ids.is_empty() {
                            self.actions.remove(&action);
                        }
                    }
                }
            }
            let key = bucket(&rule.rule_id);
            self.buckets
                .entry(key)
                .or_default()
                .insert(rule.rule_id.clone(), leaf(&rule));
            self.actions
                .entry((rule.resource.clone(), rule.action.clone()))
                .or_default()
                .insert(rule.rule_id.clone());
            if let Some(old) = self.rules.get_mut(&rule.rule_id) {
                **old = rule;
            } else {
                self.rules.insert(rule.rule_id.clone(), Box::new(rule));
            }
            dirty.insert(key);
            changes += 1;
        }
        self.refresh(dirty);
        changes
    }
}

#[cfg(test)]
mod tests;
