//! Immutable, validated candidate view of the resource/action registry.
//!
//! A snapshot has no mutation capability and does not establish that its
//! generation was read from the authoritative database or remains current.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::registry::{
    valid_registry_identifier, MAX_ACTION_NAME_BYTES, MAX_CUSTOM_RESOURCE_ACTIONS,
    MAX_RESOURCE_TYPE_NAME_BYTES,
};

/// Validate the shared exact-name grammar without claiming registration.
pub fn valid_resource_action_identifiers(resource: &str, action: &str) -> bool {
    resource.len() <= MAX_RESOURCE_TYPE_NAME_BYTES
        && action.len() <= MAX_ACTION_NAME_BYTES
        && valid_registry_identifier(resource)
        && valid_registry_identifier(action)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegistrationState {
    Active,
    RetireRequested,
    Retired,
}

/// A candidate resource declaration and its exact action names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryEntry {
    pub resource: String,
    pub actions: Vec<String>,
    pub state: RegistrationState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryLookup {
    Active,
    Inactive,
    Missing,
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum RegistrySnapshotError {
    #[error("registry generation is exhausted")]
    ExhaustedGeneration,
    #[error("invalid resource identifier")]
    InvalidResource,
    #[error("invalid action identifier")]
    InvalidAction,
    #[error("resource must have between one and 64 actions")]
    InvalidActionCount,
    #[error("duplicate resource declaration")]
    DuplicateResource,
    #[error("duplicate action declaration")]
    DuplicateAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ValidatedEntry {
    actions: BTreeSet<String>,
    state: RegistrationState,
}

/// A structurally valid candidate registry; no entry grants permission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrySnapshot {
    generation: NonZeroU64,
    entries: Arc<BTreeMap<String, ValidatedEntry>>,
    content_hash: [u8; 32],
}

impl RegistrySnapshot {
    pub fn declarations(&self) -> Vec<RegistryEntry> {
        self.entries
            .iter()
            .map(|(resource, item)| RegistryEntry {
                resource: resource.clone(),
                actions: item.actions.iter().cloned().collect(),
                state: item.state,
            })
            .collect()
    }

    pub fn new(
        generation: NonZeroU64,
        declarations: impl IntoIterator<Item = RegistryEntry>,
    ) -> Result<Self, RegistrySnapshotError> {
        if generation.get() == u64::MAX {
            return Err(RegistrySnapshotError::ExhaustedGeneration);
        }
        let mut entries = BTreeMap::new();
        for declaration in declarations {
            if !valid_registry_identifier(&declaration.resource)
                || declaration.resource.len() > MAX_RESOURCE_TYPE_NAME_BYTES
            {
                return Err(RegistrySnapshotError::InvalidResource);
            }
            if declaration.actions.is_empty()
                || declaration.actions.len() > MAX_CUSTOM_RESOURCE_ACTIONS
            {
                return Err(RegistrySnapshotError::InvalidActionCount);
            }
            let mut actions = BTreeSet::new();
            for action in declaration.actions {
                if !valid_registry_identifier(&action) || action.len() > MAX_ACTION_NAME_BYTES {
                    return Err(RegistrySnapshotError::InvalidAction);
                }
                if !actions.insert(action) {
                    return Err(RegistrySnapshotError::DuplicateAction);
                }
            }
            if entries
                .insert(
                    declaration.resource,
                    ValidatedEntry {
                        actions,
                        state: declaration.state,
                    },
                )
                .is_some()
            {
                return Err(RegistrySnapshotError::DuplicateResource);
            }
        }
        let content_hash = registry_content_hash(&entries);
        Ok(Self {
            generation,
            entries: Arc::new(entries),
            content_hash,
        })
    }

    pub const fn generation(&self) -> NonZeroU64 {
        self.generation
    }

    /// Digest of the validated, sorted registry content; not provenance proof.
    pub const fn content_hash(&self) -> &[u8; 32] {
        &self.content_hash
    }

    /// Exact lookup: no case normalization, action aliases or wildcard expansion.
    pub fn lookup(&self, resource: &str, action: &str) -> RegistryLookup {
        let Some(entry) = self.entries.get(resource) else {
            return RegistryLookup::Missing;
        };
        if entry.state != RegistrationState::Active {
            return RegistryLookup::Inactive;
        }
        if !entry.actions.contains(action) {
            return RegistryLookup::Missing;
        }
        RegistryLookup::Active
    }
}

fn registry_content_hash(entries: &BTreeMap<String, ValidatedEntry>) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/registry/1\0");
    hash.update((entries.len() as u64).to_be_bytes());
    for (resource, entry) in entries {
        hash.update((resource.len() as u64).to_be_bytes());
        hash.update(resource.as_bytes());
        hash.update([match entry.state {
            RegistrationState::Active => 1,
            RegistrationState::RetireRequested => 2,
            RegistrationState::Retired => 3,
        }]);
        hash.update((entry.actions.len() as u64).to_be_bytes());
        for action in &entry.actions {
            hash.update((action.len() as u64).to_be_bytes());
            hash.update(action.as_bytes());
        }
    }
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(resource: &str, actions: &[&str], state: RegistrationState) -> RegistryEntry {
        RegistryEntry {
            resource: resource.to_owned(),
            actions: actions.iter().map(|action| (*action).to_owned()).collect(),
            state,
        }
    }

    #[test]
    fn only_exact_active_pairs_are_available() {
        let registry = RegistrySnapshot::new(
            NonZeroU64::MIN,
            [
                entry("invoice", &["write", "read"], RegistrationState::Active),
                entry("old", &["read"], RegistrationState::RetireRequested),
            ],
        )
        .unwrap();
        assert_eq!(registry.lookup("invoice", "write"), RegistryLookup::Active);
        assert_eq!(
            registry.lookup("invoice", "update"),
            RegistryLookup::Missing
        );
        assert_eq!(registry.lookup("Invoice", "read"), RegistryLookup::Missing);
        assert_eq!(registry.lookup("*", "read"), RegistryLookup::Missing);
        assert_eq!(registry.lookup("old", "read"), RegistryLookup::Inactive);
    }

    #[test]
    fn cloned_snapshot_shares_immutable_entries_and_retains_lookup() {
        let original = RegistrySnapshot::new(
            NonZeroU64::MIN,
            [entry("invoice", &["read"], RegistrationState::Active)],
        )
        .unwrap();
        let clone = original.clone();
        assert!(Arc::ptr_eq(&original.entries, &clone.entries));
        drop(original);
        assert_eq!(clone.lookup("invoice", "read"), RegistryLookup::Active);
        assert_eq!(clone.lookup("invoice", "write"), RegistryLookup::Missing);
    }

    #[test]
    fn duplicate_or_noncanonical_declarations_reject_the_snapshot() {
        let one = entry("invoice", &["read"], RegistrationState::Active);
        assert_eq!(
            RegistrySnapshot::new(NonZeroU64::MIN, [one.clone(), one]),
            Err(RegistrySnapshotError::DuplicateResource)
        );
        assert_eq!(
            RegistrySnapshot::new(
                NonZeroU64::MIN,
                [entry(
                    "invoice",
                    &["read", "read"],
                    RegistrationState::Active
                )]
            ),
            Err(RegistrySnapshotError::DuplicateAction)
        );
        assert_eq!(
            RegistrySnapshot::new(
                NonZeroU64::MIN,
                [entry("Invoice", &["read"], RegistrationState::Active)]
            ),
            Err(RegistrySnapshotError::InvalidResource)
        );
        assert_eq!(
            RegistrySnapshot::new(
                NonZeroU64::MIN,
                [entry("invoice", &["*"], RegistrationState::Active)]
            ),
            Err(RegistrySnapshotError::InvalidAction)
        );
    }

    #[test]
    fn exhausted_registry_generation_is_not_servable() {
        assert_eq!(
            RegistrySnapshot::new(NonZeroU64::new(u64::MAX).unwrap(), []),
            Err(RegistrySnapshotError::ExhaustedGeneration)
        );
    }

    #[test]
    fn registry_digest_is_order_independent_and_binds_state_and_actions() {
        let first = entry("invoice", &["read", "write"], RegistrationState::Active);
        let second = entry("user", &["read"], RegistrationState::Active);
        let a = RegistrySnapshot::new(NonZeroU64::MIN, [first.clone(), second.clone()]).unwrap();
        let b = RegistrySnapshot::new(NonZeroU64::MIN, [second, first]).unwrap();
        assert_eq!(a.content_hash(), b.content_hash());
        let changed = RegistrySnapshot::new(
            NonZeroU64::MIN,
            [entry(
                "invoice",
                &["read"],
                RegistrationState::RetireRequested,
            )],
        )
        .unwrap();
        assert_ne!(a.content_hash(), changed.content_hash());
    }
}
