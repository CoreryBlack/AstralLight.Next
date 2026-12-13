//! Canonical, witness-bound governance key inventory and signature checks.
//!
//! This module alone does not authenticate the inventory, witness position or
//! source history. Callers must bind its commitment and event epoch to the
//! independent witness and retain node/source fencing through admission.

use std::{collections::BTreeMap, num::NonZeroU64};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const MAX_KEYS: usize = 64;

/// Bind the source, exact key and independently witnessed epoch into every
/// signature. A mutable database timestamp cannot stand in for the epoch.
pub fn governance_key_signature_message(
    source: &[u8; 32],
    key_id: &[u8; 32],
    epoch: NonZeroU64,
    payload_digest: &[u8; 32],
) -> Result<[u8; 32], GovernanceKeyError> {
    if *source == [0; 32]
        || *key_id == [0; 32]
        || *payload_digest == [0; 32]
        || epoch.get() == u64::MAX
    {
        return Err(GovernanceKeyError::Invalid);
    }
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/governance-key-signature/1\0");
    hash.update(source);
    hash.update(key_id);
    hash.update(epoch.get().to_be_bytes());
    hash.update(payload_digest);
    Ok(hash.finalize().into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GovernanceKeyError {
    #[error("invalid or ambiguous governance key inventory")]
    Invalid,
    #[error("unknown, compromised, out-of-range or invalid signing key")]
    Rejected,
}

/// Epochs refer to independent witnessed transitions, never a mutable
/// database timestamp. Compromised keys fail closed for all history until an
/// independently authorized recovery establishes an explicit safe boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GovernanceKeyStatus {
    Active { first: NonZeroU64 },
    Retired { first: NonZeroU64, last: NonZeroU64 },
    Compromised,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GovernanceKeyRecord {
    id: [u8; 32],
    public_key: [u8; 32],
    status: GovernanceKeyStatus,
}

pub fn governance_key_id(public_key: &[u8; 32]) -> Result<[u8; 32], GovernanceKeyError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| GovernanceKeyError::Invalid)?;
    if key.is_weak() {
        return Err(GovernanceKeyError::Invalid);
    }
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/governance-key-id/1\0");
    hash.update(public_key);
    Ok(hash.finalize().into())
}

impl GovernanceKeyRecord {
    pub fn new(
        public_key: [u8; 32],
        status: GovernanceKeyStatus,
    ) -> Result<Self, GovernanceKeyError> {
        let id = governance_key_id(&public_key)?;
        match status {
            GovernanceKeyStatus::Active { first } if first.get() == u64::MAX => {
                return Err(GovernanceKeyError::Invalid);
            }
            GovernanceKeyStatus::Retired { first, last }
                if first > last || last.get() == u64::MAX =>
            {
                return Err(GovernanceKeyError::Invalid);
            }
            _ => {}
        }
        Ok(Self {
            id,
            public_key,
            status,
        })
    }
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }
    pub fn status(&self) -> GovernanceKeyStatus {
        self.status
    }
}

/// Immutable candidate. The keyset commitment must be checked against the
/// independently current witness before any result is used by a reader.
pub struct GovernanceKeySet {
    source: [u8; 32],
    keys: BTreeMap<[u8; 32], GovernanceKeyRecord>,
    active: [u8; 32],
    commitment: [u8; 32],
}

impl GovernanceKeySet {
    pub fn prepare(
        source: [u8; 32],
        records: impl IntoIterator<Item = GovernanceKeyRecord>,
    ) -> Result<Self, GovernanceKeyError> {
        if source == [0; 32] {
            return Err(GovernanceKeyError::Invalid);
        }
        let mut keys = BTreeMap::new();
        let mut active = None;
        for record in records {
            if matches!(record.status, GovernanceKeyStatus::Active { .. })
                && active.replace(record.id).is_some()
            {
                return Err(GovernanceKeyError::Invalid);
            }
            if keys.len() >= MAX_KEYS || keys.insert(record.id, record).is_some() {
                return Err(GovernanceKeyError::Invalid);
            }
        }
        let active = active.ok_or(GovernanceKeyError::Invalid)?;
        let mut intervals: Vec<_> = keys
            .values()
            .filter_map(|record| match record.status {
                GovernanceKeyStatus::Active { first } => Some((first.get(), u64::MAX)),
                GovernanceKeyStatus::Retired { first, last } => Some((first.get(), last.get())),
                GovernanceKeyStatus::Compromised => None,
            })
            .collect();
        intervals.sort_unstable();
        if intervals.windows(2).any(|pair| pair[0].1 >= pair[1].0) {
            return Err(GovernanceKeyError::Invalid);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/governance-key-set/1\0");
        hash.update(source);
        hash.update((keys.len() as u64).to_be_bytes());
        for (id, record) in &keys {
            hash.update(id);
            hash.update(record.public_key);
            match record.status {
                GovernanceKeyStatus::Active { first } => {
                    hash.update([1]);
                    hash.update(first.get().to_be_bytes());
                }
                GovernanceKeyStatus::Retired { first, last } => {
                    hash.update([2]);
                    hash.update(first.get().to_be_bytes());
                    hash.update(last.get().to_be_bytes());
                }
                GovernanceKeyStatus::Compromised => hash.update([3]),
            }
        }
        Ok(Self {
            source,
            keys,
            active,
            commitment: hash.finalize().into(),
        })
    }
    pub fn source_authority(&self) -> &[u8; 32] {
        &self.source
    }
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }
    pub fn active_key_id(&self) -> &[u8; 32] {
        &self.active
    }
    pub fn records(&self) -> impl Iterator<Item = &GovernanceKeyRecord> {
        self.keys.values()
    }
    pub fn record(&self, id: &[u8; 32]) -> Option<&GovernanceKeyRecord> {
        self.keys.get(id)
    }
    pub fn active_at(&self, epoch: NonZeroU64) -> bool {
        self.keys.get(&self.active).is_some_and(|record| {
            matches!(record.status, GovernanceKeyStatus::Active { first } if epoch >= first)
        })
    }

    /// A witnessed successor may retire the active key at the previous epoch,
    /// quarantine a known key, and introduce one new active key at the next
    /// epoch. Old identities and their historical intervals cannot be erased,
    /// rewritten, or reactivated by a later manifest.
    pub fn validate_successor(
        &self,
        next: &Self,
        previous_epoch: NonZeroU64,
        next_epoch: NonZeroU64,
    ) -> Result<(), GovernanceKeyError> {
        use GovernanceKeyStatus as Status;
        if self.source != next.source
            || previous_epoch.get().checked_add(1) != Some(next_epoch.get())
            || !self.active_at(previous_epoch)
            || !next.active_at(next_epoch)
        {
            return Err(GovernanceKeyError::Invalid);
        }
        let changed_active = self.active != next.active;
        if changed_active
            && (self.keys.contains_key(&next.active)
                || !matches!(next.keys.get(&next.active).map(|key| key.status),
                    Some(Status::Active { first }) if first == next_epoch))
        {
            return Err(GovernanceKeyError::Invalid);
        }
        for (id, old) in &self.keys {
            let new = next.keys.get(id).ok_or(GovernanceKeyError::Invalid)?;
            if old.public_key != new.public_key {
                return Err(GovernanceKeyError::Invalid);
            }
            match (old.status, new.status) {
                (left, right) if left == right && !(changed_active && id == &self.active) => {}
                (
                    Status::Active { first },
                    Status::Retired {
                        first: new_first,
                        last,
                    },
                ) if changed_active
                    && id == &self.active
                    && first == new_first
                    && last == previous_epoch => {}
                (Status::Active { .. }, Status::Compromised)
                    if changed_active && id == &self.active => {}
                (Status::Retired { .. }, Status::Compromised) => {}
                _ => return Err(GovernanceKeyError::Invalid),
            }
        }
        for id in next.keys.keys() {
            if !self.keys.contains_key(id) && (!changed_active || id != &next.active) {
                return Err(GovernanceKeyError::Invalid);
            }
        }
        Ok(())
    }

    /// Verify a historical signature against an externally witnessed epoch.
    /// The epoch and keyset are caller observations, not proofs by themselves.
    pub fn verify_at(
        &self,
        key_id: &[u8; 32],
        epoch: NonZeroU64,
        payload_digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), GovernanceKeyError> {
        let record = self.keys.get(key_id).ok_or(GovernanceKeyError::Rejected)?;
        let valid = match record.status {
            GovernanceKeyStatus::Active { first } => epoch >= first,
            GovernanceKeyStatus::Retired { first, last } => epoch >= first && epoch <= last,
            GovernanceKeyStatus::Compromised => false,
        };
        if !valid {
            return Err(GovernanceKeyError::Rejected);
        }
        let message = governance_key_signature_message(&self.source, key_id, epoch, payload_digest)
            .map_err(|_| GovernanceKeyError::Rejected)?;
        VerifyingKey::from_bytes(&record.public_key)
            .map_err(|_| GovernanceKeyError::Rejected)?
            .verify_strict(&message, &Signature::from_bytes(signature))
            .map_err(|_| GovernanceKeyError::Rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn n(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    #[test]
    fn rotated_keyset_verifies_only_the_authorized_epoch_and_compromise_fails_closed() {
        let old = SigningKey::from_bytes(&[3; 32]);
        let new = SigningKey::from_bytes(&[4; 32]);
        let old_record = GovernanceKeyRecord::new(
            old.verifying_key().to_bytes(),
            GovernanceKeyStatus::Retired {
                first: n(1),
                last: n(4),
            },
        )
        .unwrap();
        let new_record = GovernanceKeyRecord::new(
            new.verifying_key().to_bytes(),
            GovernanceKeyStatus::Active { first: n(5) },
        )
        .unwrap();
        let keys =
            GovernanceKeySet::prepare([9; 32], [old_record.clone(), new_record.clone()]).unwrap();
        let msg = [11; 32];
        let old_sig = old
            .sign(&governance_key_signature_message(&[9; 32], old_record.id(), n(4), &msg).unwrap())
            .to_bytes();
        let new_sig = new
            .sign(&governance_key_signature_message(&[9; 32], new_record.id(), n(5), &msg).unwrap())
            .to_bytes();
        assert!(keys
            .verify_at(old_record.id(), n(4), &msg, &old_sig)
            .is_ok());
        assert!(keys
            .verify_at(old_record.id(), n(5), &msg, &old_sig)
            .is_err());
        assert!(keys
            .verify_at(new_record.id(), n(4), &msg, &new_sig)
            .is_err());
        assert!(keys
            .verify_at(new_record.id(), n(5), &msg, &new_sig)
            .is_ok());
        assert!(keys
            .verify_at(old_record.id(), n(3), &msg, &old_sig)
            .is_err());
        let compromised = GovernanceKeyRecord::new(
            old.verifying_key().to_bytes(),
            GovernanceKeyStatus::Compromised,
        )
        .unwrap();
        let reduced = GovernanceKeySet::prepare([9; 32], [compromised, new_record]).unwrap();
        assert_ne!(keys.commitment(), reduced.commitment());
        assert!(reduced
            .verify_at(old_record.id(), n(4), &msg, &old_sig)
            .is_err());
    }

    #[test]
    fn keyset_is_canonical_and_rejects_duplicate_or_multiple_active_keys() {
        let a = GovernanceKeyRecord::new(
            SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes(),
            GovernanceKeyStatus::Active { first: n(3) },
        )
        .unwrap();
        let b = GovernanceKeyRecord::new(
            SigningKey::from_bytes(&[6; 32]).verifying_key().to_bytes(),
            GovernanceKeyStatus::Retired {
                first: n(1),
                last: n(2),
            },
        )
        .unwrap();
        let left = GovernanceKeySet::prepare([7; 32], [a.clone(), b.clone()]).unwrap();
        let right = GovernanceKeySet::prepare([7; 32], [b, a.clone()]).unwrap();
        assert_eq!(left.commitment(), right.commitment());
        assert!(GovernanceKeySet::prepare([7; 32], [a.clone(), a]).is_err());
    }

    #[test]
    fn rotation_preserves_history_and_cannot_reactivate_or_backdate_a_key() {
        let old = SigningKey::from_bytes(&[12; 32]).verifying_key().to_bytes();
        let new = SigningKey::from_bytes(&[13; 32]).verifying_key().to_bytes();
        let first = GovernanceKeySet::prepare(
            [9; 32],
            [GovernanceKeyRecord::new(old, GovernanceKeyStatus::Active { first: n(1) }).unwrap()],
        )
        .unwrap();
        let second = GovernanceKeySet::prepare(
            [9; 32],
            [
                GovernanceKeyRecord::new(
                    old,
                    GovernanceKeyStatus::Retired {
                        first: n(1),
                        last: n(4),
                    },
                )
                .unwrap(),
                GovernanceKeyRecord::new(new, GovernanceKeyStatus::Active { first: n(5) }).unwrap(),
            ],
        )
        .unwrap();
        assert!(first.validate_successor(&second, n(4), n(5)).is_ok());
        let erased = GovernanceKeySet::prepare(
            [9; 32],
            [GovernanceKeyRecord::new(new, GovernanceKeyStatus::Active { first: n(5) }).unwrap()],
        )
        .unwrap();
        assert!(first.validate_successor(&erased, n(4), n(5)).is_err());
        let reactivated = GovernanceKeySet::prepare(
            [9; 32],
            [
                GovernanceKeyRecord::new(old, GovernanceKeyStatus::Active { first: n(6) }).unwrap(),
                GovernanceKeyRecord::new(
                    new,
                    GovernanceKeyStatus::Retired {
                        first: n(5),
                        last: n(5),
                    },
                )
                .unwrap(),
            ],
        )
        .unwrap();
        assert!(second.validate_successor(&reactivated, n(5), n(6)).is_err());
        assert!(second.validate_successor(&second, n(5), n(6)).is_ok());
    }
}
