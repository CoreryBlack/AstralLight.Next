//! Canonical, independently authorized transitions for an external witness.
//!
//! These values are not durable observations or service permits. A deployment
//! must separately prove complete writer coverage, independently durable witness
//! storage and that the source commitment covers every protected mutation.

use std::num::NonZeroU64;

use sha2::{Digest, Sha256};

use super::AuthorizationId;

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackCheckpoint {
    pub generation: NonZeroU64,
    pub source_commitment: [u8; 32],
    pub keyset_commitment: [u8; 32],
}

impl RollbackCheckpoint {
    pub fn is_valid(&self) -> bool {
        self.generation.get() < u64::MAX
            && self.source_commitment != [0; 32]
            && self.keyset_commitment != [0; 32]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackTransition {
    source_authority: [u8; 32],
    operation_id: AuthorizationId,
    previous: RollbackCheckpoint,
    mutation_digest: [u8; 32],
    next: RollbackCheckpoint,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid rollback witness transition")]
pub struct RollbackWitnessError;

impl RollbackTransition {
    pub fn prepare(
        source_authority: [u8; 32],
        operation_id: AuthorizationId,
        previous: RollbackCheckpoint,
        mutation_digest: [u8; 32],
        next_keyset: [u8; 32],
    ) -> Result<Self, RollbackWitnessError> {
        if source_authority == [0; 32]
            || operation_id.as_bytes() == &[0; 16]
            || !previous.is_valid()
            || mutation_digest == [0; 32]
            || next_keyset == [0; 32]
        {
            return Err(RollbackWitnessError);
        }
        let generation = previous
            .generation
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .filter(|generation| generation.get() < u64::MAX)
            .ok_or(RollbackWitnessError)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/rollback-source-chain/1\0");
        hash.update(source_authority);
        hash.update(operation_id.as_bytes());
        hash.update(previous.generation.get().to_be_bytes());
        hash.update(previous.source_commitment);
        hash.update(previous.keyset_commitment);
        hash.update(mutation_digest);
        hash.update(next_keyset);
        let next = RollbackCheckpoint {
            generation,
            source_commitment: hash.finalize().into(),
            keyset_commitment: next_keyset,
        };
        Ok(Self {
            source_authority,
            operation_id,
            previous,
            mutation_digest,
            next,
        })
    }

    pub fn source_authority(&self) -> &[u8; 32] {
        &self.source_authority
    }
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn previous(&self) -> &RollbackCheckpoint {
        &self.previous
    }
    pub fn next(&self) -> &RollbackCheckpoint {
        &self.next
    }
    pub fn mutation_digest(&self) -> &[u8; 32] {
        &self.mutation_digest
    }

    /// Domain-separated bytes to be signed by the separately pinned owner.
    pub fn signature_message(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/rollback-witness-transition/1\0");
        hash.update(self.source_authority);
        hash.update(self.operation_id.as_bytes());
        hash.update(self.mutation_digest);
        for checkpoint in [self.previous, self.next] {
            hash.update(checkpoint.generation.get().to_be_bytes());
            hash.update(checkpoint.source_commitment);
            hash.update(checkpoint.keyset_commitment);
        }
        hash.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRollbackTransition {
    pub transition: RollbackTransition,
    pub signature: [u8; 64],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkpoint(generation: u64, byte: u8) -> RollbackCheckpoint {
        RollbackCheckpoint {
            generation: NonZeroU64::new(generation).unwrap(),
            source_commitment: [byte; 32],
            keyset_commitment: [byte + 1; 32],
        }
    }

    #[test]
    fn requires_exact_next_generation_and_binds_every_field() {
        let source = [1; 32];
        let operation = AuthorizationId::from_bytes([2; 16]);
        let first = checkpoint(1, 3);
        let initial =
            RollbackTransition::prepare(source, operation, first, [5; 32], [6; 32]).unwrap();
        assert_eq!(initial.next().generation.get(), 2);
        assert!(RollbackTransition::prepare(source, operation, first, [0; 32], [6; 32]).is_err());
        let variants = [
            RollbackTransition::prepare([2; 32], operation, first, [5; 32], [6; 32]).unwrap(),
            RollbackTransition::prepare(
                source,
                AuthorizationId::from_bytes([3; 16]),
                first,
                [5; 32],
                [6; 32],
            )
            .unwrap(),
            RollbackTransition::prepare(source, operation, checkpoint(1, 6), [5; 32], [6; 32])
                .unwrap(),
            RollbackTransition::prepare(source, operation, first, [7; 32], [6; 32]).unwrap(),
            RollbackTransition::prepare(source, operation, first, [5; 32], [7; 32]).unwrap(),
        ];
        for variant in variants {
            assert_ne!(initial.signature_message(), variant.signature_message());
        }
        assert!(RollbackTransition::prepare(source, operation, first, [5; 32], [0; 32]).is_err());
    }
}
