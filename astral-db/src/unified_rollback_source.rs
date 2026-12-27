//! Source-side transaction marker for an independently witnessed change.
//!
//! Staging this row is not a write-coverage or fencing proof. Every protected
//! source writer must update it in the same transaction, and the caller must
//! retain the external witness and distributed fences through completion.

use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    AuthorizationId, RollbackCheckpoint, SignedRollbackTransition,
};
use sqlx::{MySql, Row, Transaction};

use crate::{
    unified_rollback_roots::RootKeySchedule,
    unified_rollback_witness::{WitnessError, WitnessHeadObservation},
    UnifiedDatabaseAuthority,
};

/// Observed in the caller's transaction. It is not a freshness proof.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceRollbackObservation {
    pub checkpoint: RollbackCheckpoint,
    pub root_schedule_commitment: [u8; 32],
    pub operation_id: Option<AuthorizationId>,
}

/// A comparison of two observations, not a gate: either side may change after
/// this check. A caller must protect the complete read/admission interval.
pub fn compare_rollback_observations(
    source: &SourceRollbackObservation,
    witness: &WitnessHeadObservation,
) -> Result<(), WitnessError> {
    if witness.pending_operation.is_some()
        || witness.checkpoint != source.checkpoint
        || witness.root_schedule_commitment != source.root_schedule_commitment
        || witness.committed_operation != source.operation_id
    {
        return Err(WitnessError::Unknown);
    }
    Ok(())
}

pub struct RollbackSourceWriter {
    authority: UnifiedDatabaseAuthority,
    roots: RootKeySchedule,
    timeout: Duration,
}

impl RollbackSourceWriter {
    /// Compare configured source and external root pins; this is not evidence
    /// of database connectivity or witness freshness.
    pub fn matches_witness(&self, source: &[u8; 32], root: &[u8; 32]) -> bool {
        &self.authority.fingerprint() == source && self.roots.genesis_root() == *root
    }
    pub(crate) fn matches_authority(&self, authority: &UnifiedDatabaseAuthority) -> bool {
        &self.authority == authority
    }
    pub fn new(
        authority: UnifiedDatabaseAuthority,
        root: [u8; 32],
        timeout: Duration,
    ) -> Result<Self, WitnessError> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(WitnessError::Conflict);
        }
        let roots = RootKeySchedule::single_source(authority.fingerprint(), root)?;
        Self::new_with_root_schedule(authority, roots, timeout)
    }

    /// Configure the source writer with the same externally pinned root
    /// handover chain as the independent witness. Root changes fail closed if
    /// source and witness schedule pins do not match.
    pub fn new_with_root_schedule(
        authority: UnifiedDatabaseAuthority,
        roots: RootKeySchedule,
        timeout: Duration,
    ) -> Result<Self, WitnessError> {
        if roots.source_authority() != &authority.fingerprint()
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
        {
            return Err(WitnessError::Conflict);
        }
        Ok(Self {
            authority,
            roots,
            timeout,
        })
    }

    /// Install only the externally approved genesis. The caller owns COMMIT;
    /// missing witness or an unknown outcome must never silently initialize.
    pub async fn stage_genesis(
        &self,
        tx: &mut Transaction<'_, MySql>,
        initial: RollbackCheckpoint,
        signature: &[u8; 64],
    ) -> Result<(), WitnessError> {
        let source = self.authority.fingerprint();
        self.roots.verify_genesis(&initial, signature)?;
        tokio::time::timeout(self.timeout, async {
            self.authority.verify_in_tx(tx).await.map_err(|_| WitnessError::Unknown)?;
            sqlx::query("INSERT INTO unified_auth_rollback_head (source_authority,generation,source_commitment,keyset_commitment,root_schedule_commitment,operation_id) VALUES (?,?,?,?,?,NULL)")
                .bind(source.as_slice()).bind(initial.generation.get()).bind(initial.source_commitment.as_slice())
                .bind(initial.keyset_commitment.as_slice())
                .bind(self.roots.commitment_at(initial.generation.get()).as_slice())
                .execute(&mut **tx).await.map_err(|_| WitnessError::Unknown)?;
            self.authority.verify_in_tx(tx).await.map_err(|_| WitnessError::Unknown)
        }).await.unwrap_or(Err(WitnessError::Unknown))
    }

    /// Advance the marker in the caller's source transaction. A reserved
    /// witness, complete source mutation, owner fence and commit recheck remain
    /// the caller's obligations; this function does not perform them.
    pub async fn stage_transition(
        &self,
        tx: &mut Transaction<'_, MySql>,
        signed: &SignedRollbackTransition,
    ) -> Result<(), WitnessError> {
        let transition = &signed.transition;
        let (previous_root_pin, next_root_pin) = self.roots.verify_transition(signed)?;
        tokio::time::timeout(self.timeout, async {
            self.authority.verify_in_tx(tx).await.map_err(|_| WitnessError::Unknown)?;
            let before = transition.previous();
            let next = transition.next();
            let changed = sqlx::query("UPDATE unified_auth_rollback_head SET generation=?,source_commitment=?,keyset_commitment=?,root_schedule_commitment=?,operation_id=? WHERE source_authority=? AND generation=? AND source_commitment=? AND keyset_commitment=? AND root_schedule_commitment=?")
                .bind(next.generation.get()).bind(next.source_commitment.as_slice()).bind(next.keyset_commitment.as_slice())
                .bind(next_root_pin.as_slice()).bind(transition.operation_id().as_bytes().as_slice())
                .bind(self.authority.fingerprint().as_slice())
                .bind(before.generation.get()).bind(before.source_commitment.as_slice()).bind(before.keyset_commitment.as_slice())
                .bind(previous_root_pin.as_slice())
                .execute(&mut **tx).await.map_err(|_| WitnessError::Unknown)?;
            if changed.rows_affected() != 1 { return Err(WitnessError::Conflict); }
            self.authority.verify_in_tx(tx).await.map_err(|_| WitnessError::Unknown)
        }).await.unwrap_or(Err(WitnessError::Unknown))
    }

    pub async fn observe_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
    ) -> Result<SourceRollbackObservation, WitnessError> {
        tokio::time::timeout(self.timeout, async {
            let row = sqlx::query(concat!(crate::unified_authority::endpoint_select!(), ",generation,source_commitment,keyset_commitment,root_schedule_commitment,operation_id FROM unified_auth_rollback_head WHERE source_authority=?"))
                .bind(self.authority.fingerprint().as_slice()).fetch_optional(&mut **tx).await
                .map_err(|_| WitnessError::Unknown)?.ok_or(WitnessError::Unknown)?;
            self.authority.check_endpoint_row(&row).map_err(|_| WitnessError::Unknown)?;
            let generation: u64 = row.try_get("generation").map_err(|_| WitnessError::Unknown)?;
            let source: Vec<u8> = row.try_get("source_commitment").map_err(|_| WitnessError::Unknown)?;
            let keyset: Vec<u8> = row.try_get("keyset_commitment").map_err(|_| WitnessError::Unknown)?;
            let root_schedule_commitment: [u8; 32] = row.try_get::<Vec<u8>, _>("root_schedule_commitment")
                .map_err(|_| WitnessError::Unknown)?.try_into().map_err(|_| WitnessError::Unknown)?;
            let operation: Option<Vec<u8>> = row.try_get("operation_id").map_err(|_| WitnessError::Unknown)?;
            let value = RollbackCheckpoint {
                generation: NonZeroU64::new(generation).ok_or(WitnessError::Unknown)?,
                source_commitment: source.try_into().map_err(|_| WitnessError::Unknown)?,
                keyset_commitment: keyset.try_into().map_err(|_| WitnessError::Unknown)?,
            };
            let operation_id = operation.map(|bytes| -> Result<_, WitnessError> {
                let bytes: [u8; 16] = bytes.try_into().map_err(|_| WitnessError::Unknown)?;
                if bytes == [0; 16] { return Err(WitnessError::Unknown); }
                Ok(AuthorizationId::from_bytes(bytes))
            }).transpose()?;
            if !value.is_valid() || (value.generation.get() == 1) != operation_id.is_none() {
                return Err(WitnessError::Unknown);
            }
            if root_schedule_commitment != self.roots.commitment_at(value.generation.get()) {
                return Err(WitnessError::Unknown);
            }
            self.authority.verify_in_tx(tx).await.map_err(|_| WitnessError::Unknown)?;
            Ok(SourceRollbackObservation { checkpoint: value, root_schedule_commitment, operation_id })
        }).await.unwrap_or(Err(WitnessError::Unknown))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn witness_binding_requires_both_source_identity_and_root_key() {
        let authority = UnifiedDatabaseAuthority::new(
            AuthorizationId::from_bytes([1; 16]),
            "source_test".into(),
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        let writer =
            RollbackSourceWriter::new(authority.clone(), key, Duration::from_secs(1)).unwrap();
        assert!(writer.matches_witness(&authority.fingerprint(), &key));
        assert!(!writer.matches_witness(&[9; 32], &key));
        let other = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        assert!(!writer.matches_witness(&authority.fingerprint(), &other));
    }
}
