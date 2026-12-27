//! Independently stored rollback witness: provisional, not a service gate.
//!
//! The pinned witness signer authorizes transitions and separately attests
//! completion after an external owner verifies the source transaction under
//! its writer and node fences. The caller must supply independent storage,
//! enforce writer coverage and keep admission closed until both sides match.
//! A missing row, uncertain commit or pending operation never proves abort.

use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    AuthorizationId, RollbackCheckpoint, RollbackTransition, SignedRollbackTransition,
};
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::{
    unified_governance_keys::GovernanceKeySet, unified_rollback_roots::RootKeySchedule,
    UnifiedDatabaseAuthority,
};

mod genesis;
mod keyset;
mod recovery;
mod rotation;
pub use genesis::{RollbackGenesisReceipt, RollbackGenesisRequest, RollbackProvisioningFence};
pub use keyset::WitnessKeySetObservation;
pub use recovery::{RecoveredWitnessOperation, ReservedWitnessIntent};
pub use rotation::{
    MySqlSingleNodeRollbackMaintenanceFence, RollbackMaintenanceFence, RollbackRotationFence,
    RootRotationPlan, RootRotationReceipt,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WitnessError {
    #[error("witness configuration, checkpoint or signature conflicts")]
    Conflict,
    #[error("witness outcome is unknown; keep isolated and reconcile")]
    Unknown,
}

/// This describes one writer snapshot, not readiness or permission to serve.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WitnessHeadObservation {
    pub checkpoint: RollbackCheckpoint,
    pub root_schedule_commitment: [u8; 32],
    pub committed_operation: Option<AuthorizationId>,
    pub pending_operation: Option<AuthorizationId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WitnessOperationObservation {
    Pending,
    Current,
    Historical,
}

/// A pinned separate MySQL writer. Its storage, topology and failover must be
/// independently durable and isolated from the source database's rollback.
pub struct IndependentRollbackWitness {
    pool: MySqlPool,
    witness: UnifiedDatabaseAuthority,
    source: [u8; 32],
    root: VerifyingKey,
    roots: RootKeySchedule,
    timeout: Duration,
    reservation_budget: Duration,
}

/// Initial provision is explicitly signed; a database row alone is not a pin.
pub fn genesis_signature_message(
    source: &[u8; 32],
    checkpoint: &RollbackCheckpoint,
) -> Result<[u8; 32], WitnessError> {
    if *source == [0; 32] || !checkpoint.is_valid() || checkpoint.generation.get() != 1 {
        return Err(WitnessError::Conflict);
    }
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/rollback-witness-genesis/1\0");
    hash.update(source);
    hash.update(checkpoint.generation.get().to_be_bytes());
    hash.update(checkpoint.source_commitment);
    hash.update(checkpoint.keyset_commitment);
    Ok(hash.finalize().into())
}

/// A separate signature means the root owner must explicitly attest source
/// completion; a reservation signature alone cannot finalize it.
pub fn completion_signature_message(transition: &RollbackTransition) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/rollback-witness-completion/1\0");
    hash.update(transition.signature_message());
    hash.finalize().into()
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, WitnessError> {
    let bytes: [u8; 16] = bytes.try_into().map_err(|_| WitnessError::Unknown)?;
    if bytes == [0; 16] {
        return Err(WitnessError::Unknown);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

fn fixed<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], WitnessError> {
    bytes.try_into().map_err(|_| WitnessError::Unknown)
}

fn checkpoint(
    generation: u64,
    source: Vec<u8>,
    keys: Vec<u8>,
) -> Result<RollbackCheckpoint, WitnessError> {
    let value = RollbackCheckpoint {
        generation: NonZeroU64::new(generation).ok_or(WitnessError::Unknown)?,
        source_commitment: fixed(source)?,
        keyset_commitment: fixed(keys)?,
    };
    if !value.is_valid() {
        return Err(WitnessError::Unknown);
    }
    Ok(value)
}

impl IndependentRollbackWitness {
    pub(crate) async fn archive(
        &self,
        row: &crate::generation_archive::WitnessRow<'_>,
    ) -> Result<(), crate::generation_archive::ArchiveError> {
        row.commit(&self.pool, &self.witness).await
    }
    /// Only configured at startup on the private governance writer.
    /// Observation I/O remains bounded by the ordinary witness timeout.
    pub(crate) fn configure_writer_budget(&mut self, budget: Duration) -> Result<(), WitnessError> {
        if budget.is_zero() || budget > Duration::from_secs(30) {
            return Err(WitnessError::Conflict);
        }
        self.reservation_budget = budget;
        Ok(())
    }

    pub(crate) fn read_pool(&self) -> (MySqlPool, UnifiedDatabaseAuthority) {
        let pool = sqlx::mysql::MySqlPoolOptions::new()
            // The first SQL exchange already fails closed on a stale connection.
            // COM_PING cannot establish authority or predict a later disconnect.
            .test_before_acquire(false)
            .max_connections(2)
            .acquire_timeout(self.timeout)
            .connect_lazy_with((*self.pool.connect_options()).clone());
        (pool, self.witness.clone())
    }

    pub fn new(
        pool: MySqlPool,
        witness: UnifiedDatabaseAuthority,
        source: &UnifiedDatabaseAuthority,
        pinned_root: [u8; 32],
        timeout: Duration,
    ) -> Result<Self, WitnessError> {
        if witness.server_id() == source.server_id()
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
        {
            return Err(WitnessError::Conflict);
        }
        let roots =
            RootKeySchedule::single_root(source.fingerprint(), witness.fingerprint(), pinned_root)?;
        Self::new_with_root_schedule(pool, witness, source, roots, timeout)
    }

    /// Construct from an externally pinned genesis root and its independently
    /// verified handover chain. A stale schedule remains usable only until its
    /// durable witness head advances to a newer prefix commitment.
    pub fn new_with_root_schedule(
        pool: MySqlPool,
        witness: UnifiedDatabaseAuthority,
        source: &UnifiedDatabaseAuthority,
        roots: RootKeySchedule,
        timeout: Duration,
    ) -> Result<Self, WitnessError> {
        if witness.server_id() == source.server_id()
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || roots.source_authority() != &source.fingerprint()
            || roots.witness_authority() != &witness.fingerprint()
        {
            return Err(WitnessError::Conflict);
        }
        let root =
            VerifyingKey::from_bytes(&roots.genesis_root()).map_err(|_| WitnessError::Conflict)?;
        Ok(Self {
            pool,
            witness,
            source: source.fingerprint(),
            root,
            roots,
            timeout,
            reservation_budget: timeout,
        })
    }

    pub(crate) fn matches_pins(
        &self,
        source_authority: &[u8; 32],
        witness_authority: &[u8; 32],
        genesis_root: &[u8; 32],
    ) -> bool {
        &self.source == source_authority
            && &self.witness.fingerprint() == witness_authority
            && self.roots.source_authority() == source_authority
            && self.roots.witness_authority() == witness_authority
            && &self.root.to_bytes() == genesis_root
            && self.roots.genesis_root() == *genesis_root
    }

    fn verify_transition(&self, signed: &SignedRollbackTransition) -> Result<(), WitnessError> {
        self.roots.verify_transition(signed).map(|_| ())
    }

    /// Provision once from externally approved genesis, never derive it from
    /// the potentially rolled-back source. Unknown COMMIT requires inspection.
    pub async fn provision_genesis(
        &self,
        initial: RollbackCheckpoint,
        keys: &GovernanceKeySet,
        signature: [u8; 64],
    ) -> Result<(), WitnessError> {
        if keys.source_authority() != &self.source
            || keys.commitment() != &initial.keyset_commitment
            || !keys.active_at(initial.generation)
        {
            return Err(WitnessError::Conflict);
        }
        self.roots.verify_genesis(&initial, &signature)?;
        tokio::time::timeout(self.timeout, async {
            let mut conn = self.pool.acquire().await.map_err(|_| WitnessError::Unknown)?;
            conn.close_on_drop();
            let mut tx = conn.begin().await.map_err(|_| WitnessError::Unknown)?;
            self.witness.verify_in_tx(&mut tx).await.map_err(|_| WitnessError::Unknown)?;
            sqlx::query("INSERT INTO unified_witness_head (source_authority,generation,source_commitment,keyset_commitment,root_schedule_commitment,committed_operation,pending_operation) VALUES (?,?,?,?,?,NULL,NULL)")
                .bind(self.source.as_slice()).bind(initial.generation.get())
                .bind(initial.source_commitment.as_slice()).bind(initial.keyset_commitment.as_slice())
                .bind(self.roots.commitment_at(initial.generation.get()).as_slice())
                .execute(&mut *tx).await.map_err(|_| WitnessError::Unknown)?;
            self.store_keyset_in_tx(&mut tx, keys).await?;
            self.witness.verify_in_tx(&mut tx).await.map_err(|_| WitnessError::Unknown)?;
            tx.commit().await.map_err(|_| WitnessError::Unknown)
        }).await.unwrap_or(Err(WitnessError::Unknown))
    }

    async fn lock_head(
        &self,
        tx: &mut Transaction<'_, MySql>,
    ) -> Result<WitnessHeadObservation, WitnessError> {
        let row = sqlx::query("SELECT generation,source_commitment,keyset_commitment,root_schedule_commitment,committed_operation,pending_operation FROM unified_witness_head WHERE source_authority=? FOR UPDATE")
            .bind(self.source.as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| WitnessError::Unknown)?
            .ok_or(WitnessError::Unknown)?;
        self.decode_head(&row)
    }

    fn decode_head(
        &self,
        row: &sqlx::mysql::MySqlRow,
    ) -> Result<WitnessHeadObservation, WitnessError> {
        let value = checkpoint(
            row.try_get("generation")
                .map_err(|_| WitnessError::Unknown)?,
            row.try_get("source_commitment")
                .map_err(|_| WitnessError::Unknown)?,
            row.try_get("keyset_commitment")
                .map_err(|_| WitnessError::Unknown)?,
        )?;
        let root_schedule_commitment: [u8; 32] = fixed(
            row.try_get("root_schedule_commitment")
                .map_err(|_| WitnessError::Unknown)?,
        )?;
        if root_schedule_commitment != self.roots.commitment_at(value.generation.get()) {
            return Err(WitnessError::Unknown);
        }
        let pending: Option<Vec<u8>> = row
            .try_get("pending_operation")
            .map_err(|_| WitnessError::Unknown)?;
        let committed: Option<Vec<u8>> = row
            .try_get("committed_operation")
            .map_err(|_| WitnessError::Unknown)?;
        let committed_operation = committed.map(id).transpose()?;
        if (value.generation.get() == 1) != committed_operation.is_none() {
            return Err(WitnessError::Unknown);
        }
        Ok(WitnessHeadObservation {
            checkpoint: value,
            root_schedule_commitment,
            committed_operation,
            pending_operation: pending.map(id).transpose()?,
        })
    }

    /// A bounded head read. It is not independently fresh after return and
    /// cannot on its own authorize a request or establish topology.
    pub async fn observe_head(&self) -> Result<WitnessHeadObservation, WitnessError> {
        tokio::time::timeout(self.timeout, async {
            // No session settings or mutations. A completed rollback returns
            // the connection to the pool; SQLx rolls back on cancellation.
            let mut tx = self.pool.begin().await.map_err(|_| WitnessError::Unknown)?;
            let (head, _) = self.current_inventory(&mut tx).await?;
            self.witness
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            tx.rollback().await.map_err(|_| WitnessError::Unknown)?;
            Ok(head)
        })
        .await
        .unwrap_or(Err(WitnessError::Unknown))
    }

    /// Reserve one signed successor durably. This blocks further progress;
    /// no timeout, missing source row or absent response can cancel it.
    pub async fn reserve(
        &self,
        signed: &SignedRollbackTransition,
        next_keys: &GovernanceKeySet,
    ) -> Result<(), WitnessError> {
        let (previous_root_pin, next_root_pin) = self.roots.verify_transition(signed)?;
        let value = &signed.transition;
        if next_keys.source_authority() != &self.source
            || next_keys.commitment() != &value.next().keyset_commitment
            || !next_keys.active_at(value.next().generation)
        {
            return Err(WitnessError::Conflict);
        }
        tokio::time::timeout(self.timeout, async {
            let mut conn = crate::UnifiedConnection::acquire(&self.pool).await.map_err(|_| WitnessError::Unknown)?;
            let mut tx = conn.begin().await.map_err(|_| WitnessError::Unknown)?;
            self.witness.verify_in_tx(&mut tx).await.map_err(|_| WitnessError::Unknown)?;
            let head = self.lock_head(&mut tx).await?;
            if head.checkpoint != *value.previous()
                || head.root_schedule_commitment != previous_root_pin
                || head.pending_operation.is_some()
            {
                return Err(WitnessError::Conflict);
            }
            let before = value.previous();
            let after = value.next();
            let current_keys = self.read_keyset_in_tx(&mut tx, &before.keyset_commitment).await?;
            if !current_keys.active_at(before.generation) { return Err(WitnessError::Unknown); }
            current_keys.validate_successor(next_keys, before.generation, after.generation)
                .map_err(|_| WitnessError::Conflict)?;
            self.store_keyset_in_tx(&mut tx, next_keys).await?;
            sqlx::query("INSERT INTO unified_witness_transition (source_authority,operation_id,previous_generation,previous_source,previous_keyset,mutation_digest,next_generation,next_source,next_keyset,next_root_schedule_commitment,transition_signature,completion_signature,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,'PENDING')")
                .bind(self.source.as_slice()).bind(value.operation_id().as_bytes().as_slice())
                .bind(before.generation.get()).bind(before.source_commitment.as_slice()).bind(before.keyset_commitment.as_slice())
                .bind(value.mutation_digest().as_slice())
                .bind(after.generation.get()).bind(after.source_commitment.as_slice()).bind(after.keyset_commitment.as_slice())
                .bind(next_root_pin.as_slice()).bind(signed.signature.as_slice())
                .execute(&mut *tx).await.map_err(|_| WitnessError::Unknown)?;
            let changed = sqlx::query("UPDATE unified_witness_head SET pending_operation=? WHERE source_authority=? AND generation=? AND source_commitment=? AND keyset_commitment=? AND pending_operation IS NULL")
                .bind(value.operation_id().as_bytes().as_slice()).bind(self.source.as_slice())
                .bind(before.generation.get()).bind(before.source_commitment.as_slice()).bind(before.keyset_commitment.as_slice())
                .execute(&mut *tx).await.map_err(|_| WitnessError::Unknown)?;
            if changed.rows_affected() != 1 { return Err(WitnessError::Conflict); }
            self.witness.verify_in_tx(&mut tx).await.map_err(|_| WitnessError::Unknown)?;
            tx.commit().await.map_err(|_| WitnessError::Unknown)?;
            conn.release();
            Ok(())
        }).await.unwrap_or(Err(WitnessError::Unknown))
    }

    /// Finalize only with the separately signed completion attestation. The
    /// signing owner must first prove the exact source COMMIT and preserve
    /// distributed fencing through this operation. This method does not read
    /// source state and cannot independently establish that proof.
    pub async fn finalize(
        &self,
        signed: &SignedRollbackTransition,
        completion: &[u8; 64],
    ) -> Result<(), WitnessError> {
        let (previous_root_pin, next_root_pin) = self.roots.verify_transition(signed)?;
        self.roots
            .verify_completion(&signed.transition, completion)?;
        let value = &signed.transition;
        tokio::time::timeout(self.timeout, async {
            let mut conn = crate::UnifiedConnection::acquire(&self.pool).await.map_err(|_| WitnessError::Unknown)?;
            let mut tx = conn.begin().await.map_err(|_| WitnessError::Unknown)?;
            self.witness.verify_in_tx(&mut tx).await.map_err(|_| WitnessError::Unknown)?;
            let head = self.lock_head(&mut tx).await?;
            if head.checkpoint != *value.previous()
                || head.root_schedule_commitment != previous_root_pin
                || head.pending_operation != Some(value.operation_id())
            {
                return Err(WitnessError::Conflict);
            }
            let before = value.previous();
            let after = value.next();
            let next_keys = self.read_keyset_in_tx(&mut tx, &after.keyset_commitment).await?;
            if !next_keys.active_at(after.generation) { return Err(WitnessError::Unknown); }
            let changed = sqlx::query("UPDATE unified_witness_transition SET state='COMMITTED',completion_signature=? WHERE source_authority=? AND operation_id=? AND previous_generation=? AND previous_source=? AND previous_keyset=? AND mutation_digest=? AND next_generation=? AND next_source=? AND next_keyset=? AND next_root_schedule_commitment=? AND transition_signature=? AND state='PENDING' AND completion_signature IS NULL")
                .bind(completion.as_slice()).bind(self.source.as_slice()).bind(value.operation_id().as_bytes().as_slice())
                .bind(before.generation.get()).bind(before.source_commitment.as_slice()).bind(before.keyset_commitment.as_slice())
                .bind(value.mutation_digest().as_slice())
                .bind(after.generation.get()).bind(after.source_commitment.as_slice()).bind(after.keyset_commitment.as_slice())
                .bind(next_root_pin.as_slice()).bind(signed.signature.as_slice())
                .execute(&mut *tx).await.map_err(|_| WitnessError::Unknown)?;
            if changed.rows_affected() != 1 { return Err(WitnessError::Conflict); }
            let changed = sqlx::query("UPDATE unified_witness_head SET generation=?,source_commitment=?,keyset_commitment=?,root_schedule_commitment=?,committed_operation=?,pending_operation=NULL WHERE source_authority=? AND generation=? AND source_commitment=? AND keyset_commitment=? AND root_schedule_commitment=? AND pending_operation=?")
                .bind(after.generation.get()).bind(after.source_commitment.as_slice()).bind(after.keyset_commitment.as_slice())
                .bind(next_root_pin.as_slice()).bind(value.operation_id().as_bytes().as_slice())
                .bind(self.source.as_slice()).bind(before.generation.get()).bind(before.source_commitment.as_slice())
                .bind(before.keyset_commitment.as_slice()).bind(previous_root_pin.as_slice())
                .bind(value.operation_id().as_bytes().as_slice())
                .execute(&mut *tx).await.map_err(|_| WitnessError::Unknown)?;
            if changed.rows_affected() != 1 { return Err(WitnessError::Conflict); }
            self.witness.verify_in_tx(&mut tx).await.map_err(|_| WitnessError::Unknown)?;
            tx.commit().await.map_err(|_| WitnessError::Unknown)?;
            conn.release();
            Ok(())
        }).await.unwrap_or(Err(WitnessError::Unknown))
    }

    /// Reconcile one exact signed operation without replaying either write.
    /// A missing row or conflicting head remains UNKNOWN, never a rollback.
    pub async fn observe_operation(
        &self,
        signed: &SignedRollbackTransition,
    ) -> Result<WitnessOperationObservation, WitnessError> {
        self.verify_transition(signed)?;
        let recovered = self
            .recover_operation(signed.transition.operation_id())
            .await?;
        if &recovered.signed != signed {
            return Err(WitnessError::Unknown);
        }
        Ok(recovered.observation)
    }
}
