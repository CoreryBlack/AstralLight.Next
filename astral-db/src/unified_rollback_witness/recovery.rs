//! Recover an exact signed witness operation without the originating request.

use std::time::Instant;

use sqlx::{mysql::MySqlRow, Connection, Row};

use astral_types::unified_authorization::{
    AuthorizationId, RollbackTransition, SignedRollbackTransition,
};

use super::{
    checkpoint, fixed, id, IndependentRollbackWitness, WitnessError, WitnessHeadObservation,
    WitnessOperationObservation,
};
use crate::unified_governance_keys::GovernanceKeySet;

const MAX_SUFFIX: usize = 256;
const COLUMNS: &str = "operation_id,previous_generation,previous_source,previous_keyset,mutation_digest,next_generation,next_source,next_keyset,next_root_schedule_commitment,transition_signature,completion_signature,CAST(state AS CHAR) AS state";

/// A historical witness observation, never a source COMMIT or service permit.
pub struct RecoveredWitnessOperation {
    pub(super) signed: SignedRollbackTransition,
    pub(super) observation: WitnessOperationObservation,
    pub(super) head: WitnessHeadObservation,
    pub(super) witness_fingerprint: [u8; 32],
    pub(super) root_key: [u8; 32],
}

/// A bounded observation of an exact pending reservation and its target keys.
/// This is not proof that a remote writer is fenced or a capability to serve.
pub struct ReservedWitnessIntent {
    signed: SignedRollbackTransition,
    keys: GovernanceKeySet,
    root_key: [u8; 32],
    witness_fingerprint: [u8; 32],
    deadline: Instant,
    next_root_schedule_commitment: [u8; 32],
}

impl ReservedWitnessIntent {
    pub fn signed(&self) -> &SignedRollbackTransition {
        &self.signed
    }
    pub fn keys(&self) -> &GovernanceKeySet {
        &self.keys
    }
    pub fn root_key(&self) -> &[u8; 32] {
        &self.root_key
    }
    pub fn witness_fingerprint(&self) -> &[u8; 32] {
        &self.witness_fingerprint
    }
    pub fn next_root_schedule_commitment(&self) -> &[u8; 32] {
        &self.next_root_schedule_commitment
    }
    /// This only bounds reuse; it does not re-read the independent witness.
    pub fn is_live(&self) -> bool {
        Instant::now() < self.deadline
    }
}

impl RecoveredWitnessOperation {
    pub fn signed(&self) -> &SignedRollbackTransition {
        &self.signed
    }
    pub fn observation(&self) -> WitnessOperationObservation {
        self.observation
    }
    pub fn head(&self) -> &WitnessHeadObservation {
        &self.head
    }
    pub fn witness_fingerprint(&self) -> &[u8; 32] {
        &self.witness_fingerprint
    }
    pub fn root_key(&self) -> &[u8; 32] {
        &self.root_key
    }
}

struct RowValue {
    signed: SignedRollbackTransition,
    completion: Option<[u8; 64]>,
    state: String,
}

impl IndependentRollbackWitness {
    /// Re-read the same reservation from its independently pinned writer.
    /// A previous bounded observation is not renewed and cannot be reused once
    /// the witness has finalized, changed head, or become unavailable.
    /// The caller must still retain writer/node fences through source COMMIT.
    pub async fn reobserve_reserved(
        &self,
        expected: &ReservedWitnessIntent,
    ) -> Result<ReservedWitnessIntent, WitnessError> {
        if !expected.is_live()
            || expected.witness_fingerprint != self.witness.fingerprint()
            || expected.root_key != self.root.to_bytes()
        {
            return Err(WitnessError::Conflict);
        }
        let mut current = self
            .observe_reserved(expected.signed.transition.operation_id())
            .await?;
        if !expected.is_live()
            || current.signed != expected.signed
            || current.keys.commitment() != expected.keys.commitment()
            || current.witness_fingerprint != expected.witness_fingerprint
            || current.root_key != expected.root_key
            || current.next_root_schedule_commitment != expected.next_root_schedule_commitment
        {
            return Err(WitnessError::Unknown);
        }
        current.deadline = current.deadline.min(expected.deadline);
        Ok(current)
    }

    /// Read one pending operation and its next inventory from the same witness
    /// head. Two observations are compared so any head change fails closed.
    /// The owner must still hold node/writer fences and recheck before COMMIT.
    pub async fn observe_reserved(
        &self,
        operation: AuthorizationId,
    ) -> Result<ReservedWitnessIntent, WitnessError> {
        let started = Instant::now();
        let deadline = started
            .checked_add(self.timeout)
            .ok_or(WitnessError::Conflict)?;
        let recovered = self.recover_operation(operation).await?;
        if recovered.observation != WitnessOperationObservation::Pending {
            return Err(WitnessError::Unknown);
        }
        tokio::time::timeout_at(deadline.into(), async {
            let mut conn = self
                .pool
                .acquire()
                .await
                .map_err(|_| WitnessError::Unknown)?;
            conn.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let mut tx = conn
                .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                .await
                .map_err(|_| WitnessError::Unknown)?;
            self.witness
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let head = self.head_in_tx(&mut tx, false).await?;
            let transition = &recovered.signed.transition;
            if head != recovered.head
                || head.pending_operation != Some(operation)
                || head.checkpoint != *transition.previous()
            {
                return Err(WitnessError::Unknown);
            }
            let current = self
                .read_keyset_in_tx(&mut tx, &head.checkpoint.keyset_commitment)
                .await?;
            let keys = self
                .read_keyset_in_tx(&mut tx, &transition.next().keyset_commitment)
                .await?;
            current
                .validate_successor(
                    &keys,
                    head.checkpoint.generation,
                    transition.next().generation,
                )
                .map_err(|_| WitnessError::Unknown)?;
            self.witness
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            tx.rollback().await.map_err(|_| WitnessError::Unknown)?;
            let signed = recovered.signed;
            let next_root_schedule_commitment = self.roots.transition_pins(&signed.transition)?.1;
            Ok(ReservedWitnessIntent {
                signed,
                keys,
                root_key: self.root.to_bytes(),
                witness_fingerprint: self.witness.fingerprint(),
                deadline,
                next_root_schedule_commitment,
            })
        })
        .await
        .unwrap_or(Err(WitnessError::Unknown))
    }

    fn decode_transition(&self, row: MySqlRow) -> Result<RowValue, WitnessError> {
        let operation = id(row
            .try_get("operation_id")
            .map_err(|_| WitnessError::Unknown)?)?;
        let previous = checkpoint(
            row.try_get("previous_generation")
                .map_err(|_| WitnessError::Unknown)?,
            row.try_get("previous_source")
                .map_err(|_| WitnessError::Unknown)?,
            row.try_get("previous_keyset")
                .map_err(|_| WitnessError::Unknown)?,
        )?;
        let expected_next = checkpoint(
            row.try_get("next_generation")
                .map_err(|_| WitnessError::Unknown)?,
            row.try_get("next_source")
                .map_err(|_| WitnessError::Unknown)?,
            row.try_get("next_keyset")
                .map_err(|_| WitnessError::Unknown)?,
        )?;
        let mutation = fixed(
            row.try_get("mutation_digest")
                .map_err(|_| WitnessError::Unknown)?,
        )?;
        let transition = RollbackTransition::prepare(
            self.source,
            operation,
            previous,
            mutation,
            expected_next.keyset_commitment,
        )
        .map_err(|_| WitnessError::Unknown)?;
        if transition.next() != &expected_next {
            return Err(WitnessError::Unknown);
        }
        let signature = fixed(
            row.try_get("transition_signature")
                .map_err(|_| WitnessError::Unknown)?,
        )?;
        let signed = SignedRollbackTransition {
            transition,
            signature,
        };
        let (_, next_root_schedule_commitment) = self
            .roots
            .verify_transition(&signed)
            .map_err(|_| WitnessError::Unknown)?;
        let stored_next_root_schedule_commitment: [u8; 32] = fixed(
            row.try_get("next_root_schedule_commitment")
                .map_err(|_| WitnessError::Unknown)?,
        )?;
        if stored_next_root_schedule_commitment != next_root_schedule_commitment {
            return Err(WitnessError::Unknown);
        }
        let state: String = row.try_get("state").map_err(|_| WitnessError::Unknown)?;
        let completion: Option<Vec<u8>> = row
            .try_get("completion_signature")
            .map_err(|_| WitnessError::Unknown)?;
        let completion = completion.map(fixed).transpose()?;
        match (state.as_str(), completion) {
            ("PENDING", None) => {}
            ("COMMITTED", Some(signature)) => self
                .roots
                .verify_completion(&signed.transition, &signature)
                .map_err(|_| WitnessError::Unknown)?,
            _ => return Err(WitnessError::Unknown),
        }
        Ok(RowValue {
            signed,
            completion,
            state,
        })
    }

    /// Recover one signed operation by stable ID and verify every bounded
    /// committed successor up to the current head. Missing rows, a gap,
    /// conflicting signatures or an excessive suffix remain UNKNOWN.
    pub async fn recover_operation(
        &self,
        operation: AuthorizationId,
    ) -> Result<RecoveredWitnessOperation, WitnessError> {
        if operation.as_bytes() == &[0; 16] {
            return Err(WitnessError::Conflict);
        }
        tokio::time::timeout(self.timeout, async {
            let mut conn = self.pool.acquire().await.map_err(|_| WitnessError::Unknown)?;
            conn.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn).await.map_err(|_| WitnessError::Unknown)?;
            let mut tx = conn.begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                .await.map_err(|_| WitnessError::Unknown)?;
            self.witness.verify_in_tx(&mut tx).await.map_err(|_| WitnessError::Unknown)?;
            let head = self.head_in_tx(&mut tx, false).await?;
            let keys = self.read_keyset_in_tx(&mut tx, &head.checkpoint.keyset_commitment).await?;
            if !keys.active_at(head.checkpoint.generation) { return Err(WitnessError::Unknown); }
            let query = format!("SELECT {COLUMNS} FROM unified_witness_transition WHERE source_authority=? AND operation_id=?");
            let row = sqlx::query(&query).bind(self.source.as_slice()).bind(operation.as_bytes().as_slice())
                .fetch_optional(&mut *tx).await.map_err(|_| WitnessError::Unknown)?.ok_or(WitnessError::Unknown)?;
            let first = self.decode_transition(row)?;
            let transition = &first.signed.transition;
            let observation = if first.state == "PENDING" {
                if first.completion.is_some() || head.checkpoint != *transition.previous()
                    || head.pending_operation != Some(operation) { return Err(WitnessError::Unknown); }
                WitnessOperationObservation::Pending
            } else if head.checkpoint == *transition.next() && head.committed_operation == Some(operation) {
                WitnessOperationObservation::Current
            } else {
                if head.checkpoint.generation <= transition.next().generation { return Err(WitnessError::Unknown); }
                let query = format!("SELECT {COLUMNS} FROM unified_witness_transition WHERE source_authority=? AND next_generation>? AND next_generation<=? ORDER BY next_generation LIMIT 257");
                let rows = sqlx::query(&query).bind(self.source.as_slice())
                    .bind(transition.next().generation.get()).bind(head.checkpoint.generation.get())
                    .fetch_all(&mut *tx).await.map_err(|_| WitnessError::Unknown)?;
                if rows.is_empty() || rows.len() > MAX_SUFFIX { return Err(WitnessError::Unknown); }
                let mut current = *transition.next();
                let mut last_operation = operation;
                for row in rows {
                    let next = self.decode_transition(row)?;
                    if next.state != "COMMITTED" || next.completion.is_none()
                        || next.signed.transition.previous() != &current { return Err(WitnessError::Unknown); }
                    current = *next.signed.transition.next();
                    last_operation = next.signed.transition.operation_id();
                }
                if current != head.checkpoint || head.committed_operation != Some(last_operation) {
                    return Err(WitnessError::Unknown);
                }
                WitnessOperationObservation::Historical
            };
            self.witness.verify_in_tx(&mut tx).await.map_err(|_| WitnessError::Unknown)?;
            tx.rollback().await.map_err(|_| WitnessError::Unknown)?;
            Ok(RecoveredWitnessOperation { signed: first.signed, observation, head, witness_fingerprint: self.witness.fingerprint(), root_key: self.root.to_bytes() })
        }).await.unwrap_or(Err(WitnessError::Unknown))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unified_governance_keys::{GovernanceKeyRecord, GovernanceKeyStatus};
    use astral_types::unified_authorization::RollbackCheckpoint;
    use ed25519_dalek::SigningKey;
    use std::{num::NonZeroU64, time::Duration};

    #[test]
    fn reserved_observation_cannot_outlive_its_monotonic_deadline() {
        let source = [1; 32];
        let key = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        let keys = GovernanceKeySet::prepare(
            source,
            [GovernanceKeyRecord::new(
                key,
                GovernanceKeyStatus::Active {
                    first: NonZeroU64::MIN,
                },
            )
            .unwrap()],
        )
        .unwrap();
        let genesis = RollbackCheckpoint {
            generation: NonZeroU64::MIN,
            source_commitment: [3; 32],
            keyset_commitment: *keys.commitment(),
        };
        let transition = RollbackTransition::prepare(
            source,
            AuthorizationId::from_bytes([4; 16]),
            genesis,
            [5; 32],
            *keys.commitment(),
        )
        .unwrap();
        let mut reservation = ReservedWitnessIntent {
            signed: SignedRollbackTransition {
                transition,
                signature: [6; 64],
            },
            keys,
            root_key: key,
            witness_fingerprint: [7; 32],
            deadline: Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
            next_root_schedule_commitment: [8; 32],
        };
        assert!(!reservation.is_live());
        reservation.deadline = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
        assert!(reservation.is_live());
    }
}
