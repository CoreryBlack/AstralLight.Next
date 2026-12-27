//! Persist and reconstruct bounded key inventories under the witness head.

use std::num::NonZeroU64;

use sqlx::{MySql, Row, Transaction};

use super::{fixed, IndependentRollbackWitness, WitnessError, WitnessHeadObservation};
use crate::unified_governance_keys::{GovernanceKeyRecord, GovernanceKeySet, GovernanceKeyStatus};

/// A snapshot of an independently stored inventory; it cannot by itself prove
/// freshness or authorize a request after this read returns.
pub struct WitnessKeySetObservation {
    head: WitnessHeadObservation,
    keys: GovernanceKeySet,
    witness_fingerprint: [u8; 32],
    root_key: [u8; 32],
}

impl WitnessKeySetObservation {
    pub fn head(&self) -> &WitnessHeadObservation {
        &self.head
    }
    pub fn keys(&self) -> &GovernanceKeySet {
        &self.keys
    }
    pub fn witness_fingerprint(&self) -> &[u8; 32] {
        &self.witness_fingerprint
    }
    pub fn root_key(&self) -> &[u8; 32] {
        &self.root_key
    }
}

impl IndependentRollbackWitness {
    /// Read one exact immutable keyset from this pinned witness. The result is
    /// an observation, not evidence that the keyset is current. Recovery code
    /// uses it with an exact transition commitment, including while that
    /// transition is pending or after later epochs have advanced.
    pub async fn observe_keyset_at(
        &self,
        commitment: &[u8; 32],
    ) -> Result<GovernanceKeySet, WitnessError> {
        if *commitment == [0; 32] {
            return Err(WitnessError::Conflict);
        }
        tokio::time::timeout(self.timeout, async {
            let mut conn = crate::UnifiedConnection::acquire(&self.pool)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let mut tx = conn.snapshot().await.map_err(|_| WitnessError::Unknown)?;
            self.witness
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let keys = self.read_keyset_in_tx(&mut tx, commitment).await?;
            self.witness
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            tx.rollback().await.map_err(|_| WitnessError::Unknown)?;
            conn.release();
            Ok(keys)
        })
        .await
        .unwrap_or(Err(WitnessError::Unknown))
    }

    pub(super) async fn read_keyset_in_tx(
        &self,
        tx: &mut Transaction<'_, MySql>,
        expected: &[u8; 32],
    ) -> Result<GovernanceKeySet, WitnessError> {
        let rows = sqlx::query("SELECT s.key_count,k.key_id,k.public_key,CAST(k.key_status AS CHAR) AS key_status,k.first_epoch,k.last_epoch
            FROM unified_witness_keyset s JOIN unified_witness_key k
            ON k.source_authority=s.source_authority AND k.keyset_commitment=s.commitment
            WHERE s.source_authority=? AND s.commitment=? ORDER BY k.key_id LIMIT 65")
            .bind(self.source.as_slice()).bind(expected.as_slice()).fetch_all(&mut **tx).await.map_err(|_| WitnessError::Unknown)?;
        self.decode_inventory(rows, expected)
    }

    pub(super) async fn current_inventory(
        &self,
        tx: &mut Transaction<'_, MySql>,
    ) -> Result<(WitnessHeadObservation, GovernanceKeySet), WitnessError> {
        let rows = sqlx::query(concat!(crate::unified_authority::endpoint_select!(), ",
            h.generation,h.source_commitment,h.keyset_commitment,h.root_schedule_commitment,h.committed_operation,h.pending_operation,
            s.key_count,k.key_id,k.public_key,CAST(k.key_status AS CHAR) AS key_status,k.first_epoch,k.last_epoch
            FROM unified_witness_head h JOIN unified_witness_keyset s
            ON s.source_authority=h.source_authority AND s.commitment=h.keyset_commitment
            JOIN unified_witness_key k ON k.source_authority=s.source_authority AND k.keyset_commitment=s.commitment
            WHERE h.source_authority=? ORDER BY k.key_id LIMIT 65"))
            .bind(self.source.as_slice()).fetch_all(&mut **tx).await.map_err(|_| WitnessError::Unknown)?;
        let first = rows.first().ok_or(WitnessError::Unknown)?;
        self.witness
            .check_endpoint_row(first)
            .map_err(|_| WitnessError::Unknown)?;
        let head = self.decode_head(first)?;
        let keys = self.decode_inventory(rows, &head.checkpoint.keyset_commitment)?;
        if !keys.active_at(head.checkpoint.generation) {
            return Err(WitnessError::Unknown);
        }
        Ok((head, keys))
    }

    fn decode_inventory(
        &self,
        rows: Vec<sqlx::mysql::MySqlRow>,
        expected: &[u8; 32],
    ) -> Result<GovernanceKeySet, WitnessError> {
        let count: u16 = rows
            .first()
            .ok_or(WitnessError::Unknown)?
            .try_get("key_count")
            .map_err(|_| WitnessError::Unknown)?;
        if count == 0 || count > 64 || rows.len() != usize::from(count) {
            return Err(WitnessError::Unknown);
        }
        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            let stored_id: [u8; 32] =
                fixed(row.try_get("key_id").map_err(|_| WitnessError::Unknown)?)?;
            let public: [u8; 32] = fixed(
                row.try_get("public_key")
                    .map_err(|_| WitnessError::Unknown)?,
            )?;
            let status: String = row
                .try_get("key_status")
                .map_err(|_| WitnessError::Unknown)?;
            let first: Option<u64> = row
                .try_get("first_epoch")
                .map_err(|_| WitnessError::Unknown)?;
            let last: Option<u64> = row
                .try_get("last_epoch")
                .map_err(|_| WitnessError::Unknown)?;
            let status = match (status.as_str(), first, last) {
                ("ACTIVE", Some(first), None) => GovernanceKeyStatus::Active {
                    first: NonZeroU64::new(first).ok_or(WitnessError::Unknown)?,
                },
                ("RETIRED", Some(first), Some(last)) => GovernanceKeyStatus::Retired {
                    first: NonZeroU64::new(first).ok_or(WitnessError::Unknown)?,
                    last: NonZeroU64::new(last).ok_or(WitnessError::Unknown)?,
                },
                ("COMPROMISED", None, None) => GovernanceKeyStatus::Compromised,
                _ => return Err(WitnessError::Unknown),
            };
            let record =
                GovernanceKeyRecord::new(public, status).map_err(|_| WitnessError::Unknown)?;
            if record.id() != &stored_id {
                return Err(WitnessError::Unknown);
            }
            records.push(record);
        }
        let keys =
            GovernanceKeySet::prepare(self.source, records).map_err(|_| WitnessError::Unknown)?;
        if keys.commitment() != expected {
            return Err(WitnessError::Unknown);
        }
        Ok(keys)
    }

    pub(super) async fn store_keyset_in_tx(
        &self,
        tx: &mut Transaction<'_, MySql>,
        keys: &GovernanceKeySet,
    ) -> Result<(), WitnessError> {
        if keys.source_authority() != &self.source {
            return Err(WitnessError::Conflict);
        }
        let present: Option<u16> = sqlx::query_scalar("SELECT key_count FROM unified_witness_keyset WHERE source_authority=? AND commitment=?")
            .bind(self.source.as_slice()).bind(keys.commitment().as_slice())
            .fetch_optional(&mut **tx).await.map_err(|_| WitnessError::Unknown)?;
        if present.is_some() {
            self.read_keyset_in_tx(tx, keys.commitment()).await?;
            return Ok(());
        }
        let count = keys.records().count();
        sqlx::query("INSERT INTO unified_witness_keyset (source_authority,commitment,key_count) VALUES (?,?,?)")
            .bind(self.source.as_slice()).bind(keys.commitment().as_slice()).bind(count as u16)
            .execute(&mut **tx).await.map_err(|_| WitnessError::Unknown)?;
        for record in keys.records() {
            let (status, first, last) = match record.status() {
                GovernanceKeyStatus::Active { first } => ("ACTIVE", Some(first.get()), None),
                GovernanceKeyStatus::Retired { first, last } => {
                    ("RETIRED", Some(first.get()), Some(last.get()))
                }
                GovernanceKeyStatus::Compromised => ("COMPROMISED", None, None),
            };
            sqlx::query("INSERT INTO unified_witness_key (source_authority,keyset_commitment,key_id,public_key,key_status,first_epoch,last_epoch) VALUES (?,?,?,?,?,?,?)")
                .bind(self.source.as_slice()).bind(keys.commitment().as_slice()).bind(record.id().as_slice())
                .bind(record.public_key().as_slice()).bind(status).bind(first).bind(last)
                .execute(&mut **tx).await.map_err(|_| WitnessError::Unknown)?;
        }
        self.read_keyset_in_tx(tx, keys.commitment()).await?;
        Ok(())
    }

    /// Read head and its exact inventory under one consistent witness snapshot.
    /// Pending transitions fail closed. Independent source and admission gates
    /// must still guard the lifetime of any subsequent use.
    pub async fn observe_current_keyset(&self) -> Result<WitnessKeySetObservation, WitnessError> {
        tokio::time::timeout(self.timeout, async {
            let mut conn = crate::UnifiedConnection::acquire(&self.pool)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            let mut tx = conn.snapshot().await.map_err(|_| WitnessError::Unknown)?;
            let (head, keys) = self.current_inventory(&mut tx).await?;
            if head.pending_operation.is_some() {
                return Err(WitnessError::Unknown);
            }
            self.witness
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| WitnessError::Unknown)?;
            tx.rollback().await.map_err(|_| WitnessError::Unknown)?;
            conn.release();
            Ok(WitnessKeySetObservation {
                head,
                keys,
                witness_fingerprint: self.witness.fingerprint(),
                root_key: self.root.to_bytes(),
            })
        })
        .await
        .unwrap_or(Err(WitnessError::Unknown))
    }
}
