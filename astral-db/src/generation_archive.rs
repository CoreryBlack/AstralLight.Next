//! Append-only, non-authoritative cold history. Consumers acknowledge only a
//! committed, byte-verified fact. This repository cannot publish a root.
use crate::UnifiedDatabaseAuthority;
use sqlx::{MySqlPool, Row};
pub struct ArchiveRow<'a> {
    pub cluster: &'a [u8; 32],
    pub message: &'a [u8; 32],
    pub operation: &'a [u8; 16],
    pub proposal: &'a [u8; 32],
    pub phase: &'a str,
    pub position: u64,
    pub part: u32,
    pub digest: &'a [u8; 32],
    pub frame: &'a [u8],
    pub read_audit: Option<&'a astral_types::unified_authorization::SensitiveReadAuditIntent>,
}
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("generation archive unavailable or commit unknown")]
    Unknown,
    #[error("inconsistent archive receipt")]
    Conflict,
}
impl From<sqlx::Error> for ArchiveError {
    fn from(_: sqlx::Error) -> Self {
        Self::Unknown
    }
}

impl ArchiveRow<'_> {
    pub async fn commit(
        &self,
        pool: &MySqlPool,
        database: &UnifiedDatabaseAuthority,
        verify: impl Fn(&[u8]) -> bool,
    ) -> Result<(), ArchiveError> {
        if self.frame.is_empty() || self.frame.len() > 1024 * 1024 {
            return Err(ArchiveError::Conflict);
        }
        let mut tx = pool.begin().await?;
        database
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| ArchiveError::Conflict)?;
        // A previous commit may have lost its reply. INSERT has no update
        // permission. On duplicate, verify the stored fact under a current read.
        let inserted=sqlx::query("INSERT INTO unified_auth_generation_archive
            (cluster_id,message_id,operation_id,proposal,phase,control_position,part_no,content_digest,signed_frame)
            VALUES (?,?,?,?,?,?,?,?,?)")
            .bind(self.cluster.as_slice()).bind(self.message.as_slice()).bind(self.operation.as_slice())
            .bind(self.proposal.as_slice()).bind(self.phase).bind(self.position).bind(self.part)
            .bind(self.digest.as_slice()).bind(self.frame).execute(&mut *tx).await;
        match inserted {
            Ok(done) if done.rows_affected() == 1 => {}
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {}
            Err(e) => return Err(e.into()),
            _ => return Err(ArchiveError::Conflict),
        }
        let row = sqlx::query(
            "SELECT signed_frame FROM unified_auth_generation_archive
            WHERE cluster_id=? AND message_id=? AND operation_id=? AND proposal=? AND phase=?
              AND control_position=? AND part_no=? AND content_digest=? FOR SHARE",
        )
        .bind(self.cluster.as_slice())
        .bind(self.message.as_slice())
        .bind(self.operation.as_slice())
        .bind(self.proposal.as_slice())
        .bind(self.phase)
        .bind(self.position)
        .bind(self.part)
        .bind(self.digest.as_slice())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ArchiveError::Conflict)?;
        let frame: &[u8] = row.try_get("signed_frame")?;
        if frame != self.frame && !verify(frame) {
            return Err(ArchiveError::Conflict);
        }
        match self.read_audit {
            Some(intent)
                if self.phase == "READ_ATTEMPT"
                    && intent.input.audit_id.as_bytes() == self.operation
                    && self.part == 0
                    && self.position > 0 =>
            {
                crate::unified_sensitive_read_audit::insert_exact(&mut tx, intent, true)
                    .await
                    .map_err(|err| match err {
                        crate::unified_sensitive_read_audit::SensitiveReadAuditError::Unknown => {
                            ArchiveError::Unknown
                        }
                        _ => ArchiveError::Conflict,
                    })?;
            }
            None if self.phase != "READ_ATTEMPT" => {}
            _ => return Err(ArchiveError::Conflict),
        }
        tx.commit().await?;
        Ok(())
    }
}

pub struct WitnessRow<'a> {
    pub cluster: &'a [u8; 32],
    pub message: &'a [u8; 32],
    pub operation: &'a [u8; 16],
    pub digest: &'a [u8; 32],
}
impl WitnessRow<'_> {
    pub async fn commit(
        &self,
        pool: &MySqlPool,
        authority: &UnifiedDatabaseAuthority,
    ) -> Result<(), ArchiveError> {
        let mut tx = pool.begin().await?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| ArchiveError::Conflict)?;
        match sqlx::query("INSERT INTO unified_auth_generation_witness(cluster_id,message_id,operation_id,content_digest) VALUES(?,?,?,?)")
            .bind(self.cluster.as_slice()).bind(self.message.as_slice()).bind(self.operation.as_slice()).bind(self.digest.as_slice())
            .execute(&mut *tx).await{
            Ok(done) if done.rows_affected()==1=>{},
            Err(sqlx::Error::Database(e)) if e.is_unique_violation()=>{},
            Err(e)=>return Err(e.into()),
            _=>return Err(ArchiveError::Conflict)
        }
        let exact:Option<i32>=sqlx::query_scalar("SELECT 1 FROM unified_auth_generation_witness WHERE cluster_id=? AND message_id=? AND operation_id=? AND content_digest=? FOR SHARE")
            .bind(self.cluster.as_slice()).bind(self.message.as_slice()).bind(self.operation.as_slice()).bind(self.digest.as_slice())
            .fetch_optional(&mut *tx).await?;
        if exact != Some(1) {
            return Err(ArchiveError::Conflict);
        }
        tx.commit().await?;
        Ok(())
    }
}
