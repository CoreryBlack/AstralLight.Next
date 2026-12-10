//! Explicit, bounded replay cleanup. The runtime never starts this operator.
//! Deployment must fence old writers and use a separate, least-privileged GC
//! identity; marker checks cannot establish either property.
use super::{InnerError, MAX_CLAIMS_PER_APP, MAX_TIMEOUT};
use crate::{unified_authority::database_time, UnifiedDatabaseAuthority};
use astral_types::unified_authorization::AuthorizationId;
use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};
use std::time::{Duration, Instant};

const MAX_BATCH: u32 = 256;
const MAX_AUDITS: i64 = 4096;

/// Called only while the matching clock row is locked by this transaction.
pub(super) async fn lock_budget(
    tx: &mut Transaction<'_, MySql>,
    app: &str,
) -> Result<u32, InnerError> {
    let count: Option<u32> = sqlx::query_scalar(
        "SELECT claim_count FROM unified_auth_sdk_replay_budget WHERE app_id=? FOR UPDATE",
    )
    .bind(app.as_bytes())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| InnerError::Unknown)?;
    let count = match count {
        Some(count) => count,
        None => {
            let existing: Option<Vec<u8>> = sqlx::query_scalar("SELECT nonce_digest FROM unified_auth_sdk_replay_claim WHERE app_id=? LIMIT 1 FOR UPDATE")
                .bind(app.as_bytes()).fetch_optional(&mut **tx).await.map_err(|_| InnerError::Unknown)?;
            if existing.is_some() {
                return Err(InnerError::Unknown);
            }
            sqlx::query(
                "INSERT INTO unified_auth_sdk_replay_budget (app_id,claim_count) VALUES (?,0)",
            )
            .bind(app.as_bytes())
            .execute(&mut **tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
            return Ok(0);
        }
    };
    if count > MAX_CLAIMS_PER_APP {
        return Err(InnerError::Unknown);
    }
    if count == 0 {
        let existing: Option<Vec<u8>> = sqlx::query_scalar("SELECT nonce_digest FROM unified_auth_sdk_replay_claim WHERE app_id=? LIMIT 1 FOR UPDATE")
            .bind(app.as_bytes()).fetch_optional(&mut **tx).await.map_err(|_| InnerError::Unknown)?;
        if existing.is_some() {
            return Err(InnerError::Unknown);
        }
    }
    Ok(count)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UnifiedSdkRetentionError {
    #[error("invalid replay retention request")]
    Invalid,
    #[error("the retention audit budget is full")]
    Capacity,
    #[error("operation identity is already in use; reconcile it")]
    Conflict,
    #[error("retention outcome is unknown; reconcile the original operation")]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedSdkRetentionReceipt {
    pub operation_id: AuthorizationId,
    pub app_id: String,
    pub deleted_count: u32,
    pub cutoff: i64,
    pub committed_at: i64,
    pub deleted_sha256: [u8; 32],
}

pub struct UnifiedSdkReplayRetention {
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    timeout: Duration,
}

impl UnifiedSdkReplayRetention {
    #[cfg(test)]
    pub(super) fn with_test_pool(pool: MySqlPool, authority: UnifiedDatabaseAuthority) -> Self {
        Self {
            pool,
            authority,
            timeout: Duration::from_secs(25),
        }
    }

    pub async fn open(
        pool: &MySqlPool,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<Self, UnifiedSdkRetentionError> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(UnifiedSdkRetentionError::Invalid);
        }
        tokio::time::timeout(timeout, async {
            super::verify_unified_sdk_replay_schema(pool, authority, timeout)
                .await
                .map_err(|_| UnifiedSdkRetentionError::Unknown)?;
            super::retention_schema::verify(pool, authority, timeout)
                .await
                .map_err(|_| UnifiedSdkRetentionError::Unknown)
        })
        .await
        .map_err(|_| UnifiedSdkRetentionError::Unknown)??;
        Ok(Self {
            pool: pool.clone(),
            authority: authority.clone(),
            timeout,
        })
    }

    /// One bounded mutation. On UNKNOWN retain the same inputs and call only
    /// `reconcile`; absence does not prove the original transaction ended.
    pub async fn collect(
        &self,
        operation: AuthorizationId,
        app: &str,
        limit: u32,
    ) -> Result<UnifiedSdkRetentionReceipt, UnifiedSdkRetentionError> {
        validate(operation, app, limit)?;
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            self.collect_inner(operation, app, limit).await?;
            self.reconcile_inner(operation, app, limit).await
        })
        .await
        .unwrap_or(Err(UnifiedSdkRetentionError::Unknown));
        let outcome = match &result {
            Ok(_) => "verified",
            Err(UnifiedSdkRetentionError::Capacity) => "capacity",
            Err(UnifiedSdkRetentionError::Conflict) => "conflict",
            Err(UnifiedSdkRetentionError::Invalid) => "invalid",
            Err(UnifiedSdkRetentionError::Unknown) => "unknown",
        };
        metrics::histogram!("astral_unified_sdk_replay_retention_seconds", "operation" => "collect").record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_replay_retention_total", "outcome" => outcome)
            .increment(1);
        if let Ok(receipt) = &result {
            metrics::counter!("astral_unified_sdk_replay_retention_deleted_total")
                .increment(u64::from(receipt.deleted_count));
        } else {
            tracing::warn!(operation_id = %operation, outcome, "SDK replay retention did not finish with a verified receipt");
        }
        result
    }

    /// Read only; it never deletes or retries. A missing row is UNKNOWN.
    pub async fn reconcile(
        &self,
        operation: AuthorizationId,
        app: &str,
        limit: u32,
    ) -> Result<UnifiedSdkRetentionReceipt, UnifiedSdkRetentionError> {
        validate(operation, app, limit)?;
        tokio::time::timeout(self.timeout, self.reconcile_inner(operation, app, limit))
            .await
            .unwrap_or(Err(UnifiedSdkRetentionError::Unknown))
    }

    async fn collect_inner(
        &self,
        operation: AuthorizationId,
        app: &str,
        limit: u32,
    ) -> Result<(), UnifiedSdkRetentionError> {
        use UnifiedSdkRetentionError as E;
        let mut conn = self.pool.acquire().await.map_err(|_| E::Unknown)?;
        conn.close_on_drop();
        let mut tx = conn.begin().await.map_err(|_| E::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| E::Unknown)?;
        let previous: Option<i64>=sqlx::query_scalar("SELECT last_database_time FROM unified_auth_sdk_replay_clock WHERE app_id=? FOR UPDATE")
            .bind(app.as_bytes()).fetch_optional(&mut *tx).await.map_err(|_| E::Unknown)?;
        let previous = previous.ok_or(E::Unknown)?;
        let cutoff = database_time(&mut tx).await.map_err(|_| E::Unknown)?;
        if previous <= 0 || cutoff < previous {
            return Err(E::Unknown);
        }
        let count = lock_budget(&mut tx, app).await.map_err(|_| E::Unknown)?;
        // Cleanup is less frequent than admission, so verify the complete
        // bounded count here before deleting anything. The shared clock lock
        // excludes all conforming writers while this locking read runs.
        let mut rows = sqlx::query_scalar::<_, Vec<u8>>("SELECT nonce_digest FROM unified_auth_sdk_replay_claim WHERE app_id=? LIMIT ? FOR UPDATE")
            .bind(app.as_bytes()).bind(u64::from(MAX_CLAIMS_PER_APP) + 1).fetch(&mut *tx);
        let mut observed = 0_u32;
        while rows.try_next().await.map_err(|_| E::Unknown)?.is_some() {
            observed += 1;
            if observed > MAX_CLAIMS_PER_APP {
                return Err(E::Unknown);
            }
        }
        drop(rows);
        if observed != count {
            return Err(E::Unknown);
        }
        let existing: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT operation_id FROM unified_auth_sdk_replay_gc WHERE operation_id=? FOR UPDATE",
        )
        .bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| E::Unknown)?;
        if existing.is_some() {
            tx.rollback().await.map_err(|_| E::Unknown)?;
            return Err(E::Conflict);
        }
        let full: Option<Vec<u8>>=sqlx::query_scalar("SELECT operation_id FROM unified_auth_sdk_replay_gc WHERE app_id=? ORDER BY committed_at,operation_id LIMIT 1 OFFSET ? FOR UPDATE")
            .bind(app.as_bytes()).bind(MAX_AUDITS - 1).fetch_optional(&mut *tx).await.map_err(|_| E::Unknown)?;
        if full.is_some() {
            tx.rollback().await.map_err(|_| E::Unknown)?;
            return Err(E::Capacity);
        }
        let rows=sqlx::query("SELECT nonce_digest,claim_token,retain_until FROM unified_auth_sdk_replay_claim WHERE app_id=? AND retain_until<=? ORDER BY retain_until,nonce_digest LIMIT ? FOR UPDATE")
            .bind(app.as_bytes()).bind(cutoff).bind(limit).fetch_all(&mut *tx).await.map_err(|_| E::Unknown)?;
        if rows.len() > limit as usize || rows.len() > count as usize {
            return Err(E::Unknown);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-sdk/replay-gc/1\0");
        hash.update(operation.as_bytes());
        hash.update((app.len() as u64).to_be_bytes());
        hash.update(app.as_bytes());
        hash.update(cutoff.to_be_bytes());
        for row in &rows {
            let nonce: Vec<u8> = row.try_get("nonce_digest").map_err(|_| E::Unknown)?;
            let token: Vec<u8> = row.try_get("claim_token").map_err(|_| E::Unknown)?;
            let retain: i64 = row.try_get("retain_until").map_err(|_| E::Unknown)?;
            if nonce.len() != 32
                || nonce.iter().all(|v| *v == 0)
                || token.len() != 16
                || token.iter().all(|v| *v == 0)
                || retain <= 0
                || retain > cutoff
            {
                return Err(E::Unknown);
            }
            hash.update(&nonce);
            hash.update(&token);
            hash.update(retain.to_be_bytes());
            let deleted=sqlx::query("DELETE FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=? AND claim_token=? AND retain_until=? AND retain_until<=?")
                .bind(app.as_bytes()).bind(&nonce).bind(&token).bind(retain).bind(cutoff)
                .execute(&mut *tx).await.map_err(|_| E::Unknown)?;
            if deleted.rows_affected() != 1 {
                return Err(E::Unknown);
            }
        }
        let deleted = u32::try_from(rows.len()).map_err(|_| E::Unknown)?;
        let changed=sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=claim_count-? WHERE app_id=? AND claim_count=? AND claim_count>=?")
            .bind(deleted).bind(app.as_bytes()).bind(count).bind(deleted).execute(&mut *tx).await.map_err(|_| E::Unknown)?;
        // MySQL may report zero changed rows when the batch is empty.
        if deleted > 0 && changed.rows_affected() != 1 {
            return Err(E::Unknown);
        }
        let committed = database_time(&mut tx).await.map_err(|_| E::Unknown)?;
        if committed < cutoff || committed < previous {
            return Err(E::Unknown);
        }
        let digest: [u8; 32] = hash.finalize().into();
        if digest == [0; 32] {
            return Err(E::Unknown);
        }
        sqlx::query("INSERT INTO unified_auth_sdk_replay_gc (operation_id,app_id,batch_limit,cutoff,deleted_count,deleted_sha256,committed_at) VALUES (?,?,?,?,?,?,?)")
            .bind(operation.as_bytes().as_slice()).bind(app.as_bytes()).bind(limit).bind(cutoff).bind(deleted).bind(digest.as_slice()).bind(committed)
            .execute(&mut *tx).await.map_err(|_| E::Unknown)?;
        let clock=sqlx::query("UPDATE unified_auth_sdk_replay_clock SET last_database_time=? WHERE app_id=? AND last_database_time=?")
            .bind(committed).bind(app.as_bytes()).bind(previous).execute(&mut *tx).await.map_err(|_| E::Unknown)?;
        if committed != previous && clock.rows_affected() != 1 {
            return Err(E::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| E::Unknown)?;
        tx.commit().await.map_err(|_| E::Unknown)
    }

    async fn reconcile_inner(
        &self,
        operation: AuthorizationId,
        app: &str,
        limit: u32,
    ) -> Result<UnifiedSdkRetentionReceipt, UnifiedSdkRetentionError> {
        use UnifiedSdkRetentionError as E;
        let mut conn = self.pool.acquire().await.map_err(|_| E::Unknown)?;
        conn.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *conn)
            .await
            .map_err(|_| E::Unknown)?;
        let mut tx = conn
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| E::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| E::Unknown)?;
        let now = database_time(&mut tx).await.map_err(|_| E::Unknown)?;
        let row=sqlx::query("SELECT g.app_id,g.batch_limit,g.cutoff,g.deleted_count,g.deleted_sha256,g.committed_at,c.last_database_time FROM unified_auth_sdk_replay_gc g JOIN unified_auth_sdk_replay_clock c ON c.app_id=g.app_id WHERE g.operation_id=?")
            .bind(operation.as_bytes().as_slice()).fetch_optional(&mut *tx).await.map_err(|_| E::Unknown)?.ok_or(E::Unknown)?;
        let stored_app: Vec<u8> = row.try_get("app_id").map_err(|_| E::Unknown)?;
        let stored_limit: u32 = row.try_get("batch_limit").map_err(|_| E::Unknown)?;
        if stored_app != app.as_bytes() || stored_limit != limit {
            return Err(E::Conflict);
        }
        let cutoff: i64 = row.try_get("cutoff").map_err(|_| E::Unknown)?;
        let committed: i64 = row.try_get("committed_at").map_err(|_| E::Unknown)?;
        let clock: i64 = row.try_get("last_database_time").map_err(|_| E::Unknown)?;
        let count: u32 = row.try_get("deleted_count").map_err(|_| E::Unknown)?;
        let digest: [u8; 32] = row
            .try_get::<Vec<u8>, _>("deleted_sha256")
            .map_err(|_| E::Unknown)?
            .try_into()
            .map_err(|_| E::Unknown)?;
        if cutoff <= 0
            || committed < cutoff
            || clock < committed
            || now < clock
            || count > limit
            || digest == [0; 32]
        {
            return Err(E::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| E::Unknown)?;
        tx.rollback().await.map_err(|_| E::Unknown)?;
        Ok(UnifiedSdkRetentionReceipt {
            operation_id: operation,
            app_id: app.to_owned(),
            deleted_count: count,
            cutoff,
            committed_at: committed,
            deleted_sha256: digest,
        })
    }
}

fn validate(
    operation: AuthorizationId,
    app: &str,
    limit: u32,
) -> Result<(), UnifiedSdkRetentionError> {
    if operation.as_bytes() == &[0; 16]
        || app.len() > 64
        || astral_sdk_contracts::identifier(app).is_err()
        || !(1..=MAX_BATCH).contains(&limit)
    {
        return Err(UnifiedSdkRetentionError::Invalid);
    }
    Ok(())
}
