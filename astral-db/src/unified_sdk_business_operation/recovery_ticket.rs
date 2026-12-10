//! Durable bounded SDK recovery tickets. No business mutation occurs here.

use std::{fmt, time::Instant};

use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, Row, Transaction};

use super::{
    UnifiedSdkBusinessOperationError as Error, UnifiedSdkBusinessOperationStore,
    UnifiedSdkOriginalBusinessOperation,
};
use crate::unified_authority::database_time;

const MAX_TICKET_BYTES: usize = 4096;
const MAX_TICKETS_PER_APP: u32 = 8192;

async fn actual_ticket_count(tx: &mut Transaction<'_, MySql>, app_id: &str) -> Result<u32, Error> {
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM (SELECT 1 FROM unified_auth_sdk_recovery_ticket WHERE app_id=? LIMIT 8193) AS bounded_tickets")
        .bind(app_id.as_bytes()).fetch_one(&mut **tx).await.map_err(|_| Error::Unknown)?;
    u32::try_from(count).map_err(|_| Error::Unknown)
}

/// Retain this exact intent after any attempted or uncertain write. It does
/// not validate the signature or grant authorization; the owner must do so.
pub struct UnifiedSdkRecoveryTicketIntent {
    original: UnifiedSdkOriginalBusinessOperation,
    bytes: Vec<u8>,
    digest: [u8; 32],
    attempted: bool,
}

impl fmt::Debug for UnifiedSdkRecoveryTicketIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedSdkRecoveryTicketIntent")
            .finish_non_exhaustive()
    }
}

impl UnifiedSdkRecoveryTicketIntent {
    pub fn new(
        original: UnifiedSdkOriginalBusinessOperation,
        bytes: Vec<u8>,
    ) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_TICKET_BYTES {
            return Err(Error::Invalid);
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest == [0; 32] {
            return Err(Error::Invalid);
        }
        Ok(Self {
            original,
            bytes,
            digest,
            attempted: false,
        })
    }
}

/// A verified row observation, not business authorization or a commit receipt.
pub struct UnifiedSdkRecoveryTicketReceipt {
    app_id: String,
    operation_id: String,
    digest: [u8; 32],
    writer_fingerprint: [u8; 32],
}

impl UnifiedSdkBusinessOperationStore<'_> {
    /// Retrieve untrusted ticket bytes for internal recovery. Callers MUST
    /// verify the deployment signature and bind an authenticated current
    /// original actor before disclosing an outcome or exposing this operation.
    pub async fn load_recovery_ticket(
        &self,
        app_id: &str,
        operation_id: &str,
    ) -> Result<Vec<u8>, Error> {
        let valid = |value: &str| {
            !value.is_empty() && value.len() <= 64 && !value.chars().any(char::is_control)
        };
        if !valid(app_id) || !valid(operation_id) {
            return Err(Error::Invalid);
        }
        tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection).await.map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                .await.map_err(|_| Error::Unknown)?;
            self.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
            let before = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
            let count: Option<u32> = sqlx::query_scalar("SELECT ticket_count FROM unified_auth_sdk_recovery_budget WHERE app_id=?")
                .bind(app_id.as_bytes()).fetch_optional(&mut *tx).await.map_err(|_| Error::Unknown)?;
            if count.is_none_or(|value| value==0 || value>MAX_TICKETS_PER_APP) { return Err(Error::Unknown); }
            if Some(actual_ticket_count(&mut tx, app_id).await?) != count { return Err(Error::Unknown); }
            let row = sqlx::query("SELECT ticket_bytes,ticket_digest,created_at FROM unified_auth_sdk_recovery_ticket WHERE app_id=? AND operation_id=?")
                .bind(app_id.as_bytes()).bind(operation_id.as_bytes()).fetch_optional(&mut *tx)
                .await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
            let bytes: Vec<u8> = row.try_get("ticket_bytes").map_err(|_| Error::Unknown)?;
            let digest: Vec<u8> = row.try_get("ticket_digest").map_err(|_| Error::Unknown)?;
            let created: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
            let actual: [u8;32] = Sha256::digest(&bytes).into();
            if bytes.is_empty() || bytes.len()>MAX_TICKET_BYTES || digest != actual
                || created<=0 || created>before { return Err(Error::Unknown); }
            let after = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
            if after < before { return Err(Error::Unknown); }
            self.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            Ok(bytes)
        }).await.unwrap_or(Err(Error::Unknown))
    }

    /// Attempt one insert and independently observe the same row. Never call
    /// again after dispatch; UNKNOWN permits only `reconcile_recovery_ticket`.
    pub async fn persist_recovery_ticket(
        &self,
        intent: &mut UnifiedSdkRecoveryTicketIntent,
    ) -> Result<UnifiedSdkRecoveryTicketReceipt, Error> {
        if intent.attempted {
            return Err(Error::Duplicate);
        }
        intent.attempted = true;
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let staged = async {
                self.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
                let before = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
                sqlx::query("INSERT INTO unified_auth_sdk_recovery_budget (app_id,ticket_count) VALUES (?,0) ON DUPLICATE KEY UPDATE app_id=VALUES(app_id)")
                    .bind(intent.original.app_id().as_bytes()).execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
                let count: u32 = sqlx::query_scalar("SELECT ticket_count FROM unified_auth_sdk_recovery_budget WHERE app_id=? FOR UPDATE")
                    .bind(intent.original.app_id().as_bytes()).fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
                if count > MAX_TICKETS_PER_APP { return Err(Error::Unknown); }
                if count == MAX_TICKETS_PER_APP { return Err(Error::Capacity); }
                if actual_ticket_count(&mut tx, intent.original.app_id()).await? != count {
                    return Err(Error::Unknown);
                }
                let inserted = sqlx::query("INSERT INTO unified_auth_sdk_recovery_ticket (app_id,operation_id,ticket_bytes,ticket_digest,created_at) VALUES (?,?,?,?,?)")
                    .bind(intent.original.app_id().as_bytes()).bind(intent.original.operation_id().as_bytes())
                    .bind(&intent.bytes).bind(intent.digest.as_slice()).bind(before).execute(&mut *tx).await;
                match inserted {
                    Ok(result) if result.rows_affected()==1 => (),
                    Err(sqlx::Error::Database(error)) if error.is_unique_violation() => return Err(Error::Duplicate),
                    _ => return Err(Error::Unknown),
                }
                let updated = sqlx::query("UPDATE unified_auth_sdk_recovery_budget SET ticket_count=ticket_count+1 WHERE app_id=? AND ticket_count=?")
                    .bind(intent.original.app_id().as_bytes()).bind(count).execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
                if updated.rows_affected()!=1 { return Err(Error::Unknown); }
                let after = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
                if after < before { return Err(Error::Unknown); }
                self.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)
            }.await;
            if let Err(error) = staged { tx.rollback().await.map_err(|_| Error::Unknown)?; return Err(error); }
            tx.commit().await.map_err(|_| Error::Unknown)?;
            drop(connection);
            self.reconcile_recovery_ticket(intent).await
        }).await.unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_sdk_recovery_ticket_persist_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_recovery_ticket_persist_total", "outcome" => match &result {
            Ok(_) => "verified", Err(Error::Capacity) => "capacity", Err(Error::Duplicate) => "duplicate",
            Err(Error::Invalid) => "invalid", Err(Error::Conflict) => "conflict", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }

    /// Read only the exact original bytes after an attempt. Missing, timeout or
    /// an indeterminate writer never means it is safe to retry the insertion.
    pub async fn reconcile_recovery_ticket(
        &self,
        intent: &UnifiedSdkRecoveryTicketIntent,
    ) -> Result<UnifiedSdkRecoveryTicketReceipt, Error> {
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection
                .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                .await
                .map_err(|_| Error::Unknown)?;
            self.check_recovery_row(&mut tx, intent, false).await?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            Ok(UnifiedSdkRecoveryTicketReceipt {
                app_id: intent.original.app_id().to_owned(),
                operation_id: intent.original.operation_id().to_owned(),
                digest: intent.digest,
                writer_fingerprint: self.authority.fingerprint(),
            })
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_sdk_recovery_ticket_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_recovery_ticket_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unavailable" }).increment(1);
        result
    }

    /// Extend the business transaction through shared locks on the original
    /// budget and ticket rows. Every failure requires rollback and disposal.
    pub async fn lock_recovery_ticket_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        intent: &UnifiedSdkRecoveryTicketIntent,
        receipt: &UnifiedSdkRecoveryTicketReceipt,
    ) -> Result<(), Error> {
        if receipt.app_id != intent.original.app_id()
            || receipt.operation_id != intent.original.operation_id()
            || receipt.digest != intent.digest
            || receipt.writer_fingerprint != self.authority.fingerprint()
        {
            return Err(Error::Invalid);
        }
        tokio::time::timeout(self.timeout, self.check_recovery_row(tx, intent, true))
            .await
            .unwrap_or(Err(Error::Unknown))
    }

    async fn check_recovery_row(
        &self,
        tx: &mut Transaction<'_, MySql>,
        intent: &UnifiedSdkRecoveryTicketIntent,
        locking: bool,
    ) -> Result<(), Error> {
        self.authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let before = database_time(tx).await.map_err(|_| Error::Unknown)?;
        let budget_sql = if locking {
            "SELECT ticket_count FROM unified_auth_sdk_recovery_budget WHERE app_id=? FOR SHARE"
        } else {
            "SELECT ticket_count FROM unified_auth_sdk_recovery_budget WHERE app_id=?"
        };
        let count: Option<u32> = sqlx::query_scalar(budget_sql)
            .bind(intent.original.app_id().as_bytes())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if count.is_none_or(|value| value == 0 || value > MAX_TICKETS_PER_APP) {
            return Err(Error::Unknown);
        }
        if Some(actual_ticket_count(tx, intent.original.app_id()).await?) != count {
            return Err(Error::Unknown);
        }
        let ticket_sql = if locking {
            "SELECT ticket_bytes,ticket_digest,created_at FROM unified_auth_sdk_recovery_ticket WHERE app_id=? AND operation_id=? FOR SHARE"
        } else {
            "SELECT ticket_bytes,ticket_digest,created_at FROM unified_auth_sdk_recovery_ticket WHERE app_id=? AND operation_id=?"
        };
        let row = sqlx::query(ticket_sql)
            .bind(intent.original.app_id().as_bytes())
            .bind(intent.original.operation_id().as_bytes())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Unknown)?;
        let bytes: Vec<u8> = row.try_get("ticket_bytes").map_err(|_| Error::Unknown)?;
        let digest: Vec<u8> = row.try_get("ticket_digest").map_err(|_| Error::Unknown)?;
        let created: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
        if bytes != intent.bytes || digest != intent.digest || created <= 0 || created > before {
            return Err(Error::Unknown);
        }
        let after = database_time(tx).await.map_err(|_| Error::Unknown)?;
        if after < before {
            return Err(Error::Unknown);
        }
        self.authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)
    }
}
