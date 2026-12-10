//! Optional business-host claim storage. This stores no business data or token.
//! The operator must fence every competing writer and DDL, protect the tables,
//! and prove the selected MySQL writer and failover topology independently.

use std::time::{Duration, Instant};

use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

mod schema;

const MAX_CLAIMS: u32 = 8192;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SdkHostClaim {
    pub app_id: String,
    pub operation_id: String,
    pub operation_digest: [u8; 32],
    pub request_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SdkHostClaimError {
    #[error("invalid host claim configuration or identity")]
    Invalid,
    #[error("operation already has a claim; reconcile it")]
    Duplicate,
    #[error("operation key is bound to another claim")]
    Conflict,
    #[error("host claim capacity is exhausted")]
    Capacity,
    #[error("host claim state is unknown")]
    Unknown,
}

fn identifier(value: &str) -> bool {
    value.len() <= 64 && astral_sdk_contracts::identifier(value).is_ok()
}

impl SdkHostClaim {
    fn valid(&self, app: &str) -> bool {
        self.app_id == app
            && identifier(&self.app_id)
            && identifier(&self.operation_id)
            && self.operation_digest != [0; 32]
            && self.request_digest != [0; 32]
    }
}

/// One pinned app/DB. The constructor performs read-only preflight, never DDL.
pub struct SdkHostClaimStore {
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    app_id: String,
    timeout: Duration,
}

impl SdkHostClaimStore {
    pub async fn open(
        pool: MySqlPool,
        authority: UnifiedDatabaseAuthority,
        app_id: String,
        timeout: Duration,
    ) -> Result<Self, SdkHostClaimError> {
        if !identifier(&app_id) || timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(SdkHostClaimError::Invalid);
        }
        schema::verify(&pool, &authority, &app_id, timeout).await?;
        Ok(Self {
            pool,
            authority,
            app_id,
            timeout,
        })
    }

    /// One insertion attempt. Only an independently reread exact record can
    /// return Ok. A lost COMMIT or missing observation is Unknown, not retry.
    pub async fn claim_once(
        &self,
        claim: &SdkHostClaim,
    ) -> Result<SdkHostClaim, SdkHostClaimError> {
        use SdkHostClaimError as Error;
        if !claim.valid(&self.app_id) {
            return Err(Error::Invalid);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection).await.map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let staged = async {
                self.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
                let count = schema::check_control(&mut tx, &self.authority, &self.app_id, true).await?;
                if actual_count(&mut tx).await? != count { return Err(Error::Unknown); }
                if let Some(prior) = load_in_tx(&mut tx, &self.app_id, &claim.operation_id, true).await? {
                    return Err(if prior == *claim { Error::Duplicate } else { Error::Conflict });
                }
                if count >= MAX_CLAIMS { return Err(Error::Capacity); }
                let recorded_at = crate::unified_authority::database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
                let inserted = sqlx::query("INSERT INTO sdk_host_claim (operation_id,operation_digest,request_digest,recorded_at) VALUES (?,?,?,?)")
                    .bind(claim.operation_id.as_bytes()).bind(claim.operation_digest.as_slice())
                    .bind(claim.request_digest.as_slice()).bind(recorded_at).execute(&mut *tx).await;
                match inserted {
                    Ok(result) if result.rows_affected() == 1 => (),
                    Err(sqlx::Error::Database(error)) if error.is_unique_violation() => return Err(Error::Duplicate),
                    _ => return Err(Error::Unknown),
                }
                let update = sqlx::query("UPDATE sdk_host_claim_control SET claim_count=claim_count+1 WHERE singleton_id=1 AND claim_count=?")
                    .bind(count).execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
                if update.rows_affected() != 1 { return Err(Error::Unknown); }
                let after = crate::unified_authority::database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
                if after < recorded_at { return Err(Error::Unknown); }
                self.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
                Ok(())
            }.await;
            if let Err(error) = staged {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(error);
            }
            tx.commit().await.map_err(|_| Error::Unknown)?;
            drop(connection);
            let observed = self.load_inner(&claim.operation_id).await?;
            if observed != *claim { return Err(Error::Unknown); }
            Ok(observed)
        }).await.unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_sdk_host_claim_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_sdk_host_claim_total", "outcome" => match &result {
            Ok(_) => "verified", Err(Error::Duplicate) => "duplicate", Err(Error::Conflict) => "conflict",
            Err(Error::Capacity) => "capacity", Err(Error::Invalid) => "invalid", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }

    /// Read a retained identity after restart. Missing or unknown is never a
    /// replay permit; the host must separately authenticate its caller.
    pub async fn load(&self, operation_id: &str) -> Result<SdkHostClaim, SdkHostClaimError> {
        if !identifier(operation_id) {
            return Err(SdkHostClaimError::Invalid);
        }
        tokio::time::timeout(self.timeout, self.load_inner(operation_id))
            .await
            .unwrap_or(Err(SdkHostClaimError::Unknown))
    }

    async fn load_inner(&self, operation_id: &str) -> Result<SdkHostClaim, SdkHostClaimError> {
        use SdkHostClaimError as Error;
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
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let count = schema::check_control(&mut tx, &self.authority, &self.app_id, false).await?;
        if actual_count(&mut tx).await? != count {
            return Err(Error::Unknown);
        }
        let claim = load_in_tx(&mut tx, &self.app_id, operation_id, false)
            .await?
            .ok_or(Error::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(claim)
    }
}

async fn actual_count(tx: &mut Transaction<'_, MySql>) -> Result<u32, SdkHostClaimError> {
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM (SELECT 1 FROM sdk_host_claim LIMIT 8193) AS bounded_claims")
        .fetch_one(&mut **tx).await.map_err(|_| SdkHostClaimError::Unknown)?;
    u32::try_from(count)
        .ok()
        .filter(|v| *v <= MAX_CLAIMS)
        .ok_or(SdkHostClaimError::Unknown)
}

async fn load_in_tx(
    tx: &mut Transaction<'_, MySql>,
    app: &str,
    operation: &str,
    lock: bool,
) -> Result<Option<SdkHostClaim>, SdkHostClaimError> {
    let sql = if lock {
        "SELECT operation_digest,request_digest,recorded_at FROM sdk_host_claim WHERE operation_id=? FOR UPDATE"
    } else {
        "SELECT operation_digest,request_digest,recorded_at FROM sdk_host_claim WHERE operation_id=?"
    };
    let row = sqlx::query(sql)
        .bind(operation.as_bytes())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| SdkHostClaimError::Unknown)?;
    row.map(|row| {
        let recorded_at: i64 = row
            .try_get("recorded_at")
            .map_err(|_| SdkHostClaimError::Unknown)?;
        if recorded_at <= 0 {
            return Err(SdkHostClaimError::Unknown);
        }
        let operation_digest: Vec<u8> = row
            .try_get("operation_digest")
            .map_err(|_| SdkHostClaimError::Unknown)?;
        let request_digest: Vec<u8> = row
            .try_get("request_digest")
            .map_err(|_| SdkHostClaimError::Unknown)?;
        let claim = SdkHostClaim {
            app_id: app.to_owned(),
            operation_id: operation.to_owned(),
            operation_digest: operation_digest
                .try_into()
                .map_err(|_| SdkHostClaimError::Unknown)?,
            request_digest: request_digest
                .try_into()
                .map_err(|_| SdkHostClaimError::Unknown)?,
        };
        if !claim.valid(app) {
            return Err(SdkHostClaimError::Unknown);
        }
        Ok(claim)
    })
    .transpose()
}
