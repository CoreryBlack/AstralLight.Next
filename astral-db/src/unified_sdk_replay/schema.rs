//! Startup verification of the SDK replay business schema shape.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::{unified_schema_check::normalize_check, UnifiedDatabaseAuthority};

const TABLES: [&str; 2] = [
    "unified_auth_sdk_replay_clock",
    "unified_auth_sdk_replay_claim",
];

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedSdkReplaySchemaError {
    #[error("invalid replay schema check budget")]
    Invalid,
    #[error("replay business schema differs")]
    Mismatch,
    #[error("replay schema state is unknown")]
    Unknown,
}

/// A successful check is necessary for startup, but does not prove the writer
/// is fenced, the DB clock is reliable, or all claim writers are covered.
/// Trigger metadata is privilege-filtered by MySQL. An empty result from a
/// restricted runtime user is not proof that the table has no triggers;
/// deployment requires independent, fully visible metadata/DDL evidence.
pub async fn verify_unified_sdk_replay_schema(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), UnifiedSdkReplaySchemaError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(UnifiedSdkReplaySchemaError::Invalid);
    }
    tokio::time::timeout(timeout, verify_inner(pool, authority))
        .await
        .map_err(|_| UnifiedSdkReplaySchemaError::Unknown)?
}

async fn verify_inner(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), UnifiedSdkReplaySchemaError> {
    use UnifiedSdkReplaySchemaError as Error;
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    columns(&mut tx).await?;
    indexes(&mut tx).await?;
    checks(&mut tx).await?;
    let triggers: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ('unified_auth_sdk_replay_clock','unified_auth_sdk_replay_claim')")
        .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
    let foreign_keys: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sdk_replay_clock','unified_auth_sdk_replay_claim') AND REFERENCED_TABLE_NAME IS NOT NULL")
        .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
    if triggers != 0 || foreign_keys != 0 {
        return Err(Error::Mismatch);
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)
}

async fn columns(tx: &mut Transaction<'_, MySql>) -> Result<(), UnifiedSdkReplaySchemaError> {
    use UnifiedSdkReplaySchemaError as Error;
    let tables = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS name,CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ('unified_auth_sdk_replay_clock','unified_auth_sdk_replay_claim')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut found = BTreeSet::new();
    for row in tables {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let engine: Option<String> = row.try_get("engine").map_err(|_| Error::Unknown)?;
        if engine.as_deref() != Some("InnoDB") || !found.insert(name) {
            return Err(Error::Mismatch);
        }
    }
    if found != TABLES.into_iter().map(str::to_owned).collect() {
        return Err(Error::Mismatch);
    }
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS collation_name,CAST(EXTRA AS CHAR) AS extra FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sdk_replay_clock','unified_auth_sdk_replay_claim')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeSet::new();
    for row in rows {
        let table: String = row.try_get("tbl").map_err(|_| Error::Unknown)?;
        let column: String = row.try_get("col").map_err(|_| Error::Unknown)?;
        let typ: String = row.try_get("typ").map_err(|_| Error::Unknown)?;
        let nullable: String = row.try_get("nullable").map_err(|_| Error::Unknown)?;
        let collation: Option<String> =
            row.try_get("collation_name").map_err(|_| Error::Unknown)?;
        let extra: String = row.try_get("extra").map_err(|_| Error::Unknown)?;
        if !extra.is_empty()
            || !actual.insert(format!(
                "{table}|{column}|{typ}|{nullable}|{}",
                collation.unwrap_or_default()
            ))
        {
            return Err(Error::Mismatch);
        }
    }
    let expected: BTreeSet<_> = [
        "unified_auth_sdk_replay_clock|app_id|varbinary(64)|NO|",
        "unified_auth_sdk_replay_clock|last_database_time|bigint|NO|",
        "unified_auth_sdk_replay_claim|app_id|varbinary(64)|NO|",
        "unified_auth_sdk_replay_claim|nonce_digest|binary(32)|NO|",
        "unified_auth_sdk_replay_claim|request_digest|binary(32)|NO|",
        "unified_auth_sdk_replay_claim|claim_token|binary(16)|NO|",
        "unified_auth_sdk_replay_claim|created_at|bigint|NO|",
        "unified_auth_sdk_replay_claim|request_valid_until|bigint|NO|",
        "unified_auth_sdk_replay_claim|retain_until|bigint|NO|",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn indexes(tx: &mut Transaction<'_, MySql>) -> Result<(), UnifiedSdkReplaySchemaError> {
    use UnifiedSdkReplaySchemaError as Error;
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,CAST(NON_UNIQUE AS SIGNED) AS non_unique,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS idx_type,CAST(IS_VISIBLE AS CHAR) AS visible FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sdk_replay_clock','unified_auth_sdk_replay_claim')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeSet::new();
    for row in rows {
        let table: String = row.try_get("tbl").map_err(|_| Error::Unknown)?;
        let index: String = row.try_get("idx").map_err(|_| Error::Unknown)?;
        let unique: i64 = row.try_get("non_unique").map_err(|_| Error::Unknown)?;
        let sequence: u64 = row.try_get("SEQ_IN_INDEX").map_err(|_| Error::Unknown)?;
        let column: Option<String> = row.try_get("col").map_err(|_| Error::Unknown)?;
        let prefix: Option<u64> = row.try_get("SUB_PART").map_err(|_| Error::Unknown)?;
        let typ: String = row.try_get("idx_type").map_err(|_| Error::Unknown)?;
        let visible: String = row.try_get("visible").map_err(|_| Error::Unknown)?;
        if prefix.is_some() || typ != "BTREE" || visible != "YES" {
            return Err(Error::Mismatch);
        }
        let column = column.ok_or(Error::Mismatch)?;
        if !actual.insert(format!("{table}|{index}|{unique}|{sequence}|{column}")) {
            return Err(Error::Mismatch);
        }
    }
    let expected: BTreeSet<_> = [
        "unified_auth_sdk_replay_clock|PRIMARY|0|1|app_id",
        "unified_auth_sdk_replay_claim|PRIMARY|0|1|app_id",
        "unified_auth_sdk_replay_claim|PRIMARY|0|2|nonce_digest",
        "unified_auth_sdk_replay_claim|ix_unified_sdk_replay_retention|1|1|app_id",
        "unified_auth_sdk_replay_claim|ix_unified_sdk_replay_retention|1|2|retain_until",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn checks(tx: &mut Transaction<'_, MySql>) -> Result<(), UnifiedSdkReplaySchemaError> {
    use UnifiedSdkReplaySchemaError as Error;
    let rows = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(t.ENFORCED AS CHAR) AS enforced,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_sdk_replay_clock','unified_auth_sdk_replay_claim') AND t.CONSTRAINT_TYPE='CHECK'")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeMap::new();
    for row in rows {
        if row
            .try_get::<String, _>("enforced")
            .map_err(|_| Error::Unknown)?
            != "YES"
        {
            return Err(Error::Mismatch);
        }
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let clause: String = row.try_get("clause").map_err(|_| Error::Unknown)?;
        let normalized = normalize_check(&clause).ok_or(Error::Mismatch)?;
        if actual.insert(name, normalized).is_some() {
            return Err(Error::Mismatch);
        }
    }
    let expected = [
        ("ck_unified_sdk_replay_clock_app", "(length(app_id) between 1 and 64)"),
        ("ck_unified_sdk_replay_clock_time", "(last_database_time >= 0)"),
        ("ck_unified_sdk_replay_claim_app", "(length(app_id) between 1 and 64)"),
        ("ck_unified_sdk_replay_claim_nonce", "(nonce_digest <> 0x0000000000000000000000000000000000000000000000000000000000000000)"),
        ("ck_unified_sdk_replay_claim_request", "(request_digest <> 0x0000000000000000000000000000000000000000000000000000000000000000)"),
        ("ck_unified_sdk_replay_claim_token", "(claim_token <> 0x00000000000000000000000000000000)"),
        ("ck_unified_sdk_replay_claim_times", "((created_at > 0) and (request_valid_until > created_at) and (retain_until > request_valid_until))"),
    ].into_iter().map(|(name, clause)| (name.to_owned(), normalize_check(clause).expect("static clause"))).collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}
