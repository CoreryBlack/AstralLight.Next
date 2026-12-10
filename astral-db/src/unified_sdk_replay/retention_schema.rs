//! Strict shape check for the unvalidated SDK replay retention increment.
use super::UnifiedSdkReplaySchemaError as Error;
use crate::{unified_schema_check::normalize_check, UnifiedDatabaseAuthority};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySqlPool, Row};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const BASE: &[u8] =
    include_bytes!("../../unified-migrations/20261207000001_unified_authorization.sql");
const REPLAY: &[u8] =
    include_bytes!("../../unified-migrations/20261209000005_unified_sdk_replay.sql");
const RETENTION: &[u8] =
    include_bytes!("../../unified-migrations/20261209000012_unified_sdk_replay_retention.sql");
const TABLES: &str = "'unified_auth_sdk_replay_retention_run','unified_auth_sdk_replay_budget','unified_auth_sdk_replay_gc'";

pub(super) async fn verify(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), Error> {
    tokio::time::timeout(timeout, verify_inner(pool, authority))
        .await
        .map_err(|_| Error::Unknown)?
}

async fn verify_inner(pool: &MySqlPool, authority: &UnifiedDatabaseAuthority) -> Result<(), Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let rows = sqlx::query("SELECT run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,replay_artifact_sha256,approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at FROM unified_auth_sdk_replay_retention_run LIMIT 2")
        .fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
    if rows.len() != 1 {
        return Err(Error::Mismatch);
    }
    let row = &rows[0];
    let run: Vec<u8> = row.try_get("run_id").map_err(|_| Error::Unknown)?;
    let server: Vec<u8> = row.try_get("server_uuid").map_err(|_| Error::Unknown)?;
    let database: Vec<u8> = row.try_get("database_name").map_err(|_| Error::Unknown)?;
    let state: Vec<u8> = row.try_get("run_state").map_err(|_| Error::Unknown)?;
    let started: i64 = row.try_get("started_at").map_err(|_| Error::Unknown)?;
    let finished: Option<i64> = row.try_get("finished_at").map_err(|_| Error::Unknown)?;
    if !(8..=64).contains(&run.len())
        || !(run[0].is_ascii_lowercase() || run[0].is_ascii_digit())
        || !run
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(b))
        || server != authority.server_id().to_string().as_bytes()
        || database != authority.database_name().as_bytes()
        || state != b"APPLIED"
        || started <= 0
        || finished.is_none_or(|v| v < started)
    {
        return Err(Error::Mismatch);
    }
    for (name, bytes) in [
        ("artifact_sha256", RETENTION),
        ("base_artifact_sha256", BASE),
        ("replay_artifact_sha256", REPLAY),
    ] {
        let value: Vec<u8> = row.try_get(name).map_err(|_| Error::Unknown)?;
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        if value != hash {
            return Err(Error::Mismatch);
        }
    }
    for name in ["approval_ref", "backup_ref", "recovery_ref"] {
        let value: Vec<u8> = row.try_get(name).map_err(|_| Error::Unknown)?;
        if !(8..=512).contains(&value.len()) {
            return Err(Error::Mismatch);
        }
    }
    let query = format!("SELECT CAST(TABLE_NAME AS CHAR) AS name,CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ({TABLES})");
    let mut tables = BTreeSet::new();
    for row in sqlx::query(&query)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?
    {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let engine: Option<String> = row.try_get("engine").map_err(|_| Error::Unknown)?;
        if engine.as_deref() != Some("InnoDB") || !tables.insert(name) {
            return Err(Error::Mismatch);
        }
    }
    if tables
        != [
            "unified_auth_sdk_replay_retention_run",
            "unified_auth_sdk_replay_budget",
            "unified_auth_sdk_replay_gc",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    {
        return Err(Error::Mismatch);
    }
    let query = format!("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS coll,CAST(EXTRA AS CHAR) AS extra,CAST(COLUMN_DEFAULT AS CHAR) AS def,CAST(GENERATION_EXPRESSION AS CHAR) AS expr FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES})");
    let mut cols = BTreeSet::new();
    for row in sqlx::query(&query)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?
    {
        let (table, col, typ, nullable): (String, String, String, String) = (
            row.try_get("tbl").map_err(|_| Error::Unknown)?,
            row.try_get("col").map_err(|_| Error::Unknown)?,
            row.try_get("typ").map_err(|_| Error::Unknown)?,
            row.try_get("nullable").map_err(|_| Error::Unknown)?,
        );
        let coll: Option<String> = row.try_get("coll").map_err(|_| Error::Unknown)?;
        let extra: String = row.try_get("extra").map_err(|_| Error::Unknown)?;
        let default: Option<String> = row.try_get("def").map_err(|_| Error::Unknown)?;
        let expr: Option<String> = row.try_get("expr").map_err(|_| Error::Unknown)?;
        if !extra.is_empty()
            || default.is_some()
            || expr.as_deref().is_some_and(|v| !v.is_empty())
            || !cols.insert(format!(
                "{table}|{col}|{typ}|{nullable}|{}",
                coll.unwrap_or_default()
            ))
        {
            return Err(Error::Mismatch);
        }
    }
    let mut expected = BTreeSet::new();
    for (table, specs) in [
        (
            "unified_auth_sdk_replay_retention_run",
            &[
                ("run_id", "varbinary(64)", "NO", ""),
                ("server_uuid", "varbinary(64)", "NO", ""),
                ("database_name", "varbinary(64)", "NO", ""),
                ("artifact_sha256", "binary(32)", "NO", ""),
                ("base_artifact_sha256", "binary(32)", "NO", ""),
                ("replay_artifact_sha256", "binary(32)", "NO", ""),
                ("approval_ref", "varbinary(512)", "NO", ""),
                ("backup_ref", "varbinary(512)", "NO", ""),
                ("recovery_ref", "varbinary(512)", "NO", ""),
                ("run_state", "varchar(16)", "NO", "ascii_bin"),
                ("started_at", "bigint", "NO", ""),
                ("finished_at", "bigint", "YES", ""),
            ][..],
        ),
        (
            "unified_auth_sdk_replay_budget",
            &[
                ("app_id", "varbinary(64)", "NO", ""),
                ("claim_count", "int unsigned", "NO", ""),
            ][..],
        ),
        (
            "unified_auth_sdk_replay_gc",
            &[
                ("operation_id", "binary(16)", "NO", ""),
                ("app_id", "varbinary(64)", "NO", ""),
                ("batch_limit", "int unsigned", "NO", ""),
                ("cutoff", "bigint", "NO", ""),
                ("deleted_count", "int unsigned", "NO", ""),
                ("deleted_sha256", "binary(32)", "NO", ""),
                ("committed_at", "bigint", "NO", ""),
            ][..],
        ),
    ] {
        for (col, typ, nullable, coll) in specs {
            expected.insert(format!("{table}|{col}|{typ}|{nullable}|{coll}"));
        }
    }
    if cols != expected {
        return Err(Error::Mismatch);
    }
    let query = format!("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,NON_UNIQUE AS non_unique,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS typ,CAST(IS_VISIBLE AS CHAR) AS visible FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES})");
    let mut indexes = BTreeSet::new();
    for row in sqlx::query(&query)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?
    {
        let table: String = row.try_get("tbl").map_err(|_| Error::Unknown)?;
        let index: String = row.try_get("idx").map_err(|_| Error::Unknown)?;
        let unique: i64 = row.try_get("non_unique").map_err(|_| Error::Unknown)?;
        let seq: u64 = row.try_get("SEQ_IN_INDEX").map_err(|_| Error::Unknown)?;
        let col: Option<String> = row.try_get("col").map_err(|_| Error::Unknown)?;
        let prefix: Option<u64> = row.try_get("SUB_PART").map_err(|_| Error::Unknown)?;
        let typ: String = row.try_get("typ").map_err(|_| Error::Unknown)?;
        let visible: String = row.try_get("visible").map_err(|_| Error::Unknown)?;
        if prefix.is_some()
            || typ != "BTREE"
            || visible != "YES"
            || !indexes.insert(format!(
                "{table}|{index}|{unique}|{seq}|{}",
                col.ok_or(Error::Mismatch)?
            ))
        {
            return Err(Error::Mismatch);
        }
    }
    let expected: BTreeSet<_> = [
        "unified_auth_sdk_replay_retention_run|PRIMARY|0|1|run_id",
        "unified_auth_sdk_replay_budget|PRIMARY|0|1|app_id",
        "unified_auth_sdk_replay_gc|PRIMARY|0|1|operation_id",
        "unified_auth_sdk_replay_gc|ix_sdk_replay_gc_app|1|1|app_id",
        "unified_auth_sdk_replay_gc|ix_sdk_replay_gc_app|1|2|committed_at",
        "unified_auth_sdk_replay_gc|ix_sdk_replay_gc_app|1|3|operation_id",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if indexes != expected {
        return Err(Error::Mismatch);
    }
    let query = format!("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(t.ENFORCED AS CHAR) AS enforced,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ({TABLES}) AND t.CONSTRAINT_TYPE='CHECK'");
    let mut checks = BTreeMap::new();
    for row in sqlx::query(&query)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?
    {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let enforced: String = row.try_get("enforced").map_err(|_| Error::Unknown)?;
        let clause: String = row.try_get("clause").map_err(|_| Error::Unknown)?;
        if enforced != "YES"
            || checks
                .insert(name, normalize_check(&clause).ok_or(Error::Mismatch)?)
                .is_some()
        {
            return Err(Error::Mismatch);
        }
    }
    let mut expected = BTreeMap::new();
    for (name,clause) in [
        ("ck_sdk_retention_run_state","(((run_state='STARTED') AND (finished_at IS NULL)) OR ((run_state='APPLIED') AND (finished_at IS NOT NULL)))"),
        ("ck_sdk_replay_budget","((OCTET_LENGTH(app_id) BETWEEN 1 AND 64) AND (claim_count<=8192))"),
        ("ck_sdk_replay_gc_ids","((operation_id<>0x00000000000000000000000000000000) AND (OCTET_LENGTH(app_id) BETWEEN 1 AND 64) AND (deleted_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000))"),
        ("ck_sdk_replay_gc_times","((cutoff>0) AND (committed_at>=cutoff))"),
        ("ck_sdk_replay_gc_count","((batch_limit BETWEEN 1 AND 256) AND (deleted_count<=batch_limit))"),
    ] { expected.insert(name.to_owned(),normalize_check(clause).ok_or(Error::Mismatch)?); }
    if checks != expected {
        return Err(Error::Mismatch);
    }
    let trigger_query=format!("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ({TABLES})");
    let fk_query=format!("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES}) AND REFERENCED_TABLE_NAME IS NOT NULL");
    for query in [&trigger_query, &fk_query] {
        let count: i64 = sqlx::query_scalar(query)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if count != 0 {
            return Err(Error::Mismatch);
        }
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)
}
