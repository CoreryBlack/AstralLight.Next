//! Strict, read-only shape and marker checks for the business ledger draft.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use sha2::{Digest, Sha256};
use sqlx::{Connection, MySqlPool, Row};

use super::UnifiedSdkBusinessOperationError as Error;
use crate::{unified_schema_check::normalize_check, UnifiedDatabaseAuthority};

const BASE: &[u8] =
    include_bytes!("../../unified-migrations/20261207000001_unified_authorization.sql");
const REPLAY: &[u8] =
    include_bytes!("../../unified-migrations/20261209000005_unified_sdk_replay.sql");
const BUSINESS: &[u8] =
    include_bytes!("../../unified-migrations/20261210000013_unified_sdk_business_operation.sql");
const TABLES: &str = "'unified_auth_sdk_business_run','unified_auth_sdk_business_operation','unified_auth_sdk_recovery_budget','unified_auth_sdk_recovery_ticket'";

pub(super) async fn verify(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), Error> {
    // Both checks share one deadline. The ledger depends on the exact replay
    // increment, not merely on a copied hash in its own marker.
    tokio::time::timeout(timeout, async {
        crate::unified_sdk_replay::verify_unified_sdk_replay_schema(pool, authority, timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        verify_inner(pool, authority).await
    })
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
    let base_hash: [u8; 32] = Sha256::digest(BASE).into();
    let replay_hash: [u8; 32] = Sha256::digest(REPLAY).into();
    let business_hash: [u8; 32] = Sha256::digest(BUSINESS).into();
    for (sql, expected) in [
        ("SELECT server_uuid,database_name,artifact_sha256,run_state FROM unified_auth_schema_run LIMIT 2", base_hash),
        ("SELECT server_uuid,database_name,artifact_sha256,run_state FROM unified_auth_sdk_replay_schema_run LIMIT 2", replay_hash),
        ("SELECT server_uuid,database_name,artifact_sha256,run_state FROM unified_auth_sdk_business_run LIMIT 2", business_hash),
    ] {
        let rows = sqlx::query(sql).fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if rows.len() != 1 { return Err(Error::Unknown); }
        let row = &rows[0];
        let server: Vec<u8> = row.try_get("server_uuid").map_err(|_| Error::Unknown)?;
        let database: Vec<u8> = row.try_get("database_name").map_err(|_| Error::Unknown)?;
        let hash: Vec<u8> = row.try_get("artifact_sha256").map_err(|_| Error::Unknown)?;
        let state: Vec<u8> = row.try_get("run_state").map_err(|_| Error::Unknown)?;
        if server != authority.server_id().to_string().as_bytes()
            || database != authority.database_name().as_bytes()
            || hash != expected || state != b"APPLIED" { return Err(Error::Unknown); }
    }
    let marker = sqlx::query("SELECT run_id,base_artifact_sha256,replay_artifact_sha256,approval_ref,backup_ref,recovery_ref,started_at,finished_at FROM unified_auth_sdk_business_run LIMIT 2")
        .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
    let run: Vec<u8> = marker.try_get("run_id").map_err(|_| Error::Unknown)?;
    let base: Vec<u8> = marker
        .try_get("base_artifact_sha256")
        .map_err(|_| Error::Unknown)?;
    let replay: Vec<u8> = marker
        .try_get("replay_artifact_sha256")
        .map_err(|_| Error::Unknown)?;
    let started: i64 = marker.try_get("started_at").map_err(|_| Error::Unknown)?;
    let finished: Option<i64> = marker.try_get("finished_at").map_err(|_| Error::Unknown)?;
    if !(8..=64).contains(&run.len())
        || !run
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        || !run
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(b))
        || base != base_hash
        || replay != replay_hash
        || started <= 0
        || finished.is_none_or(|end| end < started)
    {
        return Err(Error::Unknown);
    }
    for key in ["approval_ref", "backup_ref", "recovery_ref"] {
        let value: Vec<u8> = marker.try_get(key).map_err(|_| Error::Unknown)?;
        if !(8..=512).contains(&value.len()) {
            return Err(Error::Unknown);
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
            return Err(Error::Unknown);
        }
    }
    if tables
        != [
            "unified_auth_sdk_business_run",
            "unified_auth_sdk_business_operation",
            "unified_auth_sdk_recovery_budget",
            "unified_auth_sdk_recovery_ticket",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    {
        return Err(Error::Unknown);
    }
    let query = format!("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS coll,CAST(EXTRA AS CHAR) AS extra FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES})");
    let mut columns = BTreeSet::new();
    for row in sqlx::query(&query)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?
    {
        let table: String = row.try_get("tbl").map_err(|_| Error::Unknown)?;
        let column: String = row.try_get("col").map_err(|_| Error::Unknown)?;
        let typ: String = row.try_get("typ").map_err(|_| Error::Unknown)?;
        let nullable: String = row.try_get("nullable").map_err(|_| Error::Unknown)?;
        let coll: Option<String> = row.try_get("coll").map_err(|_| Error::Unknown)?;
        let extra: String = row.try_get("extra").map_err(|_| Error::Unknown)?;
        if !extra.is_empty()
            || !columns.insert(format!(
                "{table}|{column}|{typ}|{nullable}|{}",
                coll.unwrap_or_default()
            ))
        {
            return Err(Error::Unknown);
        }
    }
    let mut expected = BTreeSet::new();
    for (table, specs) in [
        (
            "unified_auth_sdk_business_run",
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
            "unified_auth_sdk_business_operation",
            &[
                ("app_id", "varbinary(64)", "NO", ""),
                ("operation_id", "varbinary(64)", "NO", ""),
                ("actor_user_id", "binary(16)", "NO", ""),
                ("actor_identity_card_id", "binary(16)", "NO", ""),
                ("actor_user_card_id", "binary(16)", "NO", ""),
                ("actor_tenant_id", "binary(16)", "NO", ""),
                ("operation_digest", "binary(32)", "NO", ""),
                ("request_digest", "binary(32)", "NO", ""),
                ("result_digest", "binary(32)", "NO", ""),
                ("recorded_at", "bigint", "NO", ""),
            ][..],
        ),
        (
            "unified_auth_sdk_recovery_budget",
            &[
                ("app_id", "varbinary(64)", "NO", ""),
                ("ticket_count", "int unsigned", "NO", ""),
            ][..],
        ),
        (
            "unified_auth_sdk_recovery_ticket",
            &[
                ("app_id", "varbinary(64)", "NO", ""),
                ("operation_id", "varbinary(64)", "NO", ""),
                ("ticket_bytes", "varbinary(4096)", "NO", ""),
                ("ticket_digest", "binary(32)", "NO", ""),
                ("created_at", "bigint", "NO", ""),
            ][..],
        ),
    ] {
        for (col, typ, nullable, coll) in specs {
            expected.insert(format!("{table}|{col}|{typ}|{nullable}|{coll}"));
        }
    }
    if columns != expected {
        return Err(Error::Unknown);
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
                col.ok_or(Error::Unknown)?
            ))
        {
            return Err(Error::Unknown);
        }
    }
    let expected: BTreeSet<_> = [
        "unified_auth_sdk_business_run|PRIMARY|0|1|run_id",
        "unified_auth_sdk_business_operation|PRIMARY|0|1|app_id",
        "unified_auth_sdk_business_operation|PRIMARY|0|2|operation_id",
        "unified_auth_sdk_recovery_budget|PRIMARY|0|1|app_id",
        "unified_auth_sdk_recovery_ticket|PRIMARY|0|1|app_id",
        "unified_auth_sdk_recovery_ticket|PRIMARY|0|2|operation_id",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if indexes != expected {
        return Err(Error::Unknown);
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
                .insert(name, normalize_check(&clause).ok_or(Error::Unknown)?)
                .is_some()
        {
            return Err(Error::Unknown);
        }
    }
    let mut expected = BTreeMap::new();
    for (name,clause) in [
        ("ck_sdk_business_run_state", "(((run_state='STARTED') AND (finished_at IS NULL)) OR ((run_state='APPLIED') AND (finished_at IS NOT NULL)))"),
        ("ck_sdk_business_identifiers", "((OCTET_LENGTH(app_id) BETWEEN 1 AND 64) AND (OCTET_LENGTH(operation_id) BETWEEN 1 AND 64))"),
        ("ck_sdk_business_actor", "((actor_user_id<>0x00000000000000000000000000000000) AND (actor_identity_card_id<>0x00000000000000000000000000000000) AND (actor_user_card_id<>0x00000000000000000000000000000000) AND (actor_tenant_id<>0x00000000000000000000000000000000))"),
        ("ck_sdk_business_digests", "((operation_digest<>0x0000000000000000000000000000000000000000000000000000000000000000) AND (request_digest<>0x0000000000000000000000000000000000000000000000000000000000000000) AND (result_digest<>0x0000000000000000000000000000000000000000000000000000000000000000))"),
        ("ck_sdk_business_time", "(recorded_at>0)"),
        ("ck_sdk_recovery_budget", "((OCTET_LENGTH(app_id) BETWEEN 1 AND 64) AND (ticket_count<=8192))"),
        ("ck_sdk_recovery_ids", "((OCTET_LENGTH(app_id) BETWEEN 1 AND 64) AND (OCTET_LENGTH(operation_id) BETWEEN 1 AND 64))"),
        ("ck_sdk_recovery_ticket", "((OCTET_LENGTH(ticket_bytes) BETWEEN 1 AND 4096) AND (ticket_digest<>0x0000000000000000000000000000000000000000000000000000000000000000) AND (created_at>0))"),
    ] { expected.insert(name.to_owned(), normalize_check(clause).ok_or(Error::Unknown)?); }
    if checks != expected {
        return Err(Error::Unknown);
    }
    let triggers = format!("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ({TABLES})");
    let foreign_keys = format!("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES}) AND REFERENCED_TABLE_NAME IS NOT NULL");
    for sql in [&triggers, &foreign_keys] {
        let count: i64 = sqlx::query_scalar(sql)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if count != 0 {
            return Err(Error::Unknown);
        }
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)
}
