//! Startup verification of the isolated mapping migration and schema shape.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::{unified_schema_check::normalize_check, UnifiedDatabaseAuthority};

const BASE_SQL: &[u8] =
    include_bytes!("../../unified-migrations/20261207000001_unified_authorization.sql");
const MAPPING_SQL: &[u8] =
    include_bytes!("../../unified-migrations/20261209000006_unified_sdk_mapping.sql");
const HISTORY_SQL: &[u8] =
    include_bytes!("../../unified-migrations/20261209000007_unified_sdk_mapping_history.sql");
const TABLES: [&str; 7] = [
    "unified_auth_sdk_mapping_schema_run",
    "unified_auth_sdk_mapping_change",
    "unified_auth_sdk_mapping_application",
    "unified_auth_sdk_mapping_subject",
    "unified_auth_sdk_mapping_tenant",
    "unified_auth_sdk_mapping_history_run",
    "unified_auth_sdk_mapping_history",
];

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedSdkMappingSchemaError {
    #[error("invalid mapping schema check budget")]
    Invalid,
    #[error("mapping schema or migration marker differs")]
    Mismatch,
    #[error("mapping schema state is unknown")]
    Unknown,
}

/// A successful check is necessary for startup, but does not prove the writer
/// is fenced, the DB clock is reliable, or all mapping writers are covered.
/// MySQL filters trigger metadata by the caller's TRIGGER privilege; an empty
/// result under a restricted runtime account is not proof that none exist.
/// Deployment must independently attest complete metadata visibility and
/// enforce DDL/trigger ownership before treating this as a production gate.
pub async fn verify_unified_sdk_mapping_schema(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), UnifiedSdkMappingSchemaError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(UnifiedSdkMappingSchemaError::Invalid);
    }
    tokio::time::timeout(timeout, verify_inner(pool, authority))
        .await
        .map_err(|_| UnifiedSdkMappingSchemaError::Unknown)?
}

async fn verify_inner(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), UnifiedSdkMappingSchemaError> {
    use UnifiedSdkMappingSchemaError as Error;
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    markers(&mut tx, authority).await?;
    columns(&mut tx).await?;
    indexes(&mut tx).await?;
    checks(&mut tx).await?;
    let triggers: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ('unified_auth_sdk_mapping_schema_run','unified_auth_sdk_mapping_change','unified_auth_sdk_mapping_application','unified_auth_sdk_mapping_subject','unified_auth_sdk_mapping_tenant','unified_auth_sdk_mapping_history_run','unified_auth_sdk_mapping_history')")
        .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
    let foreign_keys: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sdk_mapping_schema_run','unified_auth_sdk_mapping_change','unified_auth_sdk_mapping_application','unified_auth_sdk_mapping_subject','unified_auth_sdk_mapping_tenant','unified_auth_sdk_mapping_history_run','unified_auth_sdk_mapping_history') AND REFERENCED_TABLE_NAME IS NOT NULL")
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

async fn markers(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), UnifiedSdkMappingSchemaError> {
    use UnifiedSdkMappingSchemaError as Error;
    let base = sqlx::query("SELECT server_uuid,database_name,artifact_sha256,run_state FROM unified_auth_schema_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mapping = sqlx::query("SELECT run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at FROM unified_auth_sdk_mapping_schema_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let history = sqlx::query("SELECT run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,mapping_artifact_sha256,approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at FROM unified_auth_sdk_mapping_history_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if base.len() != 1 || mapping.len() != 1 || history.len() != 1 {
        return Err(Error::Mismatch);
    }
    let base_hash: [u8; 32] = Sha256::digest(BASE_SQL).into();
    let mapping_hash: [u8; 32] = Sha256::digest(MAPPING_SQL).into();
    let history_hash: [u8; 32] = Sha256::digest(HISTORY_SQL).into();
    for (row, expected) in [
        (&base[0], base_hash),
        (&mapping[0], mapping_hash),
        (&history[0], history_hash),
    ] {
        let server: Vec<u8> = row.try_get("server_uuid").map_err(|_| Error::Unknown)?;
        let database: Vec<u8> = row.try_get("database_name").map_err(|_| Error::Unknown)?;
        let artifact: Vec<u8> = row.try_get("artifact_sha256").map_err(|_| Error::Unknown)?;
        let state: Vec<u8> = row.try_get("run_state").map_err(|_| Error::Unknown)?;
        if server != authority.server_id().to_string().as_bytes()
            || database != authority.database_name().as_bytes()
            || artifact != expected
            || state != b"APPLIED"
        {
            return Err(Error::Mismatch);
        }
    }
    for row in [&mapping[0], &history[0]] {
        let run: Vec<u8> = row.try_get("run_id").map_err(|_| Error::Unknown)?;
        let recorded_base: Vec<u8> = row
            .try_get("base_artifact_sha256")
            .map_err(|_| Error::Unknown)?;
        let started: i64 = row.try_get("started_at").map_err(|_| Error::Unknown)?;
        let finished: Option<i64> = row.try_get("finished_at").map_err(|_| Error::Unknown)?;
        if !(8..=64).contains(&run.len())
            || !(run[0].is_ascii_lowercase() || run[0].is_ascii_digit())
            || !run.iter().all(|value| {
                value.is_ascii_lowercase() || value.is_ascii_digit() || b"_-".contains(value)
            })
            || recorded_base != base_hash
            || started <= 0
            || finished.is_none_or(|time| time < started)
        {
            return Err(Error::Mismatch);
        }
        for name in ["approval_ref", "backup_ref", "recovery_ref"] {
            let value: Vec<u8> = row.try_get(name).map_err(|_| Error::Unknown)?;
            if !(8..=512).contains(&value.len()) {
                return Err(Error::Mismatch);
            }
        }
    }
    let recorded_mapping: Vec<u8> = history[0]
        .try_get("mapping_artifact_sha256")
        .map_err(|_| Error::Unknown)?;
    if recorded_mapping != mapping_hash {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn columns(tx: &mut Transaction<'_, MySql>) -> Result<(), UnifiedSdkMappingSchemaError> {
    use UnifiedSdkMappingSchemaError as Error;
    let tables = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS name,CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ('unified_auth_sdk_mapping_schema_run','unified_auth_sdk_mapping_change','unified_auth_sdk_mapping_application','unified_auth_sdk_mapping_subject','unified_auth_sdk_mapping_tenant','unified_auth_sdk_mapping_history_run','unified_auth_sdk_mapping_history')")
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
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS collation_name,CAST(EXTRA AS CHAR) AS extra FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sdk_mapping_schema_run','unified_auth_sdk_mapping_change','unified_auth_sdk_mapping_application','unified_auth_sdk_mapping_subject','unified_auth_sdk_mapping_tenant','unified_auth_sdk_mapping_history_run','unified_auth_sdk_mapping_history')")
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
        "unified_auth_sdk_mapping_schema_run|run_id|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_schema_run|server_uuid|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_schema_run|database_name|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_schema_run|artifact_sha256|binary(32)|NO|",
        "unified_auth_sdk_mapping_schema_run|base_artifact_sha256|binary(32)|NO|",
        "unified_auth_sdk_mapping_schema_run|approval_ref|varbinary(512)|NO|",
        "unified_auth_sdk_mapping_schema_run|backup_ref|varbinary(512)|NO|",
        "unified_auth_sdk_mapping_schema_run|recovery_ref|varbinary(512)|NO|",
        "unified_auth_sdk_mapping_schema_run|run_state|varchar(16)|NO|ascii_bin",
        "unified_auth_sdk_mapping_schema_run|started_at|bigint|NO|",
        "unified_auth_sdk_mapping_schema_run|finished_at|bigint|YES|",
        "unified_auth_sdk_mapping_change|operation_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_change|app_id|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_change|kind|varchar(16)|NO|ascii_bin",
        "unified_auth_sdk_mapping_change|record_bytes|varbinary(2048)|NO|",
        "unified_auth_sdk_mapping_change|record_digest|binary(32)|NO|",
        "unified_auth_sdk_mapping_change|actor_user_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_change|actor_identity_card_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_change|actor_user_card_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_change|actor_tenant_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_change|target_tenant_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_change|scope_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_change|database_fingerprint|binary(32)|NO|",
        "unified_auth_sdk_mapping_change|scope_digest|binary(32)|NO|",
        "unified_auth_sdk_mapping_change|request_digest|binary(32)|NO|",
        "unified_auth_sdk_mapping_change|decisions_digest|binary(32)|NO|",
        "unified_auth_sdk_mapping_change|issued_at|bigint|NO|",
        "unified_auth_sdk_mapping_change|valid_until|bigint|NO|",
        "unified_auth_sdk_mapping_change|recorded_at|bigint|NO|",
        "unified_auth_sdk_mapping_change|signature|binary(64)|NO|",
        "unified_auth_sdk_mapping_application|app_id|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_application|registration_digest|binary(32)|NO|",
        "unified_auth_sdk_mapping_application|generation|bigint unsigned|NO|",
        "unified_auth_sdk_mapping_application|mapping_state|varchar(16)|NO|ascii_bin",
        "unified_auth_sdk_mapping_application|valid_until|bigint|NO|",
        "unified_auth_sdk_mapping_application|operation_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_subject|app_id|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_subject|scope_tenant_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_subject|issuer|varbinary(256)|NO|",
        "unified_auth_sdk_mapping_subject|subject|varbinary(256)|NO|",
        "unified_auth_sdk_mapping_subject|user_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_subject|identity_card_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_subject|generation|bigint unsigned|NO|",
        "unified_auth_sdk_mapping_subject|mapping_state|varchar(16)|NO|ascii_bin",
        "unified_auth_sdk_mapping_subject|valid_until|bigint|NO|",
        "unified_auth_sdk_mapping_subject|operation_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_tenant|app_id|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_tenant|external_tenant_id|varbinary(256)|NO|",
        "unified_auth_sdk_mapping_tenant|tenant_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_tenant|generation|bigint unsigned|NO|",
        "unified_auth_sdk_mapping_tenant|mapping_state|varchar(16)|NO|ascii_bin",
        "unified_auth_sdk_mapping_tenant|valid_until|bigint|NO|",
        "unified_auth_sdk_mapping_tenant|operation_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_history_run|run_id|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_history_run|server_uuid|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_history_run|database_name|varbinary(64)|NO|",
        "unified_auth_sdk_mapping_history_run|artifact_sha256|binary(32)|NO|",
        "unified_auth_sdk_mapping_history_run|base_artifact_sha256|binary(32)|NO|",
        "unified_auth_sdk_mapping_history_run|mapping_artifact_sha256|binary(32)|NO|",
        "unified_auth_sdk_mapping_history_run|approval_ref|varbinary(512)|NO|",
        "unified_auth_sdk_mapping_history_run|backup_ref|varbinary(512)|NO|",
        "unified_auth_sdk_mapping_history_run|recovery_ref|varbinary(512)|NO|",
        "unified_auth_sdk_mapping_history_run|run_state|varchar(16)|NO|ascii_bin",
        "unified_auth_sdk_mapping_history_run|started_at|bigint|NO|",
        "unified_auth_sdk_mapping_history_run|finished_at|bigint|YES|",
        "unified_auth_sdk_mapping_history|key_digest|binary(32)|NO|",
        "unified_auth_sdk_mapping_history|generation|bigint unsigned|NO|",
        "unified_auth_sdk_mapping_history|operation_id|binary(16)|NO|",
        "unified_auth_sdk_mapping_history|record_digest|binary(32)|NO|",
        "unified_auth_sdk_mapping_history|scope_bytes|varbinary(1024)|NO|",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn indexes(tx: &mut Transaction<'_, MySql>) -> Result<(), UnifiedSdkMappingSchemaError> {
    use UnifiedSdkMappingSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,CAST(NON_UNIQUE AS SIGNED) AS non_unique,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS idx_type,CAST(IS_VISIBLE AS CHAR) AS visible FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sdk_mapping_schema_run','unified_auth_sdk_mapping_change','unified_auth_sdk_mapping_application','unified_auth_sdk_mapping_subject','unified_auth_sdk_mapping_tenant','unified_auth_sdk_mapping_history_run','unified_auth_sdk_mapping_history')")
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
        "unified_auth_sdk_mapping_schema_run|PRIMARY|0|1|run_id",
        "unified_auth_sdk_mapping_change|PRIMARY|0|1|operation_id",
        "unified_auth_sdk_mapping_change|ix_unified_sdk_mapping_change_app|1|1|app_id",
        "unified_auth_sdk_mapping_change|ix_unified_sdk_mapping_change_app|1|2|recorded_at",
        "unified_auth_sdk_mapping_application|PRIMARY|0|1|app_id",
        "unified_auth_sdk_mapping_subject|PRIMARY|0|1|app_id",
        "unified_auth_sdk_mapping_subject|PRIMARY|0|2|scope_tenant_id",
        "unified_auth_sdk_mapping_subject|PRIMARY|0|3|issuer",
        "unified_auth_sdk_mapping_subject|PRIMARY|0|4|subject",
        "unified_auth_sdk_mapping_subject|ix_unified_sdk_mapping_subject_user|1|1|user_id",
        "unified_auth_sdk_mapping_subject|ix_unified_sdk_mapping_subject_user|1|2|scope_tenant_id",
        "unified_auth_sdk_mapping_tenant|PRIMARY|0|1|app_id",
        "unified_auth_sdk_mapping_tenant|PRIMARY|0|2|external_tenant_id",
        "unified_auth_sdk_mapping_tenant|ix_unified_sdk_mapping_tenant_target|1|1|tenant_id",
        "unified_auth_sdk_mapping_history_run|PRIMARY|0|1|run_id",
        "unified_auth_sdk_mapping_history|PRIMARY|0|1|key_digest",
        "unified_auth_sdk_mapping_history|PRIMARY|0|2|generation",
        "unified_auth_sdk_mapping_history|ux_unified_sdk_history_operation|0|1|operation_id",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn checks(tx: &mut Transaction<'_, MySql>) -> Result<(), UnifiedSdkMappingSchemaError> {
    use UnifiedSdkMappingSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(t.ENFORCED AS CHAR) AS enforced,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_sdk_mapping_schema_run','unified_auth_sdk_mapping_change','unified_auth_sdk_mapping_application','unified_auth_sdk_mapping_subject','unified_auth_sdk_mapping_tenant','unified_auth_sdk_mapping_history_run','unified_auth_sdk_mapping_history') AND t.CONSTRAINT_TYPE='CHECK'")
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
        ("ck_unified_sdk_mapping_schema_state", "(((run_state = 'STARTED') and (finished_at is null)) or ((run_state = 'APPLIED') and (finished_at is not null)))"),
        ("ck_unified_sdk_mapping_change_app", "(length(app_id) between 1 and 64)"),
        ("ck_unified_sdk_mapping_change_kind", "(kind in ('APPLICATION','SUBJECT','TENANT'))"),
        ("ck_unified_sdk_mapping_change_bytes", "(length(record_bytes) between 1 and 2048)"),
        ("ck_unified_sdk_mapping_change_time", "((issued_at > 0) and (recorded_at >= issued_at) and (recorded_at < valid_until))"),
        ("ck_unified_sdk_mapping_app_id", "(length(app_id) between 1 and 64)"),
        ("ck_unified_sdk_mapping_app_generation", "((generation > 0) and (generation < 18446744073709551615))"),
        ("ck_unified_sdk_mapping_app_state", "(mapping_state in ('ACTIVE','DISABLED','REVOKED'))"),
        ("ck_unified_sdk_mapping_app_until", "(valid_until > 0)"),
        ("ck_unified_sdk_mapping_subject_app", "(length(app_id) between 1 and 64)"),
        ("ck_unified_sdk_mapping_subject_issuer", "(length(issuer) between 1 and 256)"),
        ("ck_unified_sdk_mapping_subject_name", "(length(subject) between 1 and 256)"),
        ("ck_unified_sdk_mapping_subject_gen", "((generation > 0) and (generation < 18446744073709551615))"),
        ("ck_unified_sdk_mapping_subject_state", "(mapping_state in ('ACTIVE','DISABLED','REVOKED'))"),
        ("ck_unified_sdk_mapping_subject_until", "(valid_until > 0)"),
        ("ck_unified_sdk_mapping_tenant_app", "(length(app_id) between 1 and 64)"),
        ("ck_unified_sdk_mapping_tenant_external", "(length(external_tenant_id) between 1 and 256)"),
        ("ck_unified_sdk_mapping_tenant_gen", "((generation > 0) and (generation < 18446744073709551615))"),
        ("ck_unified_sdk_mapping_tenant_state", "(mapping_state in ('ACTIVE','DISABLED','REVOKED'))"),
        ("ck_unified_sdk_mapping_tenant_until", "(valid_until > 0)"),
        ("ck_unified_sdk_history_run_state", "(((run_state = 'STARTED') and (finished_at is null)) or ((run_state = 'APPLIED') and (finished_at is not null)))"),
        ("ck_unified_sdk_history_generation", "((generation > 0) and (generation < 18446744073709551615))"),
        ("ck_unified_sdk_history_scope", "(length(scope_bytes) between 1 and 1024)"),
    ].into_iter().map(|(name, clause)| (name.to_owned(), normalize_check(clause).expect("static clause"))).collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}
