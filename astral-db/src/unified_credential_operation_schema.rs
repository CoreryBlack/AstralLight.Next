//! Credential-revocation and operation-key schema checks for unified writers.
//!
//! Metadata observations do not prove complete trigger visibility, a live DDL
//! fence, a single writer or coverage by every deployed writer.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use crate::{
    unified_session_operation_schema::SessionOperationSchemaError as Error,
    UnifiedDatabaseAuthority,
};

const BASE_SQL: &[u8] =
    include_bytes!("../unified-migrations/20261207000001_unified_authorization.sql");
const SESSION_SQL: &[u8] =
    include_bytes!("../unified-migrations/20261208000003_unified_session_operation_identity.sql");
const CREDENTIAL_SQL: &[u8] =
    include_bytes!("../unified-migrations/20261209000009_unified_credential_revocation.sql");
const OPERATION_SQL: &[u8] = include_bytes!(
    "../unified-migrations/20261209000010_unified_credential_operation_identity.sql"
);

pub(crate) async fn verify_in_tx(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), Error> {
    verify_markers(tx, authority)
        .await
        .map_err(|error| phase("markers", error))?;
    verify_columns(tx)
        .await
        .map_err(|error| phase("columns", error))?;
    verify_indexes(tx)
        .await
        .map_err(|error| phase("indexes", error))?;
    verify_foreign_keys(tx)
        .await
        .map_err(|error| phase("foreign_keys", error))?;
    verify_checks(tx)
        .await
        .map_err(|error| phase("checks", error))?;
    let triggers: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ('unified_auth_credential_revocation_schema_run','unified_auth_credential_revocation','unified_auth_credential_op_schema_run')")
        .fetch_one(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if triggers != 0 {
        return Err(Error::Mismatch);
    }
    Ok(())
}

fn phase(phase: &'static str, error: Error) -> Error {
    tracing::warn!(phase, error = ?error, "credential operation schema verification failed");
    error
}

async fn verify_markers(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), Error> {
    let credential = sqlx::query("SELECT run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at FROM unified_auth_credential_revocation_schema_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let operation = sqlx::query("SELECT run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,session_op_artifact_sha256,credential_artifact_sha256,approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at FROM unified_auth_credential_op_schema_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if credential.len() != 1 || operation.len() != 1 {
        return Err(Error::Mismatch);
    }
    let base: [u8; 32] = Sha256::digest(BASE_SQL).into();
    let session: [u8; 32] = Sha256::digest(SESSION_SQL).into();
    let credential_hash: [u8; 32] = Sha256::digest(CREDENTIAL_SQL).into();
    let operation_hash: [u8; 32] = Sha256::digest(OPERATION_SQL).into();
    for (row, artifact) in [
        (&credential[0], credential_hash),
        (&operation[0], operation_hash),
    ] {
        let run: Vec<u8> = row.try_get("run_id").map_err(|_| Error::Unknown)?;
        let server: Vec<u8> = row.try_get("server_uuid").map_err(|_| Error::Unknown)?;
        let database: Vec<u8> = row.try_get("database_name").map_err(|_| Error::Unknown)?;
        let actual: Vec<u8> = row.try_get("artifact_sha256").map_err(|_| Error::Unknown)?;
        let recorded_base: Vec<u8> = row
            .try_get("base_artifact_sha256")
            .map_err(|_| Error::Unknown)?;
        let state: Vec<u8> = row.try_get("run_state").map_err(|_| Error::Unknown)?;
        let started: i64 = row.try_get("started_at").map_err(|_| Error::Unknown)?;
        let finished: Option<i64> = row.try_get("finished_at").map_err(|_| Error::Unknown)?;
        if !(8..=64).contains(&run.len())
            || !(run[0].is_ascii_lowercase() || run[0].is_ascii_digit())
            || !run.iter().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(byte)
            })
            || server != authority.server_id().to_string().as_bytes()
            || database != authority.database_name().as_bytes()
            || actual != artifact
            || recorded_base != base
            || state != b"APPLIED"
            || started <= 0
            || finished.is_none_or(|at| at < started)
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
    let recorded_session: Vec<u8> = operation[0]
        .try_get("session_op_artifact_sha256")
        .map_err(|_| Error::Unknown)?;
    let recorded_credential: Vec<u8> = operation[0]
        .try_get("credential_artifact_sha256")
        .map_err(|_| Error::Unknown)?;
    if recorded_session != session || recorded_credential != credential_hash {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn verify_columns(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let tables = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS name,CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ('unified_auth_credential_revocation_schema_run','unified_auth_credential_revocation','unified_auth_credential_op_schema_run')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut found = BTreeSet::new();
    for row in tables {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let engine: Option<String> = row.try_get("engine").map_err(|_| Error::Unknown)?;
        if engine.as_deref() != Some("InnoDB") || !found.insert(name) {
            return Err(Error::Mismatch);
        }
    }
    let expected_tables = [
        "unified_auth_credential_revocation_schema_run",
        "unified_auth_credential_revocation",
        "unified_auth_credential_op_schema_run",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if found != expected_tables {
        return Err(Error::Mismatch);
    }
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS collation_name,CAST(EXTRA AS CHAR) AS extra,CAST(COLUMN_DEFAULT AS CHAR) AS default_value,CAST(GENERATION_EXPRESSION AS CHAR) AS generation_expression FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_credential_revocation_schema_run','unified_auth_credential_revocation','unified_auth_credential_op_schema_run')")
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
        let default: Option<String> = row.try_get("default_value").map_err(|_| Error::Unknown)?;
        let generation: Option<String> = row
            .try_get("generation_expression")
            .map_err(|_| Error::Unknown)?;
        if !extra.is_empty()
            || default.is_some()
            || generation.as_deref().is_some_and(|value| !value.is_empty())
        {
            return Err(Error::Mismatch);
        }
        if !actual.insert(format!(
            "{table}|{column}|{typ}|{nullable}|{}",
            collation.unwrap_or_default()
        )) {
            return Err(Error::Mismatch);
        }
    }
    let mut expected = BTreeSet::new();
    for table in [
        "unified_auth_credential_revocation_schema_run",
        "unified_auth_credential_op_schema_run",
    ] {
        for (column, typ, nullable, collation) in [
            ("run_id", "varbinary(64)", "NO", ""),
            ("server_uuid", "varbinary(64)", "NO", ""),
            ("database_name", "varbinary(64)", "NO", ""),
            ("artifact_sha256", "binary(32)", "NO", ""),
            ("base_artifact_sha256", "binary(32)", "NO", ""),
            ("approval_ref", "varbinary(512)", "NO", ""),
            ("backup_ref", "varbinary(512)", "NO", ""),
            ("recovery_ref", "varbinary(512)", "NO", ""),
            ("run_state", "varchar(16)", "NO", "ascii_bin"),
            ("started_at", "bigint", "NO", ""),
            ("finished_at", "bigint", "YES", ""),
        ] {
            expected.insert(format!("{table}|{column}|{typ}|{nullable}|{collation}"));
        }
    }
    for column in ["session_op_artifact_sha256", "credential_artifact_sha256"] {
        expected.insert(format!(
            "unified_auth_credential_op_schema_run|{column}|binary(32)|NO|"
        ));
    }
    for (column, typ, collation) in [
        ("operation_id", "binary(16)", ""),
        ("kind", "varchar(32)", "ascii_bin"),
        ("user_id", "binary(16)", ""),
        ("credential_id", "binary(16)", ""),
        ("actor_session_id", "binary(16)", ""),
        ("previous_refresh_token_id", "binary(16)", ""),
        ("previous_generation", "bigint unsigned", ""),
        ("new_generation", "bigint unsigned", ""),
        ("revoked_sessions", "int unsigned", ""),
        ("revoked_families", "int unsigned", ""),
        ("revoked_access_tokens", "int unsigned", ""),
        ("revoked_refresh_tokens", "int unsigned", ""),
        ("request_digest", "binary(32)", ""),
        ("committed_at", "bigint", ""),
    ] {
        expected.insert(format!(
            "unified_auth_credential_revocation|{column}|{typ}|NO|{collation}"
        ));
    }
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn verify_indexes(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,CAST(NON_UNIQUE AS SIGNED) AS non_unique,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS idx_type,CAST(IS_VISIBLE AS CHAR) AS visible FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_credential_revocation_schema_run','unified_auth_credential_revocation','unified_auth_credential_op_schema_run')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeSet::new();
    for row in rows {
        let table: String = row.try_get("tbl").map_err(|_| Error::Unknown)?;
        let index: String = row.try_get("idx").map_err(|_| Error::Unknown)?;
        let non_unique: i64 = row.try_get("non_unique").map_err(|_| Error::Unknown)?;
        let sequence: u64 = row.try_get("SEQ_IN_INDEX").map_err(|_| Error::Unknown)?;
        let column: Option<String> = row.try_get("col").map_err(|_| Error::Unknown)?;
        let sub_part: Option<u64> = row.try_get("SUB_PART").map_err(|_| Error::Unknown)?;
        let typ: String = row.try_get("idx_type").map_err(|_| Error::Unknown)?;
        let visible: String = row.try_get("visible").map_err(|_| Error::Unknown)?;
        if sub_part.is_some() || typ != "BTREE" || visible != "YES" {
            return Err(Error::Mismatch);
        }
        let column = column.ok_or(Error::Mismatch)?;
        if !actual.insert(format!("{table}|{index}|{non_unique}|{sequence}|{column}")) {
            return Err(Error::Mismatch);
        }
    }
    let expected = [
        "unified_auth_credential_revocation_schema_run|PRIMARY|0|1|run_id",
        "unified_auth_credential_op_schema_run|PRIMARY|0|1|run_id",
        "unified_auth_credential_revocation|PRIMARY|0|1|operation_id",
        "unified_auth_credential_revocation|ix_unified_credential_revocation_credential|1|1|credential_id",
        "unified_auth_credential_revocation|ix_unified_credential_revocation_credential|1|2|committed_at",
        "unified_auth_credential_revocation|fk_unified_credential_rev_credential|1|1|credential_id",
        "unified_auth_credential_revocation|fk_unified_credential_rev_credential|1|2|user_id",
    ].into_iter().map(str::to_owned).collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn verify_foreign_keys(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let rows = sqlx::query("SELECT CAST(k.TABLE_NAME AS CHAR) AS tbl,CAST(k.CONSTRAINT_NAME AS CHAR) AS name,k.ORDINAL_POSITION,CAST(k.COLUMN_NAME AS CHAR) AS col,CAST(k.REFERENCED_TABLE_NAME AS CHAR) AS ref_table,CAST(k.REFERENCED_COLUMN_NAME AS CHAR) AS ref_col,CAST(r.UPDATE_RULE AS CHAR) AS update_rule,CAST(r.DELETE_RULE AS CHAR) AS delete_rule FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME WHERE k.TABLE_SCHEMA=DATABASE() AND k.TABLE_NAME IN ('unified_auth_credential_revocation_schema_run','unified_auth_credential_revocation','unified_auth_credential_op_schema_run') AND k.REFERENCED_TABLE_NAME IS NOT NULL")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeSet::new();
    for row in rows {
        let table: String = row.try_get("tbl").map_err(|_| Error::Unknown)?;
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let position: u64 = row
            .try_get("ORDINAL_POSITION")
            .map_err(|_| Error::Unknown)?;
        let column: String = row.try_get("col").map_err(|_| Error::Unknown)?;
        let ref_table: String = row.try_get("ref_table").map_err(|_| Error::Unknown)?;
        let ref_column: String = row.try_get("ref_col").map_err(|_| Error::Unknown)?;
        let update: String = row.try_get("update_rule").map_err(|_| Error::Unknown)?;
        let delete: String = row.try_get("delete_rule").map_err(|_| Error::Unknown)?;
        if !actual.insert(format!(
            "{table}|{name}|{position}|{column}|{ref_table}|{ref_column}|{update}|{delete}"
        )) {
            return Err(Error::Mismatch);
        }
    }
    let expected = [
        "unified_auth_credential_revocation|fk_unified_credential_rev_credential|1|credential_id|unified_auth_credential|credential_id|RESTRICT|RESTRICT",
        "unified_auth_credential_revocation|fk_unified_credential_rev_credential|2|user_id|unified_auth_credential|user_id|RESTRICT|RESTRICT",
    ].into_iter().map(str::to_owned).collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn verify_checks(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let rows = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(t.ENFORCED AS CHAR) AS enforced,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_credential_revocation_schema_run','unified_auth_credential_revocation','unified_auth_credential_op_schema_run') AND t.CONSTRAINT_TYPE='CHECK'")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeMap::new();
    for row in rows {
        let enforced: String = row.try_get("enforced").map_err(|_| Error::Unknown)?;
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let clause: String = row.try_get("clause").map_err(|_| Error::Unknown)?;
        let normalized =
            crate::unified_schema_check::normalize_check(&clause).ok_or(Error::Mismatch)?;
        if enforced != "YES" || actual.insert(name, normalized).is_some() {
            return Err(Error::Mismatch);
        }
    }
    let state = "(((run_state = 'STARTED') and (finished_at is null)) or ((run_state = 'APPLIED') and (finished_at is not null)))";
    let checks = [
        ("ck_unified_credential_rev_schema_state", state),
        ("ck_unified_credential_op_schema_state", state),
        ("ck_unified_credential_rev_kind", "(kind = 'CREDENTIAL_REVOKE')"),
        ("ck_unified_credential_rev_ids", "((operation_id <> 0x00000000000000000000000000000000) and (user_id <> 0x00000000000000000000000000000000) and (credential_id <> 0x00000000000000000000000000000000) and (actor_session_id <> 0x00000000000000000000000000000000) and (previous_refresh_token_id <> 0x00000000000000000000000000000000))"),
        ("ck_unified_credential_rev_generation", "((previous_generation > 0) and (new_generation = (previous_generation + 1)) and (new_generation < 18446744073709551615))"),
        ("ck_unified_credential_rev_counts", "((revoked_sessions between 1 and 1024) and (revoked_families between 1 and 1024) and (revoked_access_tokens <= 262144) and (revoked_refresh_tokens <= 262144))"),
        ("ck_unified_credential_rev_time", "(committed_at > 0)"),
    ];
    let mut expected = BTreeMap::new();
    for (name, clause) in checks {
        expected.insert(
            name.to_owned(),
            crate::unified_schema_check::normalize_check(clause).ok_or(Error::Mismatch)?,
        );
    }
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}
