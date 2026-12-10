//! Strict startup verification of the additive session-operation identity key.
//!
//! Schema observations do not approve a migration, fence another writer, or
//! prove that every caller uses the key. DDL privileges must remain controlled.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

const BASE_SQL: &[u8] =
    include_bytes!("../unified-migrations/20261207000001_unified_authorization.sql");
const OPERATION_SQL: &[u8] =
    include_bytes!("../unified-migrations/20261208000003_unified_session_operation_identity.sql");

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SessionOperationSchemaError {
    #[error("invalid session operation schema check budget")]
    Invalid,
    #[error("session operation schema or migration marker differs")]
    Mismatch,
    #[error("session operation schema state is unknown")]
    Unknown,
}

/// The caller must pin the writer and prohibit schema changes while serving.
/// Restricted users may not see triggers; an empty trigger query is not proof
/// without independently established metadata visibility and DDL control.
pub async fn verify_session_operation_schema(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), SessionOperationSchemaError> {
    verify_with_edition(pool, authority, timeout, false).await
}

/// Verify the credential-aware operation-key edition required by unified
/// runtime writers. The original verifier remains available for inspecting
/// the historical 03 schema; it does not admit this edition.
pub async fn verify_session_operation_schema_v2(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), SessionOperationSchemaError> {
    verify_with_edition(pool, authority, timeout, true).await
}

async fn verify_with_edition(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
    credential_aware: bool,
) -> Result<(), SessionOperationSchemaError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(SessionOperationSchemaError::Invalid);
    }
    tokio::time::timeout(timeout, verify_inner(pool, authority, credential_aware))
        .await
        .map_err(|_| SessionOperationSchemaError::Unknown)?
}

async fn verify_inner(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    credential_aware: bool,
) -> Result<(), SessionOperationSchemaError> {
    use SessionOperationSchemaError as Error;
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    verify_markers(&mut tx, authority)
        .await
        .map_err(|error| phase("markers", error))?;
    verify_tables_and_columns(&mut tx)
        .await
        .map_err(|error| phase("tables_and_columns", error))?;
    if credential_aware {
        verify_key_column_defaults(&mut tx)
            .await
            .map_err(|error| phase("key_column_defaults", error))?;
    }
    verify_indexes(&mut tx)
        .await
        .map_err(|error| phase("indexes", error))?;
    verify_no_foreign_keys(&mut tx)
        .await
        .map_err(|error| phase("foreign_keys", error))?;
    verify_checks(&mut tx, credential_aware)
        .await
        .map_err(|error| phase("checks", error))?;
    if credential_aware {
        crate::unified_credential_operation_schema::verify_in_tx(&mut tx, authority)
            .await
            .map_err(|error| phase("credential_operation", error))?;
    }
    let triggers: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key')")
        .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
    if triggers != 0 {
        return Err(Error::Mismatch);
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)
}

fn phase(phase: &'static str, error: SessionOperationSchemaError) -> SessionOperationSchemaError {
    tracing::warn!(phase, error = ?error, "session operation schema verification failed");
    error
}

async fn verify_markers(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), SessionOperationSchemaError> {
    use SessionOperationSchemaError as Error;
    let base = sqlx::query("SELECT server_uuid,database_name,artifact_sha256,run_state FROM unified_auth_schema_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let operation = sqlx::query("SELECT run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at FROM unified_auth_session_operation_schema_run LIMIT 2")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if base.len() != 1 || operation.len() != 1 {
        return Err(Error::Mismatch);
    }
    let base_hash: [u8; 32] = Sha256::digest(BASE_SQL).into();
    let operation_hash: [u8; 32] = Sha256::digest(OPERATION_SQL).into();
    for (row, expected) in [(&base[0], base_hash), (&operation[0], operation_hash)] {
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
    let row = &operation[0];
    let run: Vec<u8> = row.try_get("run_id").map_err(|_| Error::Unknown)?;
    let recorded_base: Vec<u8> = row
        .try_get("base_artifact_sha256")
        .map_err(|_| Error::Unknown)?;
    let started: i64 = row.try_get("started_at").map_err(|_| Error::Unknown)?;
    let finished: Option<i64> = row.try_get("finished_at").map_err(|_| Error::Unknown)?;
    if !(8..=64).contains(&run.len())
        || !run[0].is_ascii_lowercase() && !run[0].is_ascii_digit()
        || !run
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(byte))
        || recorded_base != base_hash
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
    Ok(())
}

async fn verify_tables_and_columns(
    tx: &mut Transaction<'_, MySql>,
) -> Result<(), SessionOperationSchemaError> {
    use SessionOperationSchemaError as Error;
    let tables = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS name,CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut found = BTreeSet::new();
    for row in tables {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let engine: Option<String> = row.try_get("engine").map_err(|_| Error::Unknown)?;
        if engine.as_deref() != Some("InnoDB") || !found.insert(name) {
            return Err(Error::Mismatch);
        }
    }
    if found
        != BTreeSet::from([
            "unified_auth_session_operation_schema_run".to_owned(),
            "unified_auth_session_operation_key".to_owned(),
        ])
    {
        return Err(Error::Mismatch);
    }
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS collation_name,CAST(EXTRA AS CHAR) AS extra FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key')")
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
        if !extra.is_empty() {
            return Err(Error::Mismatch);
        }
        actual.insert(format!(
            "{table}|{column}|{typ}|{nullable}|{}",
            collation.unwrap_or_default()
        ));
    }
    let expected: BTreeSet<_> = [
        "unified_auth_session_operation_schema_run|run_id|varbinary(64)|NO|",
        "unified_auth_session_operation_schema_run|server_uuid|varbinary(64)|NO|",
        "unified_auth_session_operation_schema_run|database_name|varbinary(64)|NO|",
        "unified_auth_session_operation_schema_run|artifact_sha256|binary(32)|NO|",
        "unified_auth_session_operation_schema_run|base_artifact_sha256|binary(32)|NO|",
        "unified_auth_session_operation_schema_run|approval_ref|varbinary(512)|NO|",
        "unified_auth_session_operation_schema_run|backup_ref|varbinary(512)|NO|",
        "unified_auth_session_operation_schema_run|recovery_ref|varbinary(512)|NO|",
        "unified_auth_session_operation_schema_run|run_state|varchar(16)|NO|ascii_bin",
        "unified_auth_session_operation_schema_run|started_at|bigint|NO|",
        "unified_auth_session_operation_schema_run|finished_at|bigint|YES|",
        "unified_auth_session_operation_key|operation_id|binary(16)|NO|",
        "unified_auth_session_operation_key|operation_kind|varchar(8)|NO|ascii_bin",
        "unified_auth_session_operation_key|user_id|binary(16)|NO|",
        "unified_auth_session_operation_key|created_at|bigint|NO|",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn verify_indexes(
    tx: &mut Transaction<'_, MySql>,
) -> Result<(), SessionOperationSchemaError> {
    use SessionOperationSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,CAST(NON_UNIQUE AS SIGNED) AS non_unique,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS idx_type,CAST(IS_VISIBLE AS CHAR) AS visible FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key')")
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
        actual.insert(format!("{table}|{index}|{non_unique}|{sequence}|{column}"));
    }
    let expected: BTreeSet<_> = [
        "unified_auth_session_operation_schema_run|PRIMARY|0|1|run_id",
        "unified_auth_session_operation_key|PRIMARY|0|1|operation_id",
        "unified_auth_session_operation_key|ix_unified_session_op_user|1|1|user_id",
        "unified_auth_session_operation_key|ix_unified_session_op_user|1|2|created_at",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn verify_key_column_defaults(
    tx: &mut Transaction<'_, MySql>,
) -> Result<(), SessionOperationSchemaError> {
    use SessionOperationSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(COLUMN_DEFAULT AS CHAR) AS default_value,CAST(GENERATION_EXPRESSION AS CHAR) AS generation_expression FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='unified_auth_session_operation_key'")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if rows.len() != 4 {
        return Err(Error::Mismatch);
    }
    for row in rows {
        let default: Option<String> = row.try_get("default_value").map_err(|_| Error::Unknown)?;
        let expression: Option<String> = row
            .try_get("generation_expression")
            .map_err(|_| Error::Unknown)?;
        if default.is_some() || expression.as_deref().is_some_and(|value| !value.is_empty()) {
            return Err(Error::Mismatch);
        }
    }
    Ok(())
}

async fn verify_no_foreign_keys(
    tx: &mut Transaction<'_, MySql>,
) -> Result<(), SessionOperationSchemaError> {
    use SessionOperationSchemaError as Error;
    // An unexpected FK takes locks before the established session lock order.
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key') AND REFERENCED_TABLE_NAME IS NOT NULL")
        .fetch_one(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if count != 0 {
        return Err(Error::Mismatch);
    }
    Ok(())
}

fn normalized_check(value: &str) -> String {
    // Preserve literal escaping and grouping; do not equate weaker clauses.
    if value.contains('\\') {
        return value.to_owned();
    }
    let mut quoted = false;
    let mut result = String::new();
    for c in value.chars() {
        if c == '\'' {
            quoted = !quoted;
            result.push(c);
        } else if quoted {
            result.push(c);
        } else if !c.is_ascii_whitespace() && c != '`' {
            result.push(c.to_ascii_lowercase());
        }
    }
    result
}

async fn verify_checks(
    tx: &mut Transaction<'_, MySql>,
    credential_aware: bool,
) -> Result<(), SessionOperationSchemaError> {
    use SessionOperationSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(t.ENFORCED AS CHAR) AS enforced,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key') AND t.CONSTRAINT_TYPE='CHECK'")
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
        if actual.insert(name, normalized_check(&clause)).is_some() {
            return Err(Error::Mismatch);
        }
    }
    // MySQL can rewrite the literal introducer after ALTER TABLE. Both exact
    // forms contain only the same ASCII values, and the checked column is
    // independently required to use ascii_bin. Do not accept other clauses.
    const KIND_ASCII: &str = "(`operation_kind` in (_ascii\\'LOGIN\\',_ascii\\'REFRESH\\',_ascii\\'SWITCH\\',_ascii\\'LOGOUT\\'))";
    const KIND_UTF8: &str = "(`operation_kind` in (_utf8mb4\\'LOGIN\\',_utf8mb4\\'REFRESH\\',_utf8mb4\\'SWITCH\\',_utf8mb4\\'LOGOUT\\'))";
    if !credential_aware
        && actual.get("ck_unified_session_op_kind").map(String::as_str) == Some(KIND_ASCII)
    {
        actual.insert(
            "ck_unified_session_op_kind".to_owned(),
            KIND_UTF8.to_owned(),
        );
    }
    let mut expected = BTreeMap::from([
        (
            "ck_unified_session_op_schema_state".to_owned(),
            "(((`run_state` = _utf8mb4\\'STARTED\\') and (`finished_at` is null)) or ((`run_state` = _utf8mb4\\'APPLIED\\') and (`finished_at` is not null)))".to_owned(),
        ),
        (
            "ck_unified_session_op_id".to_owned(),
            "(operation_id<>0x00000000000000000000000000000000)".to_owned(),
        ),
        (
            "ck_unified_session_op_user".to_owned(),
            "(user_id<>0x00000000000000000000000000000000)".to_owned(),
        ),
        (
            "ck_unified_session_op_kind".to_owned(),
            "(`operation_kind` in (_utf8mb4\\'LOGIN\\',_utf8mb4\\'REFRESH\\',_utf8mb4\\'SWITCH\\',_utf8mb4\\'LOGOUT\\'))".to_owned(),
        ),
        (
            "ck_unified_session_op_time".to_owned(),
            "(created_at>0)".to_owned(),
        ),
    ]);
    if credential_aware {
        expected.insert(
            "ck_unified_session_op_kind".to_owned(),
            "(operation_kind in ('LOGIN','REFRESH','SWITCH','LOGOUT','CREDREV'))".to_owned(),
        );
        let normalize = |checks: BTreeMap<String, String>| -> Result<_, Error> {
            checks
                .into_iter()
                .map(|(name, clause)| {
                    crate::unified_schema_check::normalize_check(&clause)
                        .map(|value| (name, value))
                        .ok_or(Error::Mismatch)
                })
                .collect::<Result<BTreeMap<_, _>, _>>()
        };
        if normalize(actual)? != normalize(expected)? {
            return Err(Error::Mismatch);
        }
    } else if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}
