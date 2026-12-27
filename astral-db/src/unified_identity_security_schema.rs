//! Verify the additive Identity security-audit schema before serving it.
//!
//! These checks do not authorize a migration, fence a database failover, or
//! prove that every Identity writer uses this store.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::{unified_schema_check::normalize_check, UnifiedDatabaseAuthority};

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdentitySecuritySchemaError {
    #[error("invalid identity security schema check budget")]
    Invalid,
    #[error("identity security schema differs")]
    Mismatch,
    #[error("identity security schema state is unknown")]
    Unknown,
}

/// Trigger metadata is privilege-filtered; callers must independently prove
/// complete visibility and DDL control before treating it as a production gate.
pub async fn verify_identity_security_schema(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), IdentitySecuritySchemaError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(IdentitySecuritySchemaError::Invalid);
    }
    tokio::time::timeout(timeout, verify_inner(pool, authority))
        .await
        .map_err(|_| IdentitySecuritySchemaError::Unknown)?
}

async fn verify_inner(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), IdentitySecuritySchemaError> {
    use IdentitySecuritySchemaError as Error;
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    factor_tables(&mut tx)
        .await
        .map_err(|error| phase("factor tables", error))?;
    columns(&mut tx)
        .await
        .map_err(|error| phase("columns", error))?;
    indexes(&mut tx)
        .await
        .map_err(|error| phase("indexes", error))?;
    checks(&mut tx)
        .await
        .map_err(|error| phase("checks", error))?;
    let triggers: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ('unified_auth_identity_security_audit')")
        .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
    let foreign_keys: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_identity_security_audit') AND REFERENCED_TABLE_NAME IS NOT NULL")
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

fn phase(phase: &'static str, error: IdentitySecuritySchemaError) -> IdentitySecuritySchemaError {
    tracing::warn!(phase, error = ?error, "identity security schema verification failed");
    error
}

async fn columns(tx: &mut Transaction<'_, MySql>) -> Result<(), IdentitySecuritySchemaError> {
    use IdentitySecuritySchemaError as Error;
    let tables = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS name,CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ('unified_auth_identity_security_audit')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut found = BTreeSet::new();
    for row in tables {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let engine: Option<String> = row.try_get("engine").map_err(|_| Error::Unknown)?;
        if engine.as_deref() != Some("InnoDB") || !found.insert(name) {
            return Err(Error::Mismatch);
        }
    }
    if found != BTreeSet::from(["unified_auth_identity_security_audit".to_owned()]) {
        return Err(Error::Mismatch);
    }
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS collation_name,CAST(EXTRA AS CHAR) AS extra FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_identity_security_audit')")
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
        "unified_auth_identity_security_audit|operation_id|binary(16)|NO|",
        "unified_auth_identity_security_audit|event_kind|varbinary(32)|NO|",
        "unified_auth_identity_security_audit|user_id|binary(16)|NO|",
        "unified_auth_identity_security_audit|identity_card_id|binary(16)|NO|",
        "unified_auth_identity_security_audit|identity_generation|bigint unsigned|NO|",
        "unified_auth_identity_security_audit|credential_id|binary(16)|NO|",
        "unified_auth_identity_security_audit|credential_generation|bigint unsigned|NO|",
        "unified_auth_identity_security_audit|input_bytes|varbinary(256)|NO|",
        "unified_auth_identity_security_audit|input_digest|binary(32)|NO|",
        "unified_auth_identity_security_audit|output_bytes|varbinary(16384)|NO|",
        "unified_auth_identity_security_audit|output_digest|binary(32)|NO|",
        "unified_auth_identity_security_audit|created_at|bigint|NO|",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn indexes(tx: &mut Transaction<'_, MySql>) -> Result<(), IdentitySecuritySchemaError> {
    use IdentitySecuritySchemaError as Error;
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,CAST(NON_UNIQUE AS SIGNED) AS non_unique,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS idx_type,CAST(IS_VISIBLE AS CHAR) AS visible FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_identity_security_audit')")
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
        "unified_auth_identity_security_audit|PRIMARY|0|1|operation_id",
        "unified_auth_identity_security_audit|ix_unified_identity_sec_actor|1|1|user_id",
        "unified_auth_identity_security_audit|ix_unified_identity_sec_actor|1|2|created_at",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn checks(tx: &mut Transaction<'_, MySql>) -> Result<(), IdentitySecuritySchemaError> {
    use IdentitySecuritySchemaError as Error;
    let rows = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(t.ENFORCED AS CHAR) AS enforced,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_identity_security_audit') AND t.CONSTRAINT_TYPE='CHECK'")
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
        (
            "ck_unified_identity_sec_operation",
            "(operation_id <> 0x00000000000000000000000000000000)",
        ),
        (
            "ck_unified_identity_sec_user",
            "(user_id <> 0x00000000000000000000000000000000)",
        ),
        (
            "ck_unified_identity_sec_card",
            "(identity_card_id <> 0x00000000000000000000000000000000)",
        ),
        (
            "ck_unified_identity_sec_credential",
            "(credential_id <> 0x00000000000000000000000000000000)",
        ),
        (
            "ck_unified_identity_sec_id_generation",
            "((identity_generation > 0) and (identity_generation < 18446744073709551615))",
        ),
        (
            "ck_unified_identity_sec_generation",
            "((credential_generation > 0) and (credential_generation < 18446744073709551615))",
        ),
        (
            "ck_unified_identity_sec_kind",
            "(length(event_kind) between 1 and 32)",
        ),
        (
            "ck_unified_identity_sec_input",
            "(length(input_bytes) between 1 and 256)",
        ),
        (
            "ck_unified_identity_sec_output",
            "(length(output_bytes) between 1 and 16384)",
        ),
        ("ck_unified_identity_sec_time", "(created_at > 0)"),
    ]
    .into_iter()
    .map(|(name, clause)| {
        (
            name.to_owned(),
            normalize_check(clause).expect("static clause"),
        )
    })
    .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn factor_tables(tx: &mut Transaction<'_, MySql>) -> Result<(), IdentitySecuritySchemaError> {
    use IdentitySecuritySchemaError as Error;
    for (table,key,unique,columns) in [
        ("unified_auth_user_mfa","user_id",None,"user_id:binary(16),generation:bigint unsigned,encrypted_secret:varbinary(512)?,last_counter:bigint?,recovery_hashes:json,failures:int unsigned,locked_until:bigint?"),
        ("unified_auth_mfa_attempt","operation_id",Some("family_id"),"operation_id:binary(16),user_id:binary(16),credential_id:binary(16),credential_generation:bigint unsigned,factor_generation:bigint unsigned,family_id:binary(16)?,outcome:varbinary(16),attempted_at:bigint"),
        ("unified_auth_mfa_enrollment","user_id",Some("operation_id"),"user_id:binary(16),session_id:binary(16),operation_id:binary(16),action_code:varbinary(16),encrypted_secret:varbinary(512)?,recovery_hashes:json,expires_at:bigint")
    ]{
        let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.TABLES t
        WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME=? AND t.ENGINE='InnoDB'
        AND NOT EXISTS(SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE=t.TABLE_NAME)
        AND (SELECT GROUP_CONCAT(CONCAT(COLUMN_NAME,':',COLUMN_TYPE,IF(IS_NULLABLE='YES','?','')) ORDER BY ORDINAL_POSITION)
            FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=t.TABLE_NAME)=?
        AND (SELECT GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=t.TABLE_NAME AND INDEX_NAME='PRIMARY')=?
        AND (SELECT GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=t.TABLE_NAME AND INDEX_NAME<>'PRIMARY' AND NON_UNIQUE=0 AND SUB_PART IS NULL)<=>?")
        .bind(table).bind(columns).bind(key).bind(unique).fetch_one(&mut **tx).await.map_err(|_|Error::Unknown)?;
        if count!=1{return Err(Error::Mismatch);}
    }
    Ok(())
}
