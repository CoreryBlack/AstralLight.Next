//! Startup preflight for the additive Identity creation schema.
//!
//! This checks the selected writer, pinned migration markers and required
//! structure. It is not migration approval, topology fencing or proof that all
//! writers and operators respect the schema.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdentityCreationSchemaError {
    #[error("invalid identity creation schema check budget")]
    Invalid,
    #[error("identity creation schema differs")]
    Mismatch,
    #[error("identity creation schema state is unknown")]
    Unknown,
}

type Column = (
    &'static str,
    &'static str,
    &'static str,
    Option<u64>,
    bool,
    Option<&'static str>,
);
const COLUMNS: &[Column] = &[
    (
        "unified_auth_identity_creation",
        "operation_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "tenant_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "actor_user_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "actor_identity_card_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "actor_user_card_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "actor_session_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "created_user_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "created_identity_card_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "created_credential_id",
        "binary",
        Some(16),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "request_digest",
        "binary",
        Some(32),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "decision_digest",
        "binary",
        Some(32),
        false,
        None,
    ),
    (
        "unified_auth_identity_creation",
        "created_at",
        "bigint",
        None,
        false,
        None,
    ),
];

const UNIQUE_INDEXES: &[(&str, &str, &[&str])] = &[
    (
        "unified_auth_identity_creation",
        "PRIMARY",
        &["operation_id"],
    ),
    (
        "unified_auth_identity_creation",
        "uq_unified_identity_creation_user",
        &["created_user_id"],
    ),
    (
        "unified_auth_identity_creation",
        "uq_unified_identity_creation_card",
        &["created_identity_card_id"],
    ),
    (
        "unified_auth_identity_creation",
        "uq_unified_identity_creation_credential",
        &["created_credential_id"],
    ),
];

type ForeignKey = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);
const FOREIGN_KEYS: &[ForeignKey] = &[
    (
        "fk_unified_identity_create_actor_identity",
        "unified_auth_identity_card",
        &[
            ("actor_identity_card_id", "identity_card_id"),
            ("actor_user_id", "user_id"),
        ],
    ),
    (
        "fk_unified_identity_create_actor_card",
        "unified_auth_user_card",
        &[
            ("actor_user_card_id", "user_card_id"),
            ("actor_user_id", "user_id"),
            ("tenant_id", "tenant_id"),
        ],
    ),
    (
        "fk_unified_identity_create_actor_session",
        "unified_auth_session",
        &[("actor_session_id", "session_id")],
    ),
    (
        "fk_unified_identity_create_identity",
        "unified_auth_identity_card",
        &[
            ("created_identity_card_id", "identity_card_id"),
            ("created_user_id", "user_id"),
        ],
    ),
    (
        "fk_unified_identity_create_credential",
        "unified_auth_credential",
        &[
            ("created_credential_id", "credential_id"),
            ("created_user_id", "user_id"),
        ],
    ),
];

/// Verify the exact known migration versions and the security-relevant table,
/// index, FK and CHECK contracts before registering the creation route.
/// Trigger metadata is privilege-filtered; production additionally requires
/// independent complete visibility and DDL-control evidence.
pub async fn verify_identity_creation_schema(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), IdentityCreationSchemaError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(IdentityCreationSchemaError::Invalid);
    }
    tokio::time::timeout(timeout, verify_inner(pool, authority))
        .await
        .map_err(|_| IdentityCreationSchemaError::Unknown)?
}

async fn verify_inner(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), IdentityCreationSchemaError> {
    use IdentityCreationSchemaError as Error;
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    verify_tables(&mut tx)
        .await
        .map_err(|error| phase("tables", error))?;
    verify_columns(&mut tx)
        .await
        .map_err(|error| phase("columns", error))?;
    verify_indexes(&mut tx)
        .await
        .map_err(|error| phase("indexes", error))?;
    verify_foreign_keys(&mut tx)
        .await
        .map_err(|error| phase("foreign_keys", error))?;
    verify_checks(&mut tx)
        .await
        .map_err(|error| phase("checks", error))?;
    let triggers: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ('unified_auth_identity_creation')")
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

fn phase(phase: &'static str, error: IdentityCreationSchemaError) -> IdentityCreationSchemaError {
    tracing::warn!(phase, error = ?error, "identity creation schema verification failed");
    error
}

async fn verify_tables(tx: &mut Transaction<'_, MySql>) -> Result<(), IdentityCreationSchemaError> {
    use IdentityCreationSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS name, CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ('unified_auth_identity_creation')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut found = BTreeSet::new();
    for row in rows {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let engine: Option<String> = row.try_get("engine").map_err(|_| Error::Unknown)?;
        if engine.as_deref() != Some("InnoDB") || !found.insert(name) {
            return Err(Error::Mismatch);
        }
    }
    if found != BTreeSet::from(["unified_auth_identity_creation".to_owned()]) {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn verify_columns(
    tx: &mut Transaction<'_, MySql>,
) -> Result<(), IdentityCreationSchemaError> {
    use IdentityCreationSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(DATA_TYPE AS CHAR) AS typ,CAST(CHARACTER_MAXIMUM_LENGTH AS UNSIGNED) AS width,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS collation_name,CAST(EXTRA AS CHAR) AS extra FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_identity_creation')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeSet::new();
    for row in rows {
        let extra: String = row.try_get("extra").map_err(|_| Error::Unknown)?;
        if !extra.is_empty() {
            return Err(Error::Mismatch);
        }
        let nullable: String = row.try_get("nullable").map_err(|_| Error::Unknown)?;
        let nullable = match nullable.as_str() {
            "YES" => true,
            "NO" => false,
            _ => return Err(Error::Mismatch),
        };
        actual.insert((
            row.try_get::<String, _>("tbl")
                .map_err(|_| Error::Unknown)?,
            row.try_get::<String, _>("col")
                .map_err(|_| Error::Unknown)?,
            row.try_get::<String, _>("typ")
                .map_err(|_| Error::Unknown)?,
            row.try_get::<Option<u64>, _>("width")
                .map_err(|_| Error::Unknown)?,
            nullable,
            row.try_get::<Option<String>, _>("collation_name")
                .map_err(|_| Error::Unknown)?,
        ));
    }
    let expected: BTreeSet<_> = COLUMNS
        .iter()
        .map(|(table, col, typ, width, nullable, collation)| {
            (
                table.to_string(),
                col.to_string(),
                typ.to_string(),
                *width,
                *nullable,
                collation.map(str::to_owned),
            )
        })
        .collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn verify_indexes(
    tx: &mut Transaction<'_, MySql>,
) -> Result<(), IdentityCreationSchemaError> {
    use IdentityCreationSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,CAST(NON_UNIQUE AS SIGNED) AS NON_UNIQUE,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_identity_creation')")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut indexes: BTreeMap<(String, String), Vec<(u64, String)>> = BTreeMap::new();
    for row in rows {
        let key = (
            row.try_get::<String, _>("tbl")
                .map_err(|_| Error::Unknown)?,
            row.try_get::<String, _>("idx")
                .map_err(|_| Error::Unknown)?,
        );
        if UNIQUE_INDEXES
            .iter()
            .any(|(t, i, _)| key.0 == *t && key.1 == *i)
        {
            let non_unique: i64 = row.try_get("NON_UNIQUE").map_err(|_| Error::Unknown)?;
            if non_unique != 0 {
                return Err(Error::Mismatch);
            }
            indexes.entry(key).or_default().push((
                row.try_get("SEQ_IN_INDEX").map_err(|_| Error::Unknown)?,
                row.try_get("col").map_err(|_| Error::Unknown)?,
            ));
        }
    }
    for (table, name, columns) in UNIQUE_INDEXES {
        let mut actual = indexes
            .remove(&(table.to_string(), name.to_string()))
            .ok_or(Error::Mismatch)?;
        actual.sort();
        let expected: Vec<_> = columns
            .iter()
            .enumerate()
            .map(|(i, c)| ((i + 1) as u64, c.to_string()))
            .collect();
        if actual != expected {
            return Err(Error::Mismatch);
        }
    }
    Ok(())
}

async fn verify_foreign_keys(
    tx: &mut Transaction<'_, MySql>,
) -> Result<(), IdentityCreationSchemaError> {
    use IdentityCreationSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(k.CONSTRAINT_NAME AS CHAR) AS fk,CAST(k.COLUMN_NAME AS CHAR) AS col,CAST(k.REFERENCED_TABLE_NAME AS CHAR) AS target,CAST(k.REFERENCED_COLUMN_NAME AS CHAR) AS target_col,k.ORDINAL_POSITION,CAST(r.UPDATE_RULE AS CHAR) AS update_rule,CAST(r.DELETE_RULE AS CHAR) AS delete_rule FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME WHERE k.TABLE_SCHEMA=DATABASE() AND k.TABLE_NAME='unified_auth_identity_creation' AND k.REFERENCED_TABLE_NAME IS NOT NULL")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let mut actual = BTreeMap::<String, Vec<(u64, String, String, String)>>::new();
    for row in rows {
        if row
            .try_get::<String, _>("update_rule")
            .map_err(|_| Error::Unknown)?
            != "RESTRICT"
            || row
                .try_get::<String, _>("delete_rule")
                .map_err(|_| Error::Unknown)?
                != "RESTRICT"
        {
            return Err(Error::Mismatch);
        }
        actual
            .entry(row.try_get("fk").map_err(|_| Error::Unknown)?)
            .or_default()
            .push((
                row.try_get("ORDINAL_POSITION")
                    .map_err(|_| Error::Unknown)?,
                row.try_get("col").map_err(|_| Error::Unknown)?,
                row.try_get("target").map_err(|_| Error::Unknown)?,
                row.try_get("target_col").map_err(|_| Error::Unknown)?,
            ));
    }
    if actual.len() != FOREIGN_KEYS.len() {
        return Err(Error::Mismatch);
    }
    for (name, target, cols) in FOREIGN_KEYS {
        let mut got = actual.remove(*name).ok_or(Error::Mismatch)?;
        got.sort();
        let expected: Vec<_> = cols
            .iter()
            .enumerate()
            .map(|(i, (a, b))| {
                (
                    (i + 1) as u64,
                    a.to_string(),
                    target.to_string(),
                    b.to_string(),
                )
            })
            .collect();
        if got != expected {
            return Err(Error::Mismatch);
        }
    }
    Ok(())
}

fn normalized_check(value: &str) -> String {
    // Never normalize grouping or string contents: changing either can make a
    // weaker CHECK look equivalent. Escaped literals are outside this fixed
    // contract and must fail closed.
    if value.contains('\\') {
        return value.to_owned();
    }
    let mut quoted = false;
    let mut out = String::new();
    for c in value.chars() {
        if c == '\'' {
            quoted = !quoted;
            out.push(c);
        } else if quoted {
            out.push(c);
        } else if !c.is_ascii_whitespace() && c != '`' {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

async fn verify_checks(tx: &mut Transaction<'_, MySql>) -> Result<(), IdentityCreationSchemaError> {
    use IdentityCreationSchemaError as Error;
    let rows = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name, CAST(t.ENFORCED AS CHAR) AS enforced, CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_identity_creation') AND t.CONSTRAINT_TYPE='CHECK'")
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let actual: BTreeMap<String, String> = rows
        .into_iter()
        .map(|row| {
            if row
                .try_get::<String, _>("enforced")
                .map_err(|_| Error::Unknown)?
                != "YES"
            {
                return Err(Error::Mismatch);
            }
            Ok((
                row.try_get("name").map_err(|_| Error::Unknown)?,
                normalized_check(
                    &row.try_get::<String, _>("clause")
                        .map_err(|_| Error::Unknown)?,
                ),
            ))
        })
        .collect::<Result<_, Error>>()?;
    let expected = BTreeMap::from([
        (
            "ck_unified_identity_create_request".to_owned(),
            "(request_digest<>repeat(char(0),32))".to_owned(),
        ),
        (
            "ck_unified_identity_create_decision".to_owned(),
            "(decision_digest<>repeat(char(0),32))".to_owned(),
        ),
        (
            "ck_unified_identity_create_time".to_owned(),
            "(created_at>0)".to_owned(),
        ),
    ]);
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}
