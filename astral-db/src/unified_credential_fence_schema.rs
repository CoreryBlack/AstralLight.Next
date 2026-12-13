//! Strict startup checks for the additive credential-fence schema.
//! Metadata visibility, DDL control and writer fencing must be established
//! independently; schema shape is not an authorization or delivery receipt.

use crate::{
    unified_schema_check::normalize_check,
    unified_session_operation_schema::SessionOperationSchemaError as Error,
    UnifiedDatabaseAuthority,
};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const TABLES: &str = "'unified_auth_credential_fence_intent','unified_auth_credential_fence_outbox','unified_auth_credential_fence_inbox'";

pub async fn verify_credential_fence_schema(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<(), Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        crate::unified_session_operation_schema::verify_session_operation_schema_v2(
            pool, authority, timeout,
        )
        .await?;
        verify_fence(pool, authority).await
    })
    .await
    .map_err(|_| Error::Unknown)?
}

async fn verify_fence(pool: &MySqlPool, authority: &UnifiedDatabaseAuthority) -> Result<(), Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    columns(&mut tx)
        .await
        .map_err(|error| phase("columns", error))?;
    indexes(&mut tx)
        .await
        .map_err(|error| phase("indexes", error))?;
    foreign_keys(&mut tx)
        .await
        .map_err(|error| phase("foreign_keys", error))?;
    checks(&mut tx)
        .await
        .map_err(|error| phase("checks", error))?;
    let query = format!(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ({TABLES})"
    );
    let triggers: i64 = sqlx::query_scalar(&query)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if triggers != 0 {
        return Err(Error::Mismatch);
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)
}

fn phase(phase: &'static str, error: Error) -> Error {
    tracing::warn!(phase, error = ?error, "credential fence schema verification failed");
    error
}

async fn columns(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let query = format!(
        "SELECT CAST(TABLE_NAME AS CHAR) AS name,CAST(ENGINE AS CHAR) AS engine FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND TABLE_NAME IN ({TABLES})"
    );
    let mut found = BTreeSet::new();
    for row in sqlx::query(&query)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?
    {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let engine: Option<String> = row.try_get("engine").map_err(|_| Error::Unknown)?;
        if engine.as_deref() != Some("InnoDB") || !found.insert(name) {
            return Err(Error::Mismatch);
        }
    }
    if found
        != [
            "unified_auth_credential_fence_intent",
            "unified_auth_credential_fence_outbox",
            "unified_auth_credential_fence_inbox",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    {
        return Err(Error::Mismatch);
    }
    let query = format!(
        "SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(COLUMN_NAME AS CHAR) AS col,CAST(COLUMN_TYPE AS CHAR) AS typ,CAST(IS_NULLABLE AS CHAR) AS nullable,CAST(COLLATION_NAME AS CHAR) AS collation_name,CAST(EXTRA AS CHAR) AS extra,CAST(COLUMN_DEFAULT AS CHAR) AS default_value,CAST(GENERATION_EXPRESSION AS CHAR) AS generation_expression FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES})"
    );
    let mut actual = BTreeSet::new();
    for row in sqlx::query(&query)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?
    {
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
            || generation.as_deref().is_some_and(|v| !v.is_empty())
            || !actual.insert(format!(
                "{table}|{column}|{typ}|{nullable}|{}",
                collation.unwrap_or_default()
            ))
        {
            return Err(Error::Mismatch);
        }
    }
    let mut expected = BTreeSet::new();
    for (table, specs) in [
        (
            "unified_auth_credential_fence_intent",
            &[
                ("operation_id", "binary(16)", "NO", ""),
                ("wire_sha256", "binary(32)", "NO", ""),
            ][..],
        ),
        (
            "unified_auth_credential_fence_outbox",
            &[
                ("message_id", "binary(16)", "NO", ""),
                ("wire_envelope", "mediumblob", "NO", ""),
                ("wire_sha256", "binary(32)", "NO", ""),
                ("delivery_state", "varchar(16)", "NO", "ascii_bin"),
                ("lease_owner", "varbinary(255)", "YES", ""),
                ("lease_token", "binary(16)", "YES", ""),
                ("lease_generation", "bigint unsigned", "NO", ""),
                ("lease_until", "bigint", "YES", ""),
                ("attempt_count", "int unsigned", "NO", ""),
                ("available_at", "bigint", "NO", ""),
            ][..],
        ),
        (
            "unified_auth_credential_fence_inbox",
            &[
                ("node_region", "varbinary(64)", "NO", ""),
                ("node_id", "varbinary(128)", "NO", ""),
                ("message_id", "binary(16)", "NO", ""),
                ("wire_sha256", "binary(32)", "NO", ""),
                ("receipt_state", "varchar(16)", "NO", "ascii_bin"),
                ("lease_owner", "varbinary(255)", "YES", ""),
                ("lease_token", "binary(16)", "YES", ""),
                ("lease_generation", "bigint unsigned", "NO", ""),
                ("lease_until", "bigint", "YES", ""),
                ("attempt_count", "int unsigned", "NO", ""),
                ("received_at", "bigint", "NO", ""),
                ("applied_at", "bigint", "YES", ""),
            ][..],
        ),
    ] {
        for &(name, typ, nullable, collation) in specs {
            expected.insert(format!("{table}|{name}|{typ}|{nullable}|{collation}"));
        }
    }
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn indexes(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let query = format!(
        "SELECT CAST(TABLE_NAME AS CHAR) AS tbl,CAST(INDEX_NAME AS CHAR) AS idx,CAST(NON_UNIQUE AS SIGNED) AS non_unique,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS col,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS idx_type,CAST(IS_VISIBLE AS CHAR) AS visible FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES})"
    );
    let rows = sqlx::query(&query)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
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
        "unified_auth_credential_fence_intent|PRIMARY|0|1|operation_id",
        "unified_auth_credential_fence_outbox|PRIMARY|0|1|message_id",
        "unified_auth_credential_fence_outbox|ix_unified_cred_fence_outbox_work|1|1|delivery_state",
        "unified_auth_credential_fence_outbox|ix_unified_cred_fence_outbox_work|1|2|available_at",
        "unified_auth_credential_fence_outbox|ix_unified_cred_fence_outbox_work|1|3|message_id",
        "unified_auth_credential_fence_outbox|ix_unified_cred_fence_outbox_recovery|1|1|delivery_state",
        "unified_auth_credential_fence_outbox|ix_unified_cred_fence_outbox_recovery|1|2|lease_until",
        "unified_auth_credential_fence_outbox|ix_unified_cred_fence_outbox_recovery|1|3|message_id",
        "unified_auth_credential_fence_inbox|PRIMARY|0|1|node_region",
        "unified_auth_credential_fence_inbox|PRIMARY|0|2|node_id",
        "unified_auth_credential_fence_inbox|PRIMARY|0|3|message_id",
        "unified_auth_credential_fence_inbox|ix_unified_cred_fence_inbox_recovery|1|1|node_region",
        "unified_auth_credential_fence_inbox|ix_unified_cred_fence_inbox_recovery|1|2|node_id",
        "unified_auth_credential_fence_inbox|ix_unified_cred_fence_inbox_recovery|1|3|receipt_state",
        "unified_auth_credential_fence_inbox|ix_unified_cred_fence_inbox_recovery|1|4|lease_until",
        "unified_auth_credential_fence_inbox|fk_unified_cred_fence_inbox_source|1|1|message_id",
    ].into_iter().map(str::to_owned).collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn foreign_keys(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let query = format!(
        "SELECT CAST(k.TABLE_NAME AS CHAR) AS tbl,CAST(k.CONSTRAINT_NAME AS CHAR) AS name,k.ORDINAL_POSITION,CAST(k.COLUMN_NAME AS CHAR) AS col,CAST(k.REFERENCED_TABLE_NAME AS CHAR) AS ref_table,CAST(k.REFERENCED_COLUMN_NAME AS CHAR) AS ref_col,CAST(r.UPDATE_RULE AS CHAR) AS update_rule,CAST(r.DELETE_RULE AS CHAR) AS delete_rule FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME WHERE k.TABLE_SCHEMA=DATABASE() AND k.TABLE_NAME IN ({TABLES}) AND k.REFERENCED_TABLE_NAME IS NOT NULL"
    );
    let rows = sqlx::query(&query)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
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
        "unified_auth_credential_fence_intent|fk_unified_cred_fence_intent_source|1|operation_id|unified_auth_credential_revocation|operation_id|RESTRICT|RESTRICT",
        "unified_auth_credential_fence_outbox|fk_unified_cred_fence_source|1|message_id|unified_auth_credential_revocation|operation_id|RESTRICT|RESTRICT",
        "unified_auth_credential_fence_outbox|fk_unified_cred_fence_outbox_intent|1|message_id|unified_auth_credential_fence_intent|operation_id|RESTRICT|RESTRICT",
        "unified_auth_credential_fence_inbox|fk_unified_cred_fence_inbox_source|1|message_id|unified_auth_credential_fence_outbox|message_id|RESTRICT|RESTRICT",
    ].into_iter().map(str::to_owned).collect();
    if actual != expected {
        return Err(Error::Mismatch);
    }
    Ok(())
}

async fn checks(tx: &mut Transaction<'_, MySql>) -> Result<(), Error> {
    let query = format!(
        "SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(t.ENFORCED AS CHAR) AS enforced,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ({TABLES}) AND t.CONSTRAINT_TYPE='CHECK'"
    );
    let mut actual = BTreeMap::new();
    for row in sqlx::query(&query)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?
    {
        let name: String = row.try_get("name").map_err(|_| Error::Unknown)?;
        let enforced: String = row.try_get("enforced").map_err(|_| Error::Unknown)?;
        let clause: String = row.try_get("clause").map_err(|_| Error::Unknown)?;
        if enforced != "YES"
            || actual
                .insert(name, normalize_check(&clause).ok_or(Error::Mismatch)?)
                .is_some()
        {
            return Err(Error::Mismatch);
        }
    }
    let outbox_generation = "(((lease_generation = 0) and (attempt_count = 0) and (lease_token is null) and (delivery_state = 'PENDING')) or ((lease_generation > 0) and (lease_generation = attempt_count) and (attempt_count <= 8) and (lease_token is not null) and (lease_token <> 0x00000000000000000000000000000000)))";
    let inbox_generation = "(((lease_generation = 0) and (attempt_count = 0) and (lease_token is null) and (receipt_state = 'PENDING')) or ((lease_generation > 0) and (lease_generation = attempt_count) and (attempt_count <= 8) and (lease_token is not null) and (lease_token <> 0x00000000000000000000000000000000)))";
    let expressions = [
        (
            "ck_unified_cred_fence_intent_ids",
            "((operation_id <> 0x00000000000000000000000000000000) and (wire_sha256 <> 0x0000000000000000000000000000000000000000000000000000000000000000))",
        ),
        (
            "ck_unified_cred_fence_outbox_ids",
            "((message_id <> 0x00000000000000000000000000000000) and (wire_sha256 <> 0x0000000000000000000000000000000000000000000000000000000000000000))",
        ),
        (
            "ck_unified_cred_fence_outbox_wire",
            "(length(wire_envelope) between 1 and 65536)",
        ),
        (
            "ck_unified_cred_fence_outbox_state",
            "(delivery_state in ('PENDING','LEASED','SENDING','DELIVERED','IN_DOUBT','QUARANTINED'))",
        ),
        (
            "ck_unified_cred_fence_outbox_lease",
            "(((delivery_state in ('LEASED','SENDING')) and (lease_owner is not null) and (length(lease_owner) between 1 and 255) and (lease_token is not null) and (lease_token <> 0x00000000000000000000000000000000) and (lease_until is not null) and (lease_until > 0)) or ((delivery_state <> 'LEASED') and (delivery_state <> 'SENDING') and (lease_owner is null) and (lease_until is null)))",
        ),
        ("ck_unified_cred_fence_outbox_generation", outbox_generation),
        ("ck_unified_cred_fence_outbox_time", "(available_at > 0)"),
        (
            "ck_unified_cred_fence_inbox_ids",
            "((length(node_region) between 1 and 64) and (length(node_id) between 1 and 128) and (message_id <> 0x00000000000000000000000000000000) and (wire_sha256 <> 0x0000000000000000000000000000000000000000000000000000000000000000))",
        ),
        (
            "ck_unified_cred_fence_inbox_state",
            "(receipt_state in ('PENDING','PROCESSING','APPLIED','QUARANTINED'))",
        ),
        (
            "ck_unified_cred_fence_inbox_lease",
            "(((receipt_state = 'PROCESSING') and (lease_owner is not null) and (length(lease_owner) between 1 and 255) and (lease_token is not null) and (lease_token <> 0x00000000000000000000000000000000) and (lease_until is not null) and (lease_until > 0)) or ((receipt_state <> 'PROCESSING') and (lease_owner is null) and (lease_until is null)))",
        ),
        ("ck_unified_cred_fence_inbox_generation", inbox_generation),
        (
            "ck_unified_cred_fence_inbox_applied",
            "(((receipt_state = 'APPLIED') and (applied_at is not null) and (applied_at >= received_at)) or ((receipt_state <> 'APPLIED') and (applied_at is null)))",
        ),
        ("ck_unified_cred_fence_inbox_time", "(received_at > 0)"),
    ];
    let mut expected = BTreeMap::new();
    for (name, clause) in expressions {
        expected.insert(
            name.to_owned(),
            normalize_check(clause).ok_or(Error::Mismatch)?,
        );
    }
    if actual != expected {
        let changed: Vec<_> = expected
            .iter()
            .filter_map(|(name, clause)| (actual.get(name) != Some(clause)).then_some(name))
            .collect();
        let extra: Vec<_> = actual
            .keys()
            .filter(|name| !expected.contains_key(*name))
            .collect();
        tracing::warn!(?changed, ?extra, "credential fence CHECK metadata differs");
        return Err(Error::Mismatch);
    }
    Ok(())
}
