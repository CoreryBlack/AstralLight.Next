//! Read-only host claim schema preflight. Metadata visibility is an external
//! deployment obligation; an empty metadata result is not proof of privilege.

use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::{actual_count, SdkHostClaimError as Error, MAX_CLAIMS};
use crate::UnifiedDatabaseAuthority;

const ARTIFACT: &[u8] =
    include_bytes!("../../sdk-host-migrations/20261210000001_sdk_host_claim.sql");
const TABLES: &str = "'sdk_host_claim','sdk_host_claim_control'";

pub(super) async fn verify(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    app: &str,
    timeout: Duration,
) -> Result<(), Error> {
    tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection).await.map_err(|_| Error::Unknown)?;
        let mut tx = connection.begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await.map_err(|_| Error::Unknown)?;
        authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        let tables = sqlx::query(&format!("SELECT CAST(TABLE_NAME AS CHAR) AS TABLE_NAME,CAST(ENGINE AS CHAR) AS ENGINE,CAST(TABLE_TYPE AS CHAR) AS TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES}) ORDER BY TABLE_NAME"))
            .fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if tables.len()!=2 { return Err(Error::Unknown); }
        for (row, expected) in tables.iter().zip(["sdk_host_claim", "sdk_host_claim_control"]) {
            let name: String = row.try_get("TABLE_NAME").map_err(|_| Error::Unknown)?;
            let engine: Option<String> = row.try_get("ENGINE").map_err(|_| Error::Unknown)?;
            let kind: String = row.try_get("TABLE_TYPE").map_err(|_| Error::Unknown)?;
            if name!=expected || engine.as_deref()!=Some("InnoDB") || kind!="BASE TABLE" { return Err(Error::Unknown); }
        }
        let columns = sqlx::query(&format!("SELECT CAST(TABLE_NAME AS CHAR) AS TABLE_NAME,CAST(COLUMN_NAME AS CHAR) AS COLUMN_NAME,CAST(DATA_TYPE AS CHAR) AS DATA_TYPE,CAST(COLUMN_TYPE AS CHAR) AS COLUMN_TYPE,CAST(CHARACTER_MAXIMUM_LENGTH AS UNSIGNED) AS CHARACTER_MAXIMUM_LENGTH,CAST(IS_NULLABLE AS CHAR) AS IS_NULLABLE,CAST(EXTRA AS CHAR) AS EXTRA FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES}) ORDER BY TABLE_NAME,ORDINAL_POSITION"))
            .fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
        let expected = [
            ("sdk_host_claim","operation_id","varbinary",Some(64_u64)),
            ("sdk_host_claim","operation_digest","binary",Some(32)),
            ("sdk_host_claim","request_digest","binary",Some(32)),
            ("sdk_host_claim","recorded_at","bigint",None),
            ("sdk_host_claim_control","singleton_id","tinyint",None),
            ("sdk_host_claim_control","app_id","varbinary",Some(64)),
            ("sdk_host_claim_control","server_uuid","varbinary",Some(64)),
            ("sdk_host_claim_control","database_name","varbinary",Some(64)),
            ("sdk_host_claim_control","artifact_sha256","binary",Some(32)),
            ("sdk_host_claim_control","run_id","varbinary",Some(64)),
            ("sdk_host_claim_control","approval_ref","varbinary",Some(512)),
            ("sdk_host_claim_control","backup_ref","varbinary",Some(512)),
            ("sdk_host_claim_control","recovery_ref","varbinary",Some(512)),
            ("sdk_host_claim_control","claim_count","int",None),
        ];
        if columns.len()!=expected.len() { return Err(Error::Unknown); }
        for (row, (table,name,datatype,length)) in columns.iter().zip(expected) {
            let table_actual: String = row.try_get("TABLE_NAME").map_err(|_| Error::Unknown)?;
            let name_actual: String = row.try_get("COLUMN_NAME").map_err(|_| Error::Unknown)?;
            let data_actual: String = row.try_get("DATA_TYPE").map_err(|_| Error::Unknown)?;
            let column_type: String = row.try_get("COLUMN_TYPE").map_err(|_| Error::Unknown)?;
            let length_actual: Option<u64> = row.try_get("CHARACTER_MAXIMUM_LENGTH").map_err(|_| Error::Unknown)?;
            let nullable: String = row.try_get("IS_NULLABLE").map_err(|_| Error::Unknown)?;
            let extra: String = row.try_get("EXTRA").map_err(|_| Error::Unknown)?;
            if table_actual!=table || name_actual!=name || data_actual!=datatype || length_actual!=length
                || nullable!="NO" || !extra.is_empty()
                || (matches!(name, "singleton_id" | "claim_count") && !column_type.ends_with(" unsigned")) { return Err(Error::Unknown); }
        }
        let indexes = sqlx::query(&format!("SELECT CAST(TABLE_NAME AS CHAR) AS TABLE_NAME,CAST(INDEX_NAME AS CHAR) AS INDEX_NAME,CAST(NON_UNIQUE AS SIGNED) AS NON_UNIQUE,SEQ_IN_INDEX,CAST(COLUMN_NAME AS CHAR) AS COLUMN_NAME,SUB_PART,CAST(INDEX_TYPE AS CHAR) AS INDEX_TYPE,CAST(IS_VISIBLE AS CHAR) AS IS_VISIBLE FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES}) ORDER BY TABLE_NAME,INDEX_NAME,SEQ_IN_INDEX"))
            .fetch_all(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if indexes.len()!=2 { return Err(Error::Unknown); }
        for (row,(table,column)) in indexes.iter().zip([("sdk_host_claim","operation_id"),("sdk_host_claim_control","singleton_id")]) {
            let actual_table: String = row.try_get("TABLE_NAME").map_err(|_| Error::Unknown)?;
            let name: String = row.try_get("INDEX_NAME").map_err(|_| Error::Unknown)?;
            let non_unique: i64 = row.try_get("NON_UNIQUE").map_err(|_| Error::Unknown)?;
            let sequence: u64 = row.try_get("SEQ_IN_INDEX").map_err(|_| Error::Unknown)?;
            let actual_column: Option<String> = row.try_get("COLUMN_NAME").map_err(|_| Error::Unknown)?;
            let prefix: Option<u64> = row.try_get("SUB_PART").map_err(|_| Error::Unknown)?;
            let index_type: String = row.try_get("INDEX_TYPE").map_err(|_| Error::Unknown)?;
            let visible: String = row.try_get("IS_VISIBLE").map_err(|_| Error::Unknown)?;
            if actual_table!=table || name!="PRIMARY" || non_unique!=0 || sequence!=1
                || actual_column.as_deref()!=Some(column) || prefix.is_some()
                || index_type!="BTREE" || visible!="YES" { return Err(Error::Unknown); }
        }
        let triggers: i64 = sqlx::query_scalar(&format!("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE IN ({TABLES})"))
            .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
        let foreign_keys: i64 = sqlx::query_scalar(&format!("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE (CONSTRAINT_SCHEMA=DATABASE() AND TABLE_NAME IN ({TABLES})) OR (UNIQUE_CONSTRAINT_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IN ({TABLES}))"))
            .fetch_one(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if triggers!=0 || foreign_keys!=0 { return Err(Error::Unknown); }
        let count = check_control(&mut tx, authority, app, false).await?;
        if actual_count(&mut tx).await? != count { return Err(Error::Unknown); }
        authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(())
    }).await.unwrap_or(Err(Error::Unknown))
}

pub(super) async fn check_control(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    app: &str,
    lock: bool,
) -> Result<u32, Error> {
    let sql = if lock {
        "SELECT singleton_id,app_id,server_uuid,database_name,artifact_sha256,run_id,approval_ref,backup_ref,recovery_ref,claim_count FROM sdk_host_claim_control LIMIT 2 FOR UPDATE"
    } else {
        "SELECT singleton_id,app_id,server_uuid,database_name,artifact_sha256,run_id,approval_ref,backup_ref,recovery_ref,claim_count FROM sdk_host_claim_control LIMIT 2"
    };
    let rows = sqlx::query(sql)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if rows.len() != 1 {
        return Err(Error::Unknown);
    }
    let row = &rows[0];
    let singleton: u8 = row.try_get("singleton_id").map_err(|_| Error::Unknown)?;
    let actual_app: Vec<u8> = row.try_get("app_id").map_err(|_| Error::Unknown)?;
    let server: Vec<u8> = row.try_get("server_uuid").map_err(|_| Error::Unknown)?;
    let database: Vec<u8> = row.try_get("database_name").map_err(|_| Error::Unknown)?;
    let artifact: Vec<u8> = row.try_get("artifact_sha256").map_err(|_| Error::Unknown)?;
    let run: Vec<u8> = row.try_get("run_id").map_err(|_| Error::Unknown)?;
    let approval: Vec<u8> = row.try_get("approval_ref").map_err(|_| Error::Unknown)?;
    let backup: Vec<u8> = row.try_get("backup_ref").map_err(|_| Error::Unknown)?;
    let recovery: Vec<u8> = row.try_get("recovery_ref").map_err(|_| Error::Unknown)?;
    let count: u32 = row.try_get("claim_count").map_err(|_| Error::Unknown)?;
    let digest: [u8; 32] = Sha256::digest(ARTIFACT).into();
    if singleton != 1
        || actual_app != app.as_bytes()
        || server != authority.server_id().to_string().as_bytes()
        || database != authority.database_name().as_bytes()
        || artifact != digest
        || count > MAX_CLAIMS
        || !(8..=64).contains(&run.len())
        || !run
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(b))
        || !run
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        || [approval, backup, recovery]
            .iter()
            .any(|value| !(8..=512).contains(&value.len()))
    {
        return Err(Error::Unknown);
    }
    Ok(count)
}
