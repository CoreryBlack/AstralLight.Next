//! Prepare the credential operation schema in a disposable process-test DB.

use super::*;

const SESSION_SQL: &str = include_str!(
    "../../../../astral-db/unified-migrations/20261208000003_unified_session_operation_identity.sql"
);
const CREDENTIAL_SQL: &str = include_str!(
    "../../../../astral-db/unified-migrations/20261209000009_unified_credential_revocation.sql"
);
const OPERATION_V2_SQL: &str = include_str!(
    "../../../../astral-db/unified-migrations/20261209000010_unified_credential_operation_identity.sql"
);
const FENCE_SQL: &str = include_str!(
    "../../../../astral-db/unified-migrations/20261209000011_unified_credential_fence.sql"
);

/// Call only after the guarded base and 03 schema have been installed, and
/// before any session operation is executed in this disposable database.
pub(super) async fn migrate(pool: &MySqlPool) {
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("SET @unified_expected_database=?, @unified_expected_server_uuid=?, @unified_run_id=?, @unified_artifact_sha256=?, @unified_base_artifact_sha256=?, @unified_session_op_artifact_sha256=?, @unified_credential_artifact_sha256=?, @unified_approval_ref=?, @unified_backup_ref=?, @unified_recovery_ref=?")
        .bind(env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
        .bind(env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap())
        .bind(env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap())
        .bind(hex::encode(Sha256::digest(CREDENTIAL_SQL.as_bytes())))
        .bind(env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap())
        .bind(hex::encode(Sha256::digest(SESSION_SQL.as_bytes())))
        .bind(hex::encode(Sha256::digest(CREDENTIAL_SQL.as_bytes())))
        .bind("isolated-rehearsal")
        .bind("disposable-empty")
        .bind("discard-container")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql(CREDENTIAL_SQL)
        .execute(&mut *connection)
        .await
        .unwrap();

    sqlx::query("SET @unified_artifact_sha256=?")
        .bind(hex::encode(Sha256::digest(OPERATION_V2_SQL.as_bytes())))
        .execute(&mut *connection)
        .await
        .unwrap();
    let body = OPERATION_V2_SQL
        .split_once("DELIMITER $$\n")
        .unwrap()
        .1
        .split_once("END$$\nDELIMITER ;")
        .unwrap()
        .0;
    sqlx::raw_sql(&format!("{body}END"))
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql("CALL unified_credential_op_migrate_20261209000010()")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql("DROP PROCEDURE unified_credential_op_migrate_20261209000010")
        .execute(&mut *connection)
        .await
        .unwrap();

    sqlx::query("SET @unified_artifact_sha256=?, @unified_credential_op_artifact_sha256=?")
        .bind(hex::encode(Sha256::digest(FENCE_SQL.as_bytes())))
        .bind(hex::encode(Sha256::digest(OPERATION_V2_SQL.as_bytes())))
        .execute(&mut *connection)
        .await
        .unwrap();
    let body = FENCE_SQL
        .split_once("DELIMITER $$\n")
        .unwrap()
        .1
        .split_once("END$$\nDELIMITER ;")
        .unwrap()
        .0;
    sqlx::raw_sql(&format!("{body}END"))
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql("CALL unified_credential_fence_migrate_20261209000011()")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql("DROP PROCEDURE unified_credential_fence_migrate_20261209000011")
        .execute(&mut *connection)
        .await
        .unwrap();
}
