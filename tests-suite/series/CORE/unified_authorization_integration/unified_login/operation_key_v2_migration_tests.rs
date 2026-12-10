//! Fresh-schema migration checks; existing operations require offline handling.

use super::*;

const OPERATION_V2_SQL: &str = include_str!(
    "../../../../../astral-db/unified-migrations/20261209000010_unified_credential_operation_identity.sql"
);
const SESSION_SQL: &[u8] = include_bytes!(
    "../../../../../astral-db/unified-migrations/20261208000003_unified_session_operation_identity.sql"
);
const CREDENTIAL_SQL: &[u8] = include_bytes!(
    "../../../../../astral-db/unified-migrations/20261209000009_unified_credential_revocation.sql"
);

fn routine() -> String {
    let body = OPERATION_V2_SQL
        .split_once("DELIMITER $$\n")
        .unwrap()
        .1
        .split_once("END$$\nDELIMITER ;")
        .unwrap()
        .0;
    format!("{body}END")
}

async fn set_variables(connection: &mut sqlx::pool::PoolConnection<sqlx::MySql>, base_hash: &str) {
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let server = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    sqlx::query("SET @unified_expected_database=?, @unified_expected_server_uuid=?, @unified_run_id=?, @unified_artifact_sha256=?, @unified_base_artifact_sha256=?, @unified_session_op_artifact_sha256=?, @unified_credential_artifact_sha256=?, @unified_approval_ref=?, @unified_backup_ref=?, @unified_recovery_ref=?")
        .bind(database)
        .bind(server)
        .bind(run)
        .bind(hex::encode(Sha256::digest(OPERATION_V2_SQL.as_bytes())))
        .bind(base_hash)
        .bind(hex::encode(Sha256::digest(SESSION_SQL)))
        .bind(hex::encode(Sha256::digest(CREDENTIAL_SQL)))
        .bind("isolated-rehearsal")
        .bind("disposable-empty")
        .bind("discard-container")
        .execute(&mut **connection)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded base+03+09 empty run-owned MySQL 8 schema"]
async fn operation_key_v2_refuses_existing_operations_then_validates_empty_upgrade() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .try_init();
    let pool = isolated_pool().await;
    let authority = test_authority();
    let base = env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap();
    let mut connection = pool.acquire().await.unwrap();
    set_variables(&mut connection, &base).await;
    sqlx::raw_sql(&routine())
        .execute(&mut *connection)
        .await
        .unwrap();
    let call = "CALL unified_credential_op_migrate_20261209000010()";

    let existing = id();
    let user = id();
    sqlx::query("INSERT INTO unified_auth_session_operation_key (operation_id,operation_kind,user_id,created_at) VALUES (?,'LOGIN',?,CAST(UNIX_TIMESTAMP() AS SIGNED))")
        .bind(existing.as_bytes().as_slice())
        .bind(user.as_bytes().as_slice())
        .execute(&mut *connection)
        .await
        .unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    let markers: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='unified_auth_credential_op_schema_run'")
        .fetch_one(&mut *connection).await.unwrap();
    let keys: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_session_operation_key WHERE operation_id=?")
        .bind(existing.as_bytes().as_slice()).fetch_one(&mut *connection).await.unwrap();
    assert_eq!((markers, keys), (0, 1));

    // The row belongs solely to this disposable test schema.
    sqlx::query("DELETE FROM unified_auth_session_operation_key WHERE operation_id=?")
        .bind(existing.as_bytes().as_slice())
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql(call).execute(&mut *connection).await.unwrap();
    let state: Vec<u8> =
        sqlx::query_scalar("SELECT run_state FROM unified_auth_credential_op_schema_run")
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(state, b"APPLIED");
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    sqlx::raw_sql("DROP PROCEDURE unified_credential_op_migrate_20261209000010")
        .execute(&mut *connection)
        .await
        .unwrap();
    drop(connection);
    assert_eq!(
        astral_db::unified_session_operation_schema::verify_session_operation_schema_v2(
            &pool, &authority, DEADLINE,
        )
        .await,
        Ok(())
    );
}
