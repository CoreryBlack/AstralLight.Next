//! Exercise migration preflight only on a disposable base+03+09+10 writer.
use super::*;

const FENCE_SQL: &str = include_str!(
    "../../../../../astral-db/unified-migrations/20261209000011_unified_credential_fence.sql"
);
const CREDENTIAL_SQL: &[u8] = include_bytes!(
    "../../../../../astral-db/unified-migrations/20261209000009_unified_credential_revocation.sql"
);
const OPERATION_SQL: &[u8] = include_bytes!(
    "../../../../../astral-db/unified-migrations/20261209000010_unified_credential_operation_identity.sql"
);

#[tokio::test]
#[ignore = "requires a fresh guarded MySQL 8 schema with base+03+09+10 and no migration 11"]
async fn credential_fence_migration_refuses_collisions_and_existing_revocations() {
    let f = fixture().await;
    let mut connection = f.pool.acquire().await.unwrap();
    sqlx::query("SET @unified_expected_database=?, @unified_expected_server_uuid=?, @unified_run_id=?, @unified_artifact_sha256=?, @unified_base_artifact_sha256=?, @unified_credential_artifact_sha256=?, @unified_credential_op_artifact_sha256=?, @unified_approval_ref=?, @unified_backup_ref=?, @unified_recovery_ref=?")
        .bind(env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
        .bind(env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap())
        .bind(env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap())
        .bind(hex::encode(Sha256::digest(FENCE_SQL.as_bytes())))
        .bind(env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap())
        .bind(hex::encode(Sha256::digest(CREDENTIAL_SQL)))
        .bind(hex::encode(Sha256::digest(OPERATION_SQL)))
        .bind("isolated-rehearsal").bind("disposable-empty").bind("discard-container")
        .execute(&mut *connection).await.unwrap();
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
    let call = "CALL unified_credential_fence_migrate_20261209000011()";
    let wrong = "astral_rehearsal_wrong_target";
    sqlx::query("SET @unified_expected_database=?")
        .bind(wrong)
        .execute(&mut *connection)
        .await
        .unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    sqlx::query("SET @unified_expected_database=?")
        .bind(env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TABLE unified_rehearsal_cred_collision (n INT NOT NULL, CONSTRAINT ck_unified_cred_fence_outbox_ids CHECK (n>0)) ENGINE=InnoDB")
        .execute(&mut *connection).await.unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    let tables: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_credential_fence_schema_run','unified_auth_credential_fence_intent','unified_auth_credential_fence_outbox','unified_auth_credential_fence_inbox')")
        .fetch_one(&mut *connection).await.unwrap();
    assert_eq!(tables, 0);
    sqlx::raw_sql("DROP TABLE unified_rehearsal_cred_collision")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TABLE unified_rehearsal_cred_collision (n INT NOT NULL, CONSTRAINT ck_unified_cred_fence_intent_ids CHECK (n>0)) ENGINE=InnoDB")
        .execute(&mut *connection).await.unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    let tables: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_credential_fence_schema_run','unified_auth_credential_fence_intent','unified_auth_credential_fence_outbox','unified_auth_credential_fence_inbox')")
        .fetch_one(&mut *connection).await.unwrap();
    assert_eq!(tables, 0);
    sqlx::raw_sql("DROP TABLE unified_rehearsal_cred_collision")
        .execute(&mut *connection)
        .await
        .unwrap();
    let operation = id();
    sqlx::query("INSERT INTO unified_auth_credential_revocation (operation_id,kind,user_id,credential_id,actor_session_id,previous_refresh_token_id,previous_generation,new_generation,revoked_sessions,revoked_families,revoked_access_tokens,revoked_refresh_tokens,request_digest,committed_at) VALUES (?,'CREDENTIAL_REVOKE',?,?,?,?,1,2,1,1,0,0,?,UNIX_TIMESTAMP())")
        .bind(operation.as_bytes().as_slice()).bind(f.identity.user_id.as_bytes().as_slice()).bind(f.credential.as_bytes().as_slice()).bind(id().as_bytes().as_slice()).bind(id().as_bytes().as_slice()).bind([2u8;32].as_slice())
        .execute(&mut *connection).await.unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    let tables: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_credential_fence_schema_run','unified_auth_credential_fence_intent','unified_auth_credential_fence_outbox','unified_auth_credential_fence_inbox')")
        .fetch_one(&mut *connection).await.unwrap();
    assert_eq!(tables, 0);
    sqlx::query("DELETE FROM unified_auth_credential_revocation WHERE operation_id=?")
        .bind(operation.as_bytes().as_slice())
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql(call).execute(&mut *connection).await.unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    sqlx::raw_sql("DROP PROCEDURE unified_credential_fence_migrate_20261209000011")
        .execute(&mut *connection)
        .await
        .unwrap();
    drop(connection);
    assert_eq!(
        astral_db::unified_credential_fence_schema::verify_credential_fence_schema(
            &f.pool,
            &test_authority(),
            CAPTURE_DEADLINE
        )
        .await,
        Ok(())
    );
}
