//! Fresh-schema-only migration checks against the guarded disposable writer.

use super::*;

const SESSION_OPERATION_MIGRATION: &str = include_str!(
    "../../../../../astral-db/unified-migrations/20261208000003_unified_session_operation_identity.sql"
);

fn routine() -> String {
    let body = SESSION_OPERATION_MIGRATION
        .split_once("DELIMITER $$\n")
        .unwrap()
        .1
        .split_once("END$$\nDELIMITER ;")
        .unwrap()
        .0;
    format!("{body}END")
}

async fn set_variables(connection: &mut sqlx::pool::PoolConnection<sqlx::MySql>, base: &str) {
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let server = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let digest = hex::encode(Sha256::digest(SESSION_OPERATION_MIGRATION.as_bytes()));
    sqlx::query("SET @unified_expected_database=?, @unified_expected_server_uuid=?, @unified_run_id=?, @unified_artifact_sha256=?, @unified_base_artifact_sha256=?, @unified_approval_ref=?, @unified_backup_ref=?, @unified_recovery_ref=?")
        .bind(database)
        .bind(server)
        .bind(run)
        .bind(digest)
        .bind(base)
        .bind("isolated-rehearsal")
        .bind("disposable-empty")
        .bind("discard-container")
        .execute(&mut **connection)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, empty, run-owned MySQL 8 schema"]
async fn session_operation_migration_validates_target_and_unique_keys() {
    use astral_db::unified_session_operation::{
        claim_session_operation_in_tx, verify_session_operation_in_tx, SessionOperationClaim,
        SessionOperationError, SessionOperationKind,
    };

    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .try_init();
    let pool = isolated_pool().await;
    let base = env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap();
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let digest = hex::encode(Sha256::digest(SESSION_OPERATION_MIGRATION.as_bytes()));
    let mut connection = pool.acquire().await.unwrap();
    set_variables(&mut connection, &"00".repeat(32)).await;
    sqlx::raw_sql(&routine())
        .execute(&mut *connection)
        .await
        .unwrap();
    let call = "CALL unified_session_op_migrate_20261208000003()";
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    set_variables(&mut connection, &base).await;
    sqlx::query("SET @unified_expected_database=?")
        .bind("astral_rehearsal_wrong_target")
        .execute(&mut *connection)
        .await
        .unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    set_variables(&mut connection, &base).await;
    sqlx::raw_sql(call).execute(&mut *connection).await.unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *connection).await.is_err());
    let marker = sqlx::query("SELECT run_id,artifact_sha256,base_artifact_sha256,run_state FROM unified_auth_session_operation_schema_run")
        .fetch_one(&mut *connection).await.unwrap();
    assert_eq!(
        marker.try_get::<Vec<u8>, _>("run_id").unwrap(),
        run.as_bytes()
    );
    assert_eq!(
        hex::encode(marker.try_get::<Vec<u8>, _>("artifact_sha256").unwrap()),
        digest
    );
    assert_eq!(
        hex::encode(
            marker
                .try_get::<Vec<u8>, _>("base_artifact_sha256")
                .unwrap()
        ),
        base
    );
    assert_eq!(
        marker.try_get::<Vec<u8>, _>("run_state").unwrap(),
        b"APPLIED"
    );
    let clauses: Vec<(String, String)> = sqlx::query_as("SELECT CAST(t.CONSTRAINT_NAME AS CHAR),CAST(c.CHECK_CLAUSE AS CHAR) FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key') AND t.CONSTRAINT_TYPE='CHECK' ORDER BY 1")
        .fetch_all(&mut *connection).await.unwrap();
    eprintln!("isolated session operation check clauses: {clauses:?}");
    let owner = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let verify = || {
        astral_db::unified_session_operation_schema::verify_session_operation_schema(
            &pool,
            &owner,
            CAPTURE_DEADLINE,
        )
    };
    assert_eq!(verify().await, Ok(()));
    sqlx::query("UPDATE unified_auth_session_operation_schema_run SET artifact_sha256=?")
        .bind([0u8; 32].as_slice())
        .execute(&mut *connection)
        .await
        .unwrap();
    assert!(verify().await.is_err());
    sqlx::query("UPDATE unified_auth_session_operation_schema_run SET artifact_sha256=UNHEX(?)")
        .bind(&digest)
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::raw_sql(
        "ALTER TABLE unified_auth_session_operation_key DROP CHECK ck_unified_session_op_kind",
    )
    .execute(&mut *connection)
    .await
    .unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key ADD CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind IN ('LOGIN','REFRESH','SWITCH','LOGOUT','OTHER'))")
        .execute(&mut *connection).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql(
        "ALTER TABLE unified_auth_session_operation_key DROP CHECK ck_unified_session_op_kind",
    )
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key ADD CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind IN ('LOGIN','REFRESH','SWITCH','LOGOUT'))")
        .execute(&mut *connection).await.unwrap();
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_session_op BEFORE INSERT ON unified_auth_session_operation_key FOR EACH ROW SET NEW.created_at=NEW.created_at")
        .execute(&mut *connection).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_session_op")
        .execute(&mut *connection)
        .await
        .unwrap();
    assert_eq!(verify().await, Ok(()));
    // A foreign key here would take the user lock before session-family locks.
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key ADD CONSTRAINT unified_rehearsal_session_user FOREIGN KEY (user_id) REFERENCES unified_auth_user(user_id)")
        .execute(&mut *connection).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key DROP FOREIGN KEY unified_rehearsal_session_user")
        .execute(&mut *connection).await.unwrap();
    let clauses_after_fk: Vec<(String, String, String)> = sqlx::query_as("SELECT CAST(t.CONSTRAINT_NAME AS CHAR),CAST(t.ENFORCED AS CHAR),CAST(c.CHECK_CLAUSE AS CHAR) FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key') AND t.CONSTRAINT_TYPE='CHECK' ORDER BY 1")
        .fetch_all(&mut *connection).await.unwrap();
    eprintln!("isolated checks after removing unexpected foreign key: {clauses_after_fk:?}");
    assert_eq!(verify().await, Ok(()));

    let user = id();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(user.as_bytes().as_slice())
        .execute(&mut *connection)
        .await
        .unwrap();
    let probe = id();
    let mut tx = connection.begin().await.unwrap();
    assert_eq!(
        claim_session_operation_in_tx(&mut tx, &owner, probe, user, SessionOperationKind::Login)
            .await,
        Ok(SessionOperationClaim::New)
    );
    assert_eq!(
        claim_session_operation_in_tx(&mut tx, &owner, probe, user, SessionOperationKind::Login)
            .await,
        Ok(SessionOperationClaim::Existing)
    );
    assert_eq!(
        claim_session_operation_in_tx(&mut tx, &owner, probe, user, SessionOperationKind::Logout)
            .await,
        Err(SessionOperationError::Conflict)
    );
    verify_session_operation_in_tx(&mut tx, &owner, probe, user, SessionOperationKind::Login)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let mut tx = connection.begin().await.unwrap();
    assert_eq!(
        verify_session_operation_in_tx(&mut tx, &owner, probe, user, SessionOperationKind::Login)
            .await,
        Err(SessionOperationError::Unknown)
    );
    tx.rollback().await.unwrap();

    let operation = id();
    let mut tx = connection.begin().await.unwrap();
    let insert = "INSERT INTO unified_auth_session_operation_key (operation_id,operation_kind,user_id,created_at) VALUES (?,?,?,?)";
    sqlx::query(insert)
        .bind(operation.as_bytes().as_slice())
        .bind("LOGIN")
        .bind(user.as_bytes().as_slice())
        .bind(100i64)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query(insert)
        .bind(operation.as_bytes().as_slice())
        .bind("LOGOUT")
        .bind(user.as_bytes().as_slice())
        .bind(100i64)
        .execute(&mut *tx)
        .await
        .is_err());
    assert!(sqlx::query(insert)
        .bind(id().as_bytes().as_slice())
        .bind("UNKNOWN")
        .bind(user.as_bytes().as_slice())
        .bind(100i64)
        .execute(&mut *tx)
        .await
        .is_err());
    assert!(sqlx::query(insert)
        .bind([0u8; 16].as_slice())
        .bind("LOGIN")
        .bind(user.as_bytes().as_slice())
        .bind(100i64)
        .execute(&mut *tx)
        .await
        .is_err());
    assert!(sqlx::query(insert)
        .bind(id().as_bytes().as_slice())
        .bind("LOGIN")
        .bind([0u8; 16].as_slice())
        .bind(100i64)
        .execute(&mut *tx)
        .await
        .is_err());
    tx.rollback().await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session_operation_key")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let other_user = id();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(other_user.as_bytes().as_slice())
        .execute(&mut *connection)
        .await
        .unwrap();
    async fn attempt(
        pool: &MySqlPool,
        owner: &UnifiedDatabaseAuthority,
        operation: AuthorizationId,
        user: AuthorizationId,
        kind: SessionOperationKind,
    ) -> Result<SessionOperationClaim, SessionOperationError> {
        let mut tx = pool
            .begin()
            .await
            .map_err(|_| SessionOperationError::Unknown)?;
        let result = claim_session_operation_in_tx(&mut tx, owner, operation, user, kind).await;
        match result {
            Ok(SessionOperationClaim::New) => {
                tx.commit()
                    .await
                    .map_err(|_| SessionOperationError::Unknown)?;
            }
            _ => {
                let _ = tx.rollback().await;
            }
        }
        result
    }
    let concurrent = id();
    let (left, right) = tokio::join!(
        attempt(&pool, &owner, concurrent, user, SessionOperationKind::Login),
        attempt(
            &pool,
            &owner,
            concurrent,
            other_user,
            SessionOperationKind::Logout
        ),
    );
    let (loser_user, loser_kind) = match (left, right) {
        (Ok(SessionOperationClaim::New), Err(_)) => (other_user, SessionOperationKind::Logout),
        (Err(_), Ok(SessionOperationClaim::New)) => (user, SessionOperationKind::Login),
        other => panic!("exactly one concurrent operation must win: {other:?}"),
    };
    assert_eq!(
        attempt(&pool, &owner, concurrent, loser_user, loser_kind).await,
        Err(SessionOperationError::Conflict)
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_session_operation_key WHERE operation_id=?",
    )
    .bind(concurrent.as_bytes().as_slice())
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(count, 1);
    sqlx::raw_sql("DROP PROCEDURE unified_session_op_migrate_20261208000003")
        .execute(&mut *connection)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn session_operation_migration_refuses_existing_operations() {
    let f = fixture().await;
    // Model a pre-migration source record without using the new writer.
    let family = id();
    let session = id();
    let mut tx = f.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'REVOKED',2000000000)")
        .bind(family.as_bytes().as_slice()).bind(f.identity.user_id.as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,1,1,'REVOKED',2000000000)")
        .bind(session.as_bytes().as_slice()).bind(f.identity.user_id.as_bytes().as_slice())
        .bind(f.identity.identity_card_id.as_bytes().as_slice()).bind(f.identity.user_card_id.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice()).bind(family.as_bytes().as_slice())
        .bind(f.credential.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session_logout (operation_id,user_id,session_id,family_id,refresh_token_id,refresh_digest,revoked_at) VALUES (?,?,?,?,?,?,1)")
        .bind(id().as_bytes().as_slice()).bind(f.identity.user_id.as_bytes().as_slice())
        .bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice())
        .bind(id().as_bytes().as_slice()).bind([7u8; 32].as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let base = env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap();
    let mut connection = f.pool.acquire().await.unwrap();
    set_variables(&mut connection, &base).await;
    sqlx::raw_sql(&routine())
        .execute(&mut *connection)
        .await
        .unwrap();
    assert!(
        sqlx::raw_sql("CALL unified_session_op_migrate_20261208000003()")
            .execute(&mut *connection)
            .await
            .is_err()
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_session_operation_schema_run','unified_auth_session_operation_key')")
        .fetch_one(&mut *connection).await.unwrap();
    assert_eq!(count, 0);
    sqlx::raw_sql("DROP PROCEDURE unified_session_op_migrate_20261208000003")
        .execute(&mut *connection)
        .await
        .unwrap();
}
