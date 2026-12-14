//! Session operation checks against the guarded disposable writer.

use super::*;

#[tokio::test]
#[ignore = "requires explicitly guarded, fresh, run-owned MySQL 8 schema"]
async fn session_operation_schema_checks_drift_and_unique_keys() {
    use astral_db::unified_session_operation::{
        claim_session_operation_in_tx, verify_session_operation_in_tx, SessionOperationClaim,
        SessionOperationError, SessionOperationKind,
    };

    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .try_init();
    let pool = fresh_test_pool().await;
    let mut connection = pool.acquire().await.unwrap();
    let owner = test_authority();
    let verify = || {
        astral_db::unified_session_operation_schema::verify_session_operation_schema_v2(
            &pool,
            &owner,
            CAPTURE_DEADLINE,
        )
    };
    assert_eq!(verify().await, Ok(()));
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
    sqlx::raw_sql("ALTER TABLE unified_auth_session_operation_key ADD CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind IN ('LOGIN','REFRESH','SWITCH','LOGOUT','CREDREV'))")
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
}
