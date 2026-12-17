//! Requires a disposable writer with the current unified schema.

use super::*;
use crate::fresh_test_pool;
use astral_db::unified_sdk_business_operation::{
    UnifiedSdkBusinessOperation, UnifiedSdkBusinessOperationError as Error,
    UnifiedSdkBusinessOperationStore, UnifiedSdkBusinessPostconditionError,
    UnifiedSdkBusinessPostconditionReader, UnifiedSdkOriginalBusinessOperation,
    UnifiedSdkRecoveryTicketIntent,
};
use std::{future::Future, pin::Pin};

#[tokio::test]
#[ignore = "requires fresh guarded run-owned MySQL 8 schema"]
async fn fresh_business_schema_opens_with_verified_authority() {
    let pool = fresh_test_pool().await;
    let database_authority = authority();
    UnifiedSdkBusinessOperationStore::open(&pool, &database_authority, CAPTURE_DEADLINE)
        .await
        .unwrap();
}

struct FixtureReader {
    app: String,
    try_write: bool,
}

impl UnifiedSdkBusinessPostconditionReader for FixtureReader {
    fn app_id(&self) -> &str {
        &self.app
    }

    fn read<'a, 'db>(
        &'a self,
        transaction: &'a mut sqlx::Transaction<'db, sqlx::MySql>,
        operation: &'a UnifiedSdkBusinessOperation,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<[u8; 32], UnifiedSdkBusinessPostconditionError>> + Send + 'a,
        >,
    >
    where
        'db: 'a,
    {
        Box::pin(async move {
            if self.try_write {
                sqlx::query("UPDATE unified_rehearsal_sdk_business_source SET result_digest=? WHERE app_id=? AND operation_id=?")
                    .bind([3_u8;32].as_slice()).bind(operation.app_id().as_bytes())
                    .bind(operation.operation_id().as_bytes()).execute(&mut **transaction)
                    .await.map_err(|_| UnifiedSdkBusinessPostconditionError)?;
            }
            let bytes: Vec<u8> = sqlx::query_scalar("SELECT s.result_digest FROM unified_rehearsal_sdk_business_source s JOIN unified_rehearsal_sdk_business_source_audit a ON a.app_id=s.app_id AND a.operation_id=s.operation_id AND a.result_digest=s.result_digest WHERE s.app_id=? AND s.operation_id=?")
                .bind(operation.app_id().as_bytes()).bind(operation.operation_id().as_bytes())
                .fetch_optional(&mut **transaction).await.map_err(|_| UnifiedSdkBusinessPostconditionError)?
                .ok_or(UnifiedSdkBusinessPostconditionError)?;
            bytes
                .try_into()
                .map_err(|_| UnifiedSdkBusinessPostconditionError)
        })
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 with the current unified schema"]
async fn ledger_tracks_exact_attempt_without_claiming_the_business_source() {
    let pool = isolated_pool().await;
    let database_authority = authority();
    let store =
        UnifiedSdkBusinessOperationStore::open(&pool, &database_authority, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let app = format!("a{}", Uuid::new_v4().simple());
    let operation = format!("o{}", Uuid::new_v4().simple());
    let identity = actor();
    let intent = UnifiedSdkBusinessOperation::new(
        app.clone(),
        operation.clone(),
        identity,
        [1; 32],
        [2; 32],
        [3; 32],
    )
    .unwrap();
    assert!(!format!("{intent:?}").contains(&operation));
    assert_eq!(store.observe(&intent).await.unwrap_err(), Error::Unknown);
    let reader = FixtureReader {
        app: app.clone(),
        try_write: false,
    };
    let original = intent.original();
    assert_eq!(
        store
            .observe_original_with_postcondition(&original, &reader)
            .await
            .unwrap_err(),
        Error::Unknown
    );
    assert_eq!(
        store
            .observe_with_postcondition(&intent, &reader)
            .await
            .unwrap_err(),
        Error::Unknown
    );

    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_source (app_id VARBINARY(64) NOT NULL, operation_id VARBINARY(64) NOT NULL, result_digest BINARY(32) NOT NULL, PRIMARY KEY(app_id,operation_id)) ENGINE=InnoDB")
        .execute(&pool).await.unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_source_audit (app_id VARBINARY(64) NOT NULL, operation_id VARBINARY(64) NOT NULL, result_digest BINARY(32) NOT NULL, PRIMARY KEY(app_id,operation_id)) ENGINE=InnoDB")
        .execute(&pool).await.unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_business_source_audit VALUES (?,?,?)")
        .bind(app.as_bytes())
        .bind(operation.as_bytes())
        .bind([3_u8; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_business_source VALUES (?,?,?)")
        .bind(app.as_bytes())
        .bind(operation.as_bytes())
        .bind([3_u8; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    store.record_in_transaction(&mut tx, &intent).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(store.observe(&intent).await.unwrap_err(), Error::Unknown);
    let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_rehearsal_sdk_business_source WHERE app_id=? AND operation_id=?")
        .bind(app.as_bytes()).bind(operation.as_bytes()).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 0);

    let mut tx = connection.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_business_source_audit VALUES (?,?,?)")
        .bind(app.as_bytes())
        .bind(operation.as_bytes())
        .bind([3_u8; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_business_source VALUES (?,?,?)")
        .bind(app.as_bytes())
        .bind(operation.as_bytes())
        .bind([3_u8; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    store.record_in_transaction(&mut tx, &intent).await.unwrap();
    tx.commit().await.unwrap();
    let observed = store.observe(&intent).await.unwrap();
    assert!(observed.recorded_at > 0);
    let verified = store
        .observe_with_postcondition(&intent, &reader)
        .await
        .unwrap();
    assert_eq!(verified.recorded_at, observed.recorded_at);
    assert!(verified.observed_at >= verified.recorded_at);
    let (recovered, recovery) = store
        .observe_original_with_postcondition(&original, &reader)
        .await
        .unwrap();
    assert_eq!(recovered, intent);
    assert_eq!(recovery.recorded_at, observed.recorded_at);
    let forged = UnifiedSdkOriginalBusinessOperation::new(
        app.clone(),
        operation.clone(),
        identity,
        [7; 32],
        [2; 32],
    )
    .unwrap();
    assert_eq!(
        store
            .observe_original_with_postcondition(&forged, &reader)
            .await
            .unwrap_err(),
        Error::Conflict
    );
    let other_reader = FixtureReader {
        app: "another-app".into(),
        try_write: false,
    };
    assert_eq!(
        store
            .observe_with_postcondition(&intent, &other_reader)
            .await
            .unwrap_err(),
        Error::Unknown
    );
    let writer = FixtureReader {
        app: app.clone(),
        try_write: true,
    };
    assert_eq!(
        store
            .observe_with_postcondition(&intent, &writer)
            .await
            .unwrap_err(),
        Error::Unknown
    );
    let actual: Vec<u8> = sqlx::query_scalar("SELECT result_digest FROM unified_rehearsal_sdk_business_source WHERE app_id=? AND operation_id=?")
        .bind(app.as_bytes()).bind(operation.as_bytes()).fetch_one(&pool).await.unwrap();
    assert_eq!(actual, [3_u8; 32]);
    let changed = UnifiedSdkBusinessOperation::new(
        app.clone(),
        operation.clone(),
        identity,
        [1; 32],
        [2; 32],
        [4; 32],
    )
    .unwrap();
    assert_eq!(store.observe(&changed).await.unwrap_err(), Error::Conflict);
    sqlx::query("UPDATE unified_rehearsal_sdk_business_source_audit SET result_digest=? WHERE app_id=? AND operation_id=?")
        .bind([4_u8;32].as_slice()).bind(app.as_bytes()).bind(operation.as_bytes()).execute(&pool).await.unwrap();
    assert_eq!(
        store
            .observe_original_with_postcondition(&original, &reader)
            .await
            .unwrap_err(),
        Error::Unknown
    );
    assert_eq!(
        store
            .observe_with_postcondition(&intent, &reader)
            .await
            .unwrap_err(),
        Error::Unknown
    );
    let mut tx = connection.begin().await.unwrap();
    assert_eq!(
        store
            .record_in_transaction(&mut tx, &intent)
            .await
            .unwrap_err(),
        Error::Duplicate
    );
    tx.rollback().await.unwrap();
    sqlx::query("DROP TABLE unified_rehearsal_sdk_business_source_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE unified_rehearsal_sdk_business_source")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 with the current unified schema"]
async fn recovery_ticket_is_bounded_exact_and_locked_until_transaction_end() {
    let pool = isolated_pool().await;
    let database_authority = authority();
    let store =
        UnifiedSdkBusinessOperationStore::open(&pool, &database_authority, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let app = format!("a{}", Uuid::new_v4().simple());
    let operation = format!("o{}", Uuid::new_v4().simple());
    let original = UnifiedSdkOriginalBusinessOperation::new(
        app.clone(),
        operation.clone(),
        actor(),
        [1; 32],
        [2; 32],
    )
    .unwrap();
    // This storage-layer fixture does not assert a valid signature.
    let mut intent =
        UnifiedSdkRecoveryTicketIntent::new(original.clone(), b"fixture-ticket".to_vec()).unwrap();
    let receipt = store.persist_recovery_ticket(&mut intent).await.unwrap();
    assert_eq!(
        store.load_recovery_ticket(&app, &operation).await.unwrap(),
        b"fixture-ticket"
    );
    assert!(matches!(
        store.persist_recovery_ticket(&mut intent).await,
        Err(Error::Duplicate)
    ));
    store.reconcile_recovery_ticket(&intent).await.unwrap();
    let different =
        UnifiedSdkRecoveryTicketIntent::new(original, b"different-ticket".to_vec()).unwrap();
    assert!(matches!(
        store.reconcile_recovery_ticket(&different).await,
        Err(Error::Unknown)
    ));
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    store
        .lock_recovery_ticket_in_transaction(&mut tx, &intent, &receipt)
        .await
        .unwrap();
    let mut competitor = pool.acquire().await.unwrap();
    competitor.close_on_drop();
    sqlx::query("SET SESSION innodb_lock_wait_timeout=1")
        .execute(&mut *competitor)
        .await
        .unwrap();
    let blocked = sqlx::query("UPDATE unified_auth_sdk_recovery_ticket SET created_at=created_at+1 WHERE app_id=? AND operation_id=?")
        .bind(app.as_bytes()).bind(operation.as_bytes()).execute(&mut *competitor).await.unwrap_err();
    assert!(matches!(blocked, sqlx::Error::Database(ref error) if error
        .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>().is_some_and(|database| database.number()==1205)));
    tx.rollback().await.unwrap();
    drop(competitor);
    drop(connection);
    sqlx::query(
        "UPDATE unified_auth_sdk_recovery_budget SET ticket_count=ticket_count+1 WHERE app_id=?",
    )
    .bind(app.as_bytes())
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        store.reconcile_recovery_ticket(&intent).await,
        Err(Error::Unknown)
    ));
    sqlx::query(
        "UPDATE unified_auth_sdk_recovery_budget SET ticket_count=ticket_count-1 WHERE app_id=?",
    )
    .bind(app.as_bytes())
    .execute(&pool)
    .await
    .unwrap();
    let full_app = format!("f{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO unified_auth_sdk_recovery_budget (app_id,ticket_count) VALUES (?,8192)",
    )
    .bind(full_app.as_bytes())
    .execute(&pool)
    .await
    .unwrap();
    let full_original = UnifiedSdkOriginalBusinessOperation::new(
        full_app,
        "operation-1".into(),
        actor(),
        [1; 32],
        [2; 32],
    )
    .unwrap();
    let mut full =
        UnifiedSdkRecoveryTicketIntent::new(full_original, b"fixture-ticket".to_vec()).unwrap();
    assert!(matches!(
        store.persist_recovery_ticket(&mut full).await,
        Err(Error::Capacity)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 with the current unified schema"]
async fn recovery_ticket_lost_commit_reply_is_only_reconciled() {
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};

    let pool = isolated_pool().await;
    let database_authority = authority();
    let store =
        UnifiedSdkBusinessOperationStore::open(&pool, &database_authority, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let app = format!("a{}", Uuid::new_v4().simple());
    let original = UnifiedSdkOriginalBusinessOperation::new(
        app,
        "operation-1".into(),
        actor(),
        [1; 32],
        [2; 32],
    )
    .unwrap();
    let mut intent =
        UnifiedSdkRecoveryTicketIntent::new(original, b"fixture-ticket".to_vec()).unwrap();
    let options = (*pool.connect_options()).clone();
    let upstream = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, options.get_port()));
    let (address, mut proxy) =
        super::super::commit_fault_proxy::start_skipping_closed_connections(upstream, false, 2)
            .await
            .unwrap();
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CAPTURE_DEADLINE)
        .connect_with(
            options
                .host("127.0.0.1")
                .port(address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let faulty =
        UnifiedSdkBusinessOperationStore::open(&proxy_pool, &database_authority, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert!(matches!(
        faulty.persist_recovery_ticket(&mut intent).await,
        Err(Error::Unknown)
    ));
    let observed = match tokio::time::timeout(CAPTURE_DEADLINE, &mut proxy).await {
        Ok(result) => result.unwrap().unwrap(),
        Err(_) => {
            proxy.abort();
            panic!("fault proxy did not observe the ticket COMMIT");
        }
    };
    assert!(observed);
    assert!(matches!(
        faulty.persist_recovery_ticket(&mut intent).await,
        Err(Error::Duplicate)
    ));
    store.reconcile_recovery_ticket(&intent).await.unwrap();
}
