use super::*;

use astral_common::unified_gateway::{
    sign_unified_gateway_context, verify_unified_gateway_context, verify_unified_sdk_envelope,
    ObservedGatewayRequest, UnifiedSdkEnvelopeInput,
};
use astral_sdk_contracts::{AUTHORIZATION_PATH, MAX_REQUEST_BODY_BYTES};

use crate::{
    commit_fault_proxy,
    unified_sdk_test_support::{envelope_fixture, id, now_ms, random32},
};

fn envelope(app_id: &str, operation_id: &str) -> VerifiedUnifiedSdkEnvelope {
    envelope_fixture(app_id, operation_id, None).0
}

#[test]
fn intent_binds_app_nonce_request_and_unique_server_attempt() {
    let (original, key, manifest, body) = envelope_fixture("sample_app", "operation-1", None);
    let first = UnifiedSdkReplayIntent::new(&original).unwrap();
    let same_request = UnifiedSdkReplayIntent::new(&original).unwrap();
    assert_eq!(first.request_digest, same_request.request_digest);
    assert!(first.matches_envelope(&original));
    let same_nonce = UnifiedSdkReplayIntent::new(&envelope("sample_app", "operation-2")).unwrap();
    let other_app = UnifiedSdkReplayIntent::new(&envelope("other_app", "operation-1")).unwrap();
    assert_eq!(first.nonce_digest, same_nonce.nonce_digest);
    assert_ne!(first.request_digest, same_nonce.request_digest);
    assert_ne!(first.claim_token, same_nonce.claim_token);
    assert_ne!(first.nonce_digest, other_app.nonce_digest);
    let mut altered = original.gateway().context().clone();
    altered.identity.user_card_id = id(20);
    let secret = random32();
    let mac = sign_unified_gateway_context(&secret, &altered).unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: AUTHORIZATION_PATH,
        body: &body,
        operation_id: None,
    };
    let gateway = verify_unified_gateway_context(
        &secret,
        altered,
        &mac,
        &actual,
        now_ms() as i64,
        30_000,
        MAX_REQUEST_BODY_BYTES,
    )
    .unwrap();
    let different_card = verify_unified_sdk_envelope(UnifiedSdkEnvelopeInput {
        gateway: &gateway,
        body: &body,
        manifest: &manifest,
        app_key_id: "app_key",
        app_key: &key.verifying_key(),
    })
    .unwrap();
    assert!(!first.matches_envelope(&different_card));
    assert!(first.retain_until > first.valid_until);
    let rendered = format!("{first:?}");
    assert!(!rendered.contains(&hex::encode(first.claim_token)));
    assert!(!rendered.contains(&hex::encode(first.nonce_digest)));
}

#[test]
fn boundaries_and_database_clock_are_conservative() {
    let mut intent = UnifiedSdkReplayIntent::new(&envelope("sample_app", "operation-1")).unwrap();
    let now = (intent.timestamp_ms / 1_000) as i64;
    assert!(validate_time(&intent, now).is_ok());
    assert!(matches!(
        validate_time(&intent, intent.valid_until),
        Err(InnerError::Expired)
    ));
    assert!(matches!(
        validate_time(&intent, 0),
        Err(InnerError::Expired)
    ));
    intent.timestamp_ms = u64::MAX;
    assert!(matches!(
        validate_time(&intent, now),
        Err(InnerError::Expired)
    ));
    assert!(matches!(boundaries(0), Err(UnifiedSdkReplayError::Invalid)));
    assert!(matches!(
        boundaries(u64::MAX),
        Err(UnifiedSdkReplayError::Invalid)
    ));
}

async fn isolated_pool() -> (MySqlPool, UnifiedDatabaseAuthority) {
    use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
    use std::{env, net::IpAddr, str::FromStr};

    assert_eq!(env::var("RUST_INTEGRATION_REQUIRED").as_deref(), Ok("1"));
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let server = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
    assert!((8..=64).contains(&run.len()));
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(&url).unwrap();
    let host = options.get_host();
    assert!(host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
    assert!(options.get_socket().is_none());
    assert_eq!(options.get_database(), Some(database.as_str()));
    let pool = MySqlPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(25))
        .connect_with(options)
        .await
        .unwrap();
    let authority = UnifiedDatabaseAuthority::new(server.parse().unwrap(), database).unwrap();
    let row = sqlx::query("SELECT CAST(@@server_uuid AS CHAR) AS server_uuid,run_id,artifact_sha256,run_state FROM unified_auth_sdk_replay_schema_run WHERE run_id=?")
        .bind(run.as_bytes()).fetch_one(&pool).await.unwrap();
    let found_server: String = row.try_get("server_uuid").unwrap();
    let found_run: Vec<u8> = row.try_get("run_id").unwrap();
    let found_hash: Vec<u8> = row.try_get("artifact_sha256").unwrap();
    let found_state: Vec<u8> = row.try_get("run_state").unwrap();
    let expected_hash = Sha256::digest(include_bytes!(
        "../../unified-migrations/20261209000005_unified_sdk_replay.sql"
    ));
    assert_eq!(found_server, server);
    assert_eq!(found_run, run.as_bytes());
    assert_eq!(found_hash.as_slice(), expected_hash.as_slice());
    assert_eq!(found_state, b"APPLIED");
    (pool, authority)
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema with SDK replay migration"]
async fn isolated_mysql_replay_claim_is_unique_and_lost_commit_reconciles() {
    use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode};
    use std::{env, net::SocketAddr, str::FromStr};

    let (pool, authority) = isolated_pool().await;
    let schema = verify_unified_sdk_replay_schema(&pool, &authority, Duration::from_secs(25)).await;
    if schema.is_err() {
        let checks = sqlx::query("SELECT CAST(t.CONSTRAINT_NAME AS CHAR) AS name,CAST(c.CHECK_CLAUSE AS CHAR) AS clause FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c ON c.CONSTRAINT_SCHEMA=t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME=t.CONSTRAINT_NAME WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME IN ('unified_auth_sdk_replay_schema_run','unified_auth_sdk_replay_clock','unified_auth_sdk_replay_claim') AND t.CONSTRAINT_TYPE='CHECK' ORDER BY 1")
            .fetch_all(&pool).await.unwrap();
        for row in checks {
            eprintln!(
                "isolated check: {} {}",
                row.try_get::<String, _>("name").unwrap(),
                row.try_get::<String, _>("clause").unwrap()
            );
        }
    }
    assert_eq!(schema, Ok(()));
    let store = UnifiedSdkReplayStore::open(&pool, &authority, Duration::from_secs(25))
        .await
        .unwrap();
    sqlx::query("ALTER TABLE unified_auth_sdk_replay_claim DROP PRIMARY KEY")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        verify_unified_sdk_replay_schema(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkReplaySchemaError::Mismatch)
    );
    sqlx::query("ALTER TABLE unified_auth_sdk_replay_claim ADD PRIMARY KEY (app_id,nonce_digest)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE unified_auth_sdk_replay_claim DROP CHECK ck_unified_sdk_replay_claim_times",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        verify_unified_sdk_replay_schema(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkReplaySchemaError::Mismatch)
    );
    sqlx::query("ALTER TABLE unified_auth_sdk_replay_claim ADD CONSTRAINT ck_unified_sdk_replay_claim_times CHECK (created_at > 0 AND request_valid_until > created_at AND retain_until > request_valid_until)")
        .execute(&pool).await.unwrap();
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_sdk_replay BEFORE INSERT ON unified_auth_sdk_replay_claim FOR EACH ROW SET NEW.created_at=NEW.created_at")
        .execute(&pool).await.unwrap();
    assert_eq!(
        verify_unified_sdk_replay_schema(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkReplaySchemaError::Mismatch)
    );
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_sdk_replay")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        verify_unified_sdk_replay_schema(&pool, &authority, Duration::from_secs(25)).await,
        Ok(())
    );
    let app = format!("replay_{}", Uuid::new_v4().simple());
    let envelope = envelope(&app, "operation-1");
    let first = UnifiedSdkReplayIntent::new(&envelope).unwrap();
    let second = UnifiedSdkReplayIntent::new(&envelope).unwrap();
    let (one, two) = tokio::join!(store.claim(first), store.claim(second));
    let mut receipt = match (one, two) {
        (Ok(receipt), Err(UnifiedSdkReplayError::Duplicate))
        | (Err(UnifiedSdkReplayError::Duplicate), Ok(receipt)) => receipt,
        _ => panic!("concurrent claims did not produce exactly one receipt"),
    };
    assert!(receipt.remaining().is_some());
    assert_eq!(store.check_receipt(&receipt).await, Ok(()));
    let expired_receipt = UnifiedSdkReplayReceipt {
        intent: UnifiedSdkReplayIntent::new(&envelope).unwrap(),
        deadline: Instant::now(),
    };
    assert!(matches!(
        store.recheck(expired_receipt).await,
        Err(UnifiedSdkReplayError::Expired)
    ));
    let mut attempted = UnifiedSdkReplayIntent::new(&envelope).unwrap();
    attempted.write_attempted = true;
    assert!(matches!(
        store.claim(attempted).await,
        Err(UnifiedSdkReplayError::Invalid)
    ));
    let mut expired_intent = UnifiedSdkReplayIntent::new(&envelope).unwrap();
    expired_intent.local_deadline = Some(Instant::now());
    assert!(matches!(
        store.reconcile(expired_intent).await,
        Err(UnifiedSdkReplayError::Expired)
    ));
    let previous_deadline = receipt.deadline;
    receipt = store.recheck(receipt).await.unwrap();
    assert!(receipt.deadline <= previous_deadline);
    let original_deadline = receipt.deadline;
    receipt.deadline = Instant::now();
    let mut expired_tx = pool.begin().await.unwrap();
    assert!(matches!(
        store
            .lock_receipt_in_transaction(&mut expired_tx, &receipt)
            .await,
        Err(UnifiedSdkReplayCheckError::Expired)
    ));
    expired_tx.rollback().await.unwrap();
    receipt.deadline = original_deadline;

    let mut locked_connection = pool.acquire().await.unwrap();
    locked_connection.close_on_drop();
    let mut locked_tx = locked_connection.begin().await.unwrap();
    let mut guard = store
        .lock_receipt_in_transaction(&mut locked_tx, &receipt)
        .await
        .unwrap();
    let mut competing_connection = pool.acquire().await.unwrap();
    competing_connection.close_on_drop();
    sqlx::query("SET SESSION innodb_lock_wait_timeout = 1")
        .execute(&mut *competing_connection)
        .await
        .unwrap();
    let mut competing_tx = competing_connection.begin().await.unwrap();
    for selector in 0..3 {
        let query = match selector {
            0 => sqlx::query("SELECT last_database_time FROM unified_auth_sdk_replay_clock WHERE app_id=? FOR UPDATE")
                .bind(app.as_bytes()),
            1 => sqlx::query("SELECT claim_count FROM unified_auth_sdk_replay_budget WHERE app_id=? FOR UPDATE")
                .bind(app.as_bytes()),
            _ => sqlx::query("SELECT claim_token FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=? FOR UPDATE")
                .bind(app.as_bytes()).bind(receipt.intent.nonce_digest.as_slice()),
        };
        let blocked = tokio::time::timeout(
            Duration::from_secs(10),
            query.fetch_optional(&mut *competing_tx),
        )
        .await
        .expect("competing replay lock must have a bounded wait")
        .unwrap_err();
        assert!(matches!(
            blocked,
            sqlx::Error::Database(ref error) if error
                .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                .is_some_and(|database| database.number() == 1205)
        ));
    }
    guard.recheck().await.unwrap();
    drop(guard);
    locked_tx.rollback().await.unwrap();
    let released = sqlx::query("SELECT claim_token FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=? FOR UPDATE")
        .bind(app.as_bytes()).bind(receipt.intent.nonce_digest.as_slice())
        .fetch_optional(&mut *competing_tx).await.unwrap();
    assert!(released.is_some());
    competing_tx.rollback().await.unwrap();
    drop(competing_connection);
    drop(locked_connection);
    assert_eq!(receipt.deadline, original_deadline);

    let mut stale_connection = pool.acquire().await.unwrap();
    stale_connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *stale_connection)
        .await
        .unwrap();
    let mut stale_tx = stale_connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        .await
        .unwrap();
    let stale_digest: Vec<u8> = sqlx::query_scalar("SELECT request_digest FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=?")
        .bind(app.as_bytes()).bind(receipt.intent.nonce_digest.as_slice())
        .fetch_one(&mut *stale_tx).await.unwrap();
    assert_eq!(
        stale_digest.as_slice(),
        receipt.intent.request_digest.as_slice()
    );
    let mut changed_digest = receipt.intent.request_digest;
    changed_digest[0] ^= 1;
    sqlx::query("UPDATE unified_auth_sdk_replay_claim SET request_digest=? WHERE app_id=? AND nonce_digest=?")
        .bind(changed_digest.as_slice()).bind(app.as_bytes()).bind(receipt.intent.nonce_digest.as_slice())
        .execute(&pool).await.unwrap();
    assert_eq!(
        store.check_receipt(&receipt).await,
        Err(UnifiedSdkReplayCheckError::Unavailable)
    );
    assert!(matches!(
        store
            .lock_receipt_in_transaction(&mut stale_tx, &receipt)
            .await,
        Err(UnifiedSdkReplayCheckError::Unavailable)
    ));
    stale_tx.rollback().await.unwrap();
    drop(stale_connection);
    let expected_digest = receipt.intent.request_digest;
    let original_nonce = receipt.intent.nonce_digest;
    let previous_deadline = receipt.deadline;
    let unknown = match store.recheck(receipt).await {
        Err(UnifiedSdkReplayError::Unknown(intent)) => intent,
        _ => panic!("mismatched claim must retain the original intent"),
    };
    assert_eq!(unknown.local_deadline, Some(previous_deadline));
    assert!(unknown.write_attempted);
    sqlx::query("UPDATE unified_auth_sdk_replay_claim SET request_digest=? WHERE app_id=? AND nonce_digest=?")
        .bind(expected_digest.as_slice()).bind(app.as_bytes()).bind(original_nonce.as_slice())
        .execute(&pool).await.unwrap();
    receipt = store.reconcile(*unknown).await.unwrap();
    assert!(receipt.deadline <= previous_deadline);
    assert!(receipt.remaining().is_some());
    let changed = UnifiedSdkReplayIntent::new(&self::envelope(&app, "operation-2")).unwrap();
    assert!(matches!(
        store.claim(changed).await,
        Err(UnifiedSdkReplayError::Duplicate)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_sdk_replay_claim WHERE app_id=?")
            .bind(app.as_bytes())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);

    // Forward the actual COMMIT to MySQL, discard its response, and reconcile
    // only the original server-generated token against the checked writer.
    let source_url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    let options = MySqlConnectOptions::from_str(&source_url).unwrap();
    let upstream: SocketAddr = format!("{}:{}", options.get_host(), options.get_port())
        .parse()
        .unwrap();
    let (address, proxy) = commit_fault_proxy::start(upstream, false).await.unwrap();
    let fault_options = options
        .host("127.0.0.1")
        .port(address.port())
        .ssl_mode(MySqlSslMode::Disabled);
    let fault_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(25))
        .connect_with(fault_options)
        .await
        .unwrap();
    // The same database passed `open` above; install the test-only transport
    // proxy afterwards so it can fault the first transaction's COMMIT.
    let fault_store = UnifiedSdkReplayStore {
        pool: fault_pool.clone(),
        authority: authority.clone(),
        timeout: Duration::from_secs(25),
    };
    let fault_app = format!("fault_{}", Uuid::new_v4().simple());
    let intent = UnifiedSdkReplayIntent::new(&self::envelope(&fault_app, "operation-1")).unwrap();
    let unknown = match fault_store.claim(intent).await {
        Err(UnifiedSdkReplayError::Unknown(intent)) => intent,
        _ => panic!("lost COMMIT response did not retain an UNKNOWN intent"),
    };
    assert!(tokio::time::timeout(Duration::from_secs(25), proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap());
    let committed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=? AND claim_token=?")
        .bind(fault_app.as_bytes()).bind(unknown.nonce_digest.as_slice())
        .bind(unknown.claim_token.as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(committed, 1);
    assert!(store
        .reconcile(*unknown)
        .await
        .unwrap()
        .remaining()
        .is_some());
    fault_pool.close().await;

    // A persisted watermark ahead of the database clock must not reopen the
    // acceptance window. This alters only the test app in the disposable DB.
    sqlx::query("UPDATE unified_auth_sdk_replay_clock SET last_database_time=UNIX_TIMESTAMP()+120 WHERE app_id=?")
        .bind(app.as_bytes()).execute(&pool).await.unwrap();
    let different = UnifiedSdkReplayIntent::new(&self::envelope(&app, "operation-3")).unwrap();
    assert!(matches!(
        store.claim(different).await,
        Err(UnifiedSdkReplayError::Unknown(_))
    ));
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh guarded MySQL 8 schema with replay retention migration 12"]
async fn isolated_mysql_replay_retention_is_bounded_and_reconciles_lost_commit() {
    use astral_types::unified_authorization::AuthorizationId;
    use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode};
    use std::{env, net::SocketAddr, str::FromStr};

    let (pool, authority) = isolated_pool().await;
    let timeout = Duration::from_secs(25);
    let store = UnifiedSdkReplayStore::open(&pool, &authority, timeout)
        .await
        .unwrap();
    let cleanup = UnifiedSdkReplayRetention::open(&pool, &authority, timeout)
        .await
        .unwrap();
    let app = format!("retention_{}", Uuid::new_v4().simple());
    let live = store
        .claim(UnifiedSdkReplayIntent::new(&envelope(&app, "live")).unwrap())
        .await
        .unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    // These synthetic expired rows and counter updates are only a disposable
    // fixture. Real writers must take the app clock lock and update atomically.
    for value in 1_u8..=3 {
        sqlx::query("INSERT INTO unified_auth_sdk_replay_claim (app_id,nonce_digest,request_digest,claim_token,created_at,request_valid_until,retain_until) VALUES (?,?,?,?,?,?,?)")
            .bind(app.as_bytes()).bind([value;32].as_slice()).bind([value+20;32].as_slice()).bind([value+40;16].as_slice())
            .bind(now-200).bind(now-180).bind(now-100).execute(&pool).await.unwrap();
    }
    sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=4 WHERE app_id=?")
        .bind(app.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    let op1 = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    let op2 = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    let (one, two) = tokio::join!(cleanup.collect(op1, &app, 2), cleanup.collect(op2, &app, 2));
    let one = one.unwrap();
    let two = two.unwrap();
    assert_eq!(one.deleted_count + two.deleted_count, 3);
    assert_eq!(cleanup.reconcile(op1, &app, 2).await.unwrap(), one);
    assert_eq!(
        cleanup.reconcile(op1, &app, 3).await.unwrap_err(),
        UnifiedSdkRetentionError::Conflict
    );
    assert_eq!(
        cleanup.reconcile(op1, "other_app", 2).await.unwrap_err(),
        UnifiedSdkRetentionError::Conflict
    );
    assert_eq!(
        cleanup.collect(op1, &app, 2).await.unwrap_err(),
        UnifiedSdkRetentionError::Conflict
    );
    assert_eq!(store.check_receipt(&live).await, Ok(()));
    let count: u32 =
        sqlx::query_scalar("SELECT claim_count FROM unified_auth_sdk_replay_budget WHERE app_id=?")
            .bind(app.as_bytes())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
    sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=8192 WHERE app_id=?")
        .bind(app.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        store
            .claim(UnifiedSdkReplayIntent::new(&envelope(&app, "at-capacity")).unwrap())
            .await,
        Err(UnifiedSdkReplayError::Capacity)
    ));
    sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=1 WHERE app_id=?")
        .bind(app.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    // A nonzero count drift must stop cleanup before any deletion.
    sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=2 WHERE app_id=?")
        .bind(app.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    let drift_op = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    assert_eq!(
        cleanup.collect(drift_op, &app, 2).await.unwrap_err(),
        UnifiedSdkRetentionError::Unknown
    );
    sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=1 WHERE app_id=?")
        .bind(app.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_sdk_replay_clock SET last_database_time=UNIX_TIMESTAMP()+120 WHERE app_id=?")
        .bind(app.as_bytes()).execute(&pool).await.unwrap();
    let op3 = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    assert_eq!(
        cleanup.collect(op3, &app, 2).await.unwrap_err(),
        UnifiedSdkRetentionError::Unknown
    );
    assert_eq!(
        cleanup.reconcile(op3, &app, 2).await.unwrap_err(),
        UnifiedSdkRetentionError::Unknown
    );
    sqlx::query("UPDATE unified_auth_sdk_replay_clock SET last_database_time=UNIX_TIMESTAMP() WHERE app_id=?")
        .bind(app.as_bytes()).execute(&pool).await.unwrap();

    // Fault only the cleanup COMMIT response, not the schema preflight.
    sqlx::query("INSERT INTO unified_auth_sdk_replay_claim (app_id,nonce_digest,request_digest,claim_token,created_at,request_valid_until,retain_until) VALUES (?,?,?,?,?,?,?)")
        .bind(app.as_bytes()).bind([9u8;32].as_slice()).bind([29u8;32].as_slice()).bind([49u8;16].as_slice())
        .bind(now-200).bind(now-180).bind(now-100).execute(&pool).await.unwrap();
    sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=2 WHERE app_id=?")
        .bind(app.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
    // A late fault during deletion must roll back the row, counter and audit.
    // This trigger exists only in the disposable schema and is removed before
    // testing the lost-COMMIT path.
    sqlx::raw_sql("CREATE TRIGGER unified_rehearsal_replay_delete_failure BEFORE DELETE ON unified_auth_sdk_replay_claim FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='isolated deletion fault'")
        .execute(&pool).await.unwrap();
    let failed_op = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    assert_eq!(
        cleanup.collect(failed_op, &app, 2).await.unwrap_err(),
        UnifiedSdkRetentionError::Unknown
    );
    let (still_present, unchanged_count, missing_audit): (i64,u32,i64)=sqlx::query_as("SELECT (SELECT COUNT(*) FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=?), (SELECT claim_count FROM unified_auth_sdk_replay_budget WHERE app_id=?), (SELECT COUNT(*) FROM unified_auth_sdk_replay_gc WHERE operation_id=?)")
        .bind(app.as_bytes()).bind([9u8;32].as_slice()).bind(app.as_bytes()).bind(failed_op.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!((still_present, unchanged_count, missing_audit), (1, 2, 0));
    sqlx::raw_sql("DROP TRIGGER unified_rehearsal_replay_delete_failure")
        .execute(&pool)
        .await
        .unwrap();
    let source_url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    let options = MySqlConnectOptions::from_str(&source_url).unwrap();
    let upstream: SocketAddr = format!("{}:{}", options.get_host(), options.get_port())
        .parse()
        .unwrap();
    let (address, proxy) = commit_fault_proxy::start(upstream, false).await.unwrap();
    let fault_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(timeout)
        .connect_with(
            options
                .host("127.0.0.1")
                .port(address.port())
                .ssl_mode(MySqlSslMode::Disabled),
        )
        .await
        .unwrap();
    let fault_cleanup =
        retention::UnifiedSdkReplayRetention::with_test_pool(fault_pool.clone(), authority.clone());
    let op4 = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    assert_eq!(
        fault_cleanup.collect(op4, &app, 2).await.unwrap_err(),
        UnifiedSdkRetentionError::Unknown
    );
    assert!(tokio::time::timeout(timeout, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap());
    assert_eq!(
        cleanup.reconcile(op4, &app, 2).await.unwrap().deleted_count,
        1
    );
    let old: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=?")
        .bind(app.as_bytes()).bind([9u8;32].as_slice()).fetch_one(&pool).await.unwrap();
    let after: u32 =
        sqlx::query_scalar("SELECT claim_count FROM unified_auth_sdk_replay_budget WHERE app_id=?")
            .bind(app.as_bytes())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((old, after), (0, 1));
    let present: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=?")
        .bind(app.as_bytes()).bind(live.intent.nonce_digest.as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(present, 1);
    // Fill only this disposable app's audit budget; the owner must stop
    // instead of discarding existing records or deleting further claims.
    let filled = sqlx::query("INSERT INTO unified_auth_sdk_replay_gc (operation_id,app_id,batch_limit,cutoff,deleted_count,deleted_sha256,committed_at) WITH RECURSIVE seq(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM seq WHERE n<63) SELECT UNHEX(LPAD(HEX(a.n*64+b.n+1000000),32,'0')),?,1,?,0,?,? FROM seq a CROSS JOIN seq b WHERE a.n*64+b.n<4093")
        .bind(app.as_bytes()).bind(now-100).bind([0x5du8;32].as_slice()).bind(now-100)
        .execute(&pool).await.unwrap();
    assert_eq!(filled.rows_affected(), 4093);
    let op5 = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    assert_eq!(
        cleanup.collect(op5, &app, 2).await.unwrap_err(),
        UnifiedSdkRetentionError::Capacity
    );
    let audits: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_sdk_replay_gc WHERE app_id=?",
    )
    .bind(app.as_bytes())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 4096);
    fault_pool.close().await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh guarded MySQL 8 schema with base and replay migration 05 but without 12"]
async fn isolated_mysql_retention_migration_refuses_old_state_and_checks_shape() {
    let (pool, authority) = isolated_pool().await;
    let sql =
        include_str!("../../unified-migrations/20261209000012_unified_sdk_replay_retention.sql");
    let base = include_bytes!("../../unified-migrations/20261207000001_unified_authorization.sql");
    let replay = include_bytes!("../../unified-migrations/20261209000005_unified_sdk_replay.sql");
    let mut conn = pool.acquire().await.unwrap();
    sqlx::query("SET @unified_expected_database=?,@unified_expected_server_uuid=?,@unified_run_id=?,@unified_artifact_sha256=?,@unified_base_artifact_sha256=?,@unified_replay_artifact_sha256=?,@unified_approval_ref=?,@unified_backup_ref=?,@unified_recovery_ref=?")
        .bind(std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap()).bind(std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap())
        .bind(std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap()).bind(hex::encode(Sha256::digest(sql.as_bytes())))
        .bind(hex::encode(Sha256::digest(base))).bind(hex::encode(Sha256::digest(replay)))
        .bind("isolated-rehearsal").bind("disposable-empty").bind("discard-container")
        .execute(&mut *conn).await.unwrap();
    let body = sql
        .split_once("DELIMITER $$\n")
        .unwrap()
        .1
        .split_once("END$$\nDELIMITER ;")
        .unwrap()
        .0;
    sqlx::raw_sql(&format!("{body}END"))
        .execute(&mut *conn)
        .await
        .unwrap();
    let call = "CALL unified_sdk_replay_retention_migrate_20261209000012()";
    sqlx::query("SET @unified_expected_database=?")
        .bind("astral_rehearsal_wrong")
        .execute(&mut *conn)
        .await
        .unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *conn).await.is_err());
    sqlx::query("SET @unified_expected_database=?")
        .bind(std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TABLE unified_rehearsal_replay_collision (n INT NOT NULL, CONSTRAINT ck_sdk_replay_budget CHECK (n>0)) ENGINE=InnoDB").execute(&mut *conn).await.unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *conn).await.is_err());
    sqlx::raw_sql("DROP TABLE unified_rehearsal_replay_collision")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_sdk_replay_clock (app_id,last_database_time) VALUES ('old_app',1)").execute(&mut *conn).await.unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *conn).await.is_err());
    let tables:i64=sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('unified_auth_sdk_replay_retention_run','unified_auth_sdk_replay_budget','unified_auth_sdk_replay_gc')").fetch_one(&mut *conn).await.unwrap();
    assert_eq!(tables, 0);
    sqlx::query("DELETE FROM unified_auth_sdk_replay_clock WHERE app_id='old_app'")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::raw_sql(call).execute(&mut *conn).await.unwrap();
    assert!(sqlx::raw_sql(call).execute(&mut *conn).await.is_err());
    sqlx::raw_sql("DROP PROCEDURE unified_sdk_replay_retention_migrate_20261209000012")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(
        retention_schema::verify(&pool, &authority, Duration::from_secs(25)).await,
        Ok(())
    );
    sqlx::raw_sql("ALTER TABLE unified_auth_sdk_replay_budget DROP CHECK ck_sdk_replay_budget")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        retention_schema::verify(&pool, &authority, Duration::from_secs(25)).await,
        Err(UnifiedSdkReplaySchemaError::Mismatch)
    );
    pool.close().await;
}
