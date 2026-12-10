//! Isolated credential-fence schema, delivery and crash-recovery contracts.
//! A passing broker ACK is not proof of complete deployment node coverage.

use super::*;
use astral_db::unified_credential_fence_schema::verify_credential_fence_schema;
use astral_identity::auth::unified::CredentialFenceWorker;
use astral_mq::{
    config::NodeIdentity,
    unified_credential_fence::{
        credential_fence_dead_queue_name, credential_fence_queue_name,
        declare_credential_fence_node, UNIFIED_CREDENTIAL_FENCE_EXCHANGE,
    },
};
use lapin::options::QueueDeleteOptions;

fn node() -> NodeIdentity {
    NodeIdentity::try_from_parts("test-region", format!("cred-{}", Uuid::new_v4().simple()))
        .unwrap()
}
async fn broker() -> Arc<Connection> {
    let url = env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").expect("isolated RabbitMQ URL required");
    let uri: AMQPUri = url.parse().expect("RabbitMQ URL must parse");
    assert!(
        uri.authority.host == "localhost"
            || uri
                .authority
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    Arc::new(
        Connection::connect(&url, ConnectionProperties::default())
            .await
            .unwrap(),
    )
}
async fn start(
    f: &Fixture,
    connection: Arc<Connection>,
    node: &NodeIdentity,
) -> (CredentialFenceWorker, Arc<RevokedSessionSet>) {
    let denied = Arc::new(RevokedSessionSet::new(64));
    let worker = CredentialFenceWorker::start(
        f.pool.clone(),
        test_authority(),
        connection,
        node.clone(),
        denied.clone(),
    )
    .await
    .unwrap();
    (worker, denied)
}
async fn issue(f: &Fixture) -> (String, AuthorizationId) {
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let session = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(issued.access_token())
        .unwrap()
        .candidate_token_session()
        .binding
        .session_id;
    (issued.refresh_token().to_owned(), session)
}
async fn revoke(f: &Fixture, refresh: &str) -> (AuthorizationId, Vec<u8>) {
    let operation = id();
    f.service
        .revoke_credential(operation, refresh, &test_fence_context(operation))
        .await
        .unwrap();
    let wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_credential_fence_outbox WHERE message_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    (operation, wire)
}
async fn wait_receipt(
    f: &Fixture,
    node: &NodeIdentity,
    operation: AuthorizationId,
    generation: u64,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_credential_fence_inbox WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='APPLIED' AND lease_generation=? AND attempt_count=?")
            .bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(operation.as_bytes().as_slice()).bind(generation).bind(generation)
            .fetch_one(&f.pool).await.unwrap();
        if count == 1 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "credential fence receipt did not reach APPLIED"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
async fn cleanup(connection: &Connection, nodes: &[&NodeIdentity]) {
    let channel = connection.create_channel().await.unwrap();
    for node in nodes {
        for queue in [
            credential_fence_queue_name(node),
            credential_fence_dead_queue_name(node),
        ] {
            channel
                .queue_delete(queue.as_str().into(), QueueDeleteOptions::default())
                .await
                .unwrap();
        }
    }
    connection.close(200, "test complete".into()).await.unwrap();
}

#[tokio::test]
#[ignore = "requires a fresh, guarded MySQL 8 schema including migration 11"]
async fn credential_fence_schema_rejects_marker_index_and_check_drift() {
    let f = fixture().await;
    let authority = test_authority();
    let verify = || verify_credential_fence_schema(&f.pool, &authority, CAPTURE_DEADLINE);
    verify().await.unwrap();
    let original: Vec<u8> =
        sqlx::query_scalar("SELECT artifact_sha256 FROM unified_auth_credential_fence_schema_run")
            .fetch_one(&f.pool)
            .await
            .unwrap();
    sqlx::query("UPDATE unified_auth_credential_fence_schema_run SET artifact_sha256=?")
        .bind([1u8; 32].as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(verify().await.is_err());
    sqlx::query("UPDATE unified_auth_credential_fence_schema_run SET artifact_sha256=?")
        .bind(original)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_outbox DROP INDEX ix_unified_cred_fence_outbox_work").execute(&f.pool).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_outbox ADD INDEX ix_unified_cred_fence_outbox_work (delivery_state,available_at,message_id)").execute(&f.pool).await.unwrap();
    sqlx::raw_sql(
        "ALTER TABLE unified_auth_credential_fence_outbox MODIFY lease_owner VARBINARY(254) NULL",
    )
    .execute(&f.pool)
    .await
    .unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql(
        "ALTER TABLE unified_auth_credential_fence_outbox MODIFY lease_owner VARBINARY(255) NULL",
    )
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_outbox DROP FOREIGN KEY fk_unified_cred_fence_source")
        .execute(&f.pool).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_outbox ADD CONSTRAINT fk_unified_cred_fence_source FOREIGN KEY (message_id) REFERENCES unified_auth_credential_revocation(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT")
        .execute(&f.pool).await.unwrap();
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_outbox DROP FOREIGN KEY fk_unified_cred_fence_outbox_intent")
        .execute(&f.pool).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_outbox ADD CONSTRAINT fk_unified_cred_fence_outbox_intent FOREIGN KEY (message_id) REFERENCES unified_auth_credential_fence_intent(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT")
        .execute(&f.pool).await.unwrap();
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_intent DROP CHECK ck_unified_cred_fence_intent_ids")
        .execute(&f.pool).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_intent ADD CONSTRAINT ck_unified_cred_fence_intent_ids CHECK (operation_id<>0x00000000000000000000000000000000 AND wire_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000)")
        .execute(&f.pool).await.unwrap();
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_outbox DROP CHECK ck_unified_cred_fence_outbox_time, ADD CONSTRAINT ck_unified_cred_fence_outbox_time CHECK (available_at>=0)").execute(&f.pool).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("ALTER TABLE unified_auth_credential_fence_outbox DROP CHECK ck_unified_cred_fence_outbox_time, ADD CONSTRAINT ck_unified_cred_fence_outbox_time CHECK (available_at>0)").execute(&f.pool).await.unwrap();
    sqlx::raw_sql("CREATE TRIGGER unified_cred_fence_test_trigger BEFORE INSERT ON unified_auth_credential_fence_outbox FOR EACH ROW SET NEW.available_at=NEW.available_at")
        .execute(&f.pool).await.unwrap();
    assert!(verify().await.is_err());
    sqlx::raw_sql("DROP TRIGGER unified_cred_fence_test_trigger")
        .execute(&f.pool)
        .await
        .unwrap();
    verify().await.unwrap();
}

#[tokio::test]
#[ignore = "requires disposable MySQL 8.0.22+ with CREATE USER and the credential fence schema"]
async fn intent_reader_can_take_shared_lock_but_cannot_change_the_intent() {
    fn permission_denied(result: Result<sqlx::mysql::MySqlQueryResult, sqlx::Error>) -> bool {
        match result {
            Err(sqlx::Error::Database(error)) => error
                .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                .is_some_and(|mysql| matches!(mysql.number(), 1142 | 1143)),
            _ => false,
        }
    }
    let f = fixture().await;
    let (refresh, _) = issue(&f).await;
    let (operation, wire) = revoke(&f, &refresh).await;
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    assert!(database
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    // A run-scoped account is created only in the disposable server and is
    // removed even if any of the grant/connection/privilege checks fail.
    let suffix = Uuid::new_v4().simple().to_string();
    let user = format!("cf_{}", &suffix[..20]);
    let password = Uuid::new_v4().simple().to_string();
    sqlx::raw_sql(&format!(
        "CREATE USER '{user}'@'%' IDENTIFIED BY '{password}'"
    ))
    .execute(&f.pool)
    .await
    .expect("disposable test user creation failed");
    let result: Result<(), &'static str> = async {
        sqlx::raw_sql(&format!("GRANT SELECT ON `{database}`.`unified_auth_credential_fence_intent` TO '{user}'@'%'"))
            .execute(&f.pool).await.map_err(|_| "grant failed")?;
        let options = MySqlConnectOptions::from_str(&env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").map_err(|_| "test URL missing")?)
            .map_err(|_| "test URL invalid")?.username(&user).password(&password);
        let reader = MySqlPoolOptions::new().max_connections(1).acquire_timeout(DEADLINE)
            .connect_with(options).await.map_err(|_| "reader connection failed")?;
        let checks: Result<(), &'static str> = async {
            let mut tx = reader.begin().await.map_err(|_| "reader transaction failed")?;
            let stored: Vec<u8> = sqlx::query_scalar("SELECT wire_sha256 FROM unified_auth_credential_fence_intent WHERE operation_id=? FOR SHARE")
                .bind(operation.as_bytes().as_slice()).fetch_one(&mut *tx).await.map_err(|_| "shared read failed")?;
            if stored != Sha256::digest(&wire).to_vec() { return Err("intent digest differs"); }
            tx.rollback().await.map_err(|_| "reader rollback failed")?;
            let update = sqlx::query("UPDATE unified_auth_credential_fence_intent SET wire_sha256=? WHERE operation_id=?")
                .bind([5u8; 32].as_slice()).bind(operation.as_bytes().as_slice()).execute(&reader).await;
            let delete = sqlx::query("DELETE FROM unified_auth_credential_fence_intent WHERE operation_id=?")
                .bind(operation.as_bytes().as_slice()).execute(&reader).await;
            if !permission_denied(update) || !permission_denied(delete) {
                return Err("reader mutation was not denied by database privilege");
            }
            Ok(())
        }.await;
        reader.close().await;
        checks
    }.await;
    let cleanup = sqlx::raw_sql(&format!("DROP USER '{user}'@'%'"))
        .execute(&f.pool)
        .await;
    assert!(cleanup.is_ok(), "disposable test user cleanup failed");
    assert_eq!(result, Ok(()));
}

#[tokio::test]
#[ignore = "requires explicitly guarded MySQL 8 and RabbitMQ"]
async fn credential_fence_reaches_two_nodes_and_all_credential_sessions() {
    let f = fixture().await;
    let (refresh, first) = issue(&f).await;
    let (_, second) = issue(&f).await;
    let connection = broker().await;
    let a = node();
    let b = node();
    let (worker_a, denied_a) = start(&f, connection.clone(), &a).await;
    let (worker_b, denied_b) = start(&f, connection.clone(), &b).await;
    let (operation, _) = revoke(&f, &refresh).await;
    wait_receipt(&f, &a, operation, 1).await;
    wait_receipt(&f, &b, operation, 1).await;
    assert!(denied_a.contains(first) && denied_a.contains(second));
    assert!(denied_b.contains(first) && denied_b.contains(second));
    worker_a.shutdown_join().await.unwrap();
    worker_b.shutdown_join().await.unwrap();
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_credential_fence_outbox WHERE message_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state, b"DELIVERED");
    cleanup(&connection, &[&a, &b]).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded MySQL 8 and RabbitMQ"]
async fn credential_fence_recovers_expired_sender_and_node_leases() {
    let f = fixture().await;
    let (refresh, session) = issue(&f).await;
    let (operation, wire) = revoke(&f, &refresh).await;
    let node = node();
    let digest: [u8; 32] = Sha256::digest(&wire).into();
    sqlx::query("UPDATE unified_auth_credential_fence_outbox SET delivery_state='LEASED',lease_owner=?,lease_token=?,lease_generation=1,lease_until=UNIX_TIMESTAMP()-1,attempt_count=1 WHERE message_id=?")
        .bind(b"lost-relay".as_slice()).bind(id().as_bytes().as_slice()).bind(operation.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_credential_fence_inbox (node_region,node_id,message_id,wire_sha256,receipt_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,received_at,applied_at) VALUES (?,?,?,?,'PROCESSING',?,?,1,UNIX_TIMESTAMP()-1,1,UNIX_TIMESTAMP()-2,NULL)")
        .bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(operation.as_bytes().as_slice()).bind(digest.as_slice()).bind(b"lost-consumer".as_slice()).bind(id().as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    let connection = broker().await;
    let (worker, denied) = start(&f, connection.clone(), &node).await;
    wait_receipt(&f, &node, operation, 2).await;
    assert!(denied.contains(session));
    let outbox: (Vec<u8>,u64,u32) = sqlx::query_as("SELECT delivery_state,lease_generation,attempt_count FROM unified_auth_credential_fence_outbox WHERE message_id=?").bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(outbox, (b"DELIVERED".to_vec(), 2, 2));
    worker.shutdown_join().await.unwrap();
    cleanup(&connection, &[&node]).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded MySQL 8 and RabbitMQ"]
async fn credential_fence_expired_sending_is_never_republished() {
    let f = fixture().await;
    let (refresh, _) = issue(&f).await;
    let (operation, _) = revoke(&f, &refresh).await;
    let other = fixture().await;
    let (other_refresh, _) = issue(&other).await;
    let (pending_operation, _) = revoke(&other, &other_refresh).await;
    sqlx::query("UPDATE unified_auth_credential_fence_outbox SET delivery_state='SENDING',lease_owner=?,lease_token=?,lease_generation=1,lease_until=UNIX_TIMESTAMP()-1,attempt_count=1 WHERE message_id=?")
        .bind(b"lost-sender".as_slice()).bind(id().as_bytes().as_slice()).bind(operation.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    let node = node();
    let connection = broker().await;
    let channel = connection.create_channel().await.unwrap();
    declare_credential_fence_node(&channel, &node)
        .await
        .unwrap();
    let denied = Arc::new(RevokedSessionSet::new(64));
    let mut held = f.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT message_id FROM unified_auth_credential_fence_outbox WHERE message_id=? FOR UPDATE",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&mut *held)
    .await
    .unwrap();
    let locked = CredentialFenceWorker::start(
        f.pool.clone(),
        test_authority(),
        connection.clone(),
        node.clone(),
        denied.clone(),
    )
    .await;
    assert!(matches!(locked, Err(ref reason) if reason.contains("unknown")));
    held.rollback().await.unwrap();
    let result = CredentialFenceWorker::start(
        f.pool.clone(),
        test_authority(),
        connection.clone(),
        node.clone(),
        denied.clone(),
    )
    .await;
    assert!(matches!(result, Err(ref reason) if reason.contains("reconciliation")));
    assert!(denied.is_empty());
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_credential_fence_outbox WHERE message_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state, b"IN_DOUBT");
    let pending: (Vec<u8>, u64) = sqlx::query_as("SELECT delivery_state,lease_generation FROM unified_auth_credential_fence_outbox WHERE message_id=?")
        .bind(pending_operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(pending, (b"PENDING".to_vec(), 0));
    let receipts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_credential_fence_inbox WHERE message_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(receipts, 0);
    cleanup(&connection, &[&node]).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded MySQL 8 and RabbitMQ"]
async fn credential_fence_rejects_wrong_broker_identity_before_applying() {
    let f = fixture().await;
    let (refresh, session) = issue(&f).await;
    let (operation, wire) = revoke(&f, &refresh).await;
    let node = node();
    let connection = broker().await;
    let channel = connection.create_channel().await.unwrap();
    declare_credential_fence_node(&channel, &node)
        .await
        .unwrap();
    channel
        .basic_publish(
            UNIFIED_CREDENTIAL_FENCE_EXCHANGE.into(),
            "".into(),
            BasicPublishOptions::default(),
            &wire,
            BasicProperties::default().with_message_id(id().to_string().into()),
        )
        .await
        .unwrap()
        .await
        .unwrap();
    let (worker, denied) = start(&f, connection.clone(), &node).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    loop {
        if channel
            .basic_get(
                credential_fence_dead_queue_name(&node).as_str().into(),
                BasicGetOptions { no_ack: true },
            )
            .await
            .unwrap()
            .is_some()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "invalid broker identity not rejected"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    wait_receipt(&f, &node, operation, 1).await;
    assert!(denied.contains(session));
    worker.shutdown_join().await.unwrap();
    cleanup(&connection, &[&node]).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded MySQL 8 and RabbitMQ"]
async fn credential_fence_inbox_digest_conflict_preserves_unacked_delivery() {
    let f = fixture().await;
    let (refresh, session) = issue(&f).await;
    let (operation, _) = revoke(&f, &refresh).await;
    let node = node();
    sqlx::query("INSERT INTO unified_auth_credential_fence_inbox (node_region,node_id,message_id,wire_sha256,receipt_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,received_at,applied_at) VALUES (?,?,?,?,'PENDING',NULL,NULL,0,NULL,0,UNIX_TIMESTAMP(),NULL)")
        .bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(operation.as_bytes().as_slice()).bind([1u8;32].as_slice())
        .execute(&f.pool).await.unwrap();
    let connection = broker().await;
    let (mut worker, denied) = start(&f, connection.clone(), &node).await;
    let reason = tokio::time::timeout(Duration::from_secs(45), worker.wait_unexpected_exit())
        .await
        .unwrap();
    assert!(reason.contains("conflicts"));
    assert!(!denied.contains(session));
    let channel = connection.create_channel().await.unwrap();
    let returned = channel
        .basic_get(
            credential_fence_queue_name(&node).as_str().into(),
            BasicGetOptions { no_ack: true },
        )
        .await
        .unwrap();
    assert!(
        returned.is_some(),
        "conflicting delivery should have been requeued"
    );
    cleanup(&connection, &[&node]).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded MySQL 8 and RabbitMQ"]
async fn credential_fence_waits_for_a_live_node_lease_before_recovery() {
    let f = fixture().await;
    let (refresh, session) = issue(&f).await;
    let (operation, wire) = revoke(&f, &refresh).await;
    let node = node();
    let digest: [u8; 32] = Sha256::digest(&wire).into();
    sqlx::query("INSERT INTO unified_auth_credential_fence_inbox (node_region,node_id,message_id,wire_sha256,receipt_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,received_at,applied_at) VALUES (?,?,?,?,'PROCESSING',?,?,1,UNIX_TIMESTAMP()+45,1,UNIX_TIMESTAMP(),NULL)")
        .bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(operation.as_bytes().as_slice()).bind(digest.as_slice()).bind(b"live-owner".as_slice()).bind(id().as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    let connection = broker().await;
    let (worker, denied) = start(&f, connection.clone(), &node).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(35);
    loop {
        let sent: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_credential_fence_outbox WHERE message_id=? AND delivery_state='DELIVERED'")
            .bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
        if sent == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "credential fence was not sent"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_credential_fence_inbox WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PROCESSING' AND lease_generation=1 AND lease_until>UNIX_TIMESTAMP()")
        .bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(live, 1);
    assert!(!denied.contains(session));
    wait_receipt(&f, &node, operation, 2).await;
    assert!(denied.contains(session));
    worker.shutdown_join().await.unwrap();
    cleanup(&connection, &[&node]).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded MySQL 8 and RabbitMQ"]
async fn credential_fence_rejects_audit_digest_drift_before_publishing() {
    let f = fixture().await;
    let (refresh, session) = issue(&f).await;
    let (operation, wire) = revoke(&f, &refresh).await;
    let original: Vec<u8> = sqlx::query_scalar(
        "SELECT request_digest FROM unified_auth_credential_revocation WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE unified_auth_credential_revocation SET request_digest=? WHERE operation_id=?",
    )
    .bind([3u8; 32].as_slice())
    .bind(operation.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let node = node();
    let connection = broker().await;
    let (mut first, denied) = start(&f, connection.clone(), &node).await;
    let reason = tokio::time::timeout(Duration::from_secs(45), first.wait_unexpected_exit())
        .await
        .unwrap();
    assert!(reason.contains("conflicts"));
    assert!(!denied.contains(session));
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_credential_fence_outbox WHERE message_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state, b"PENDING");
    sqlx::query(
        "UPDATE unified_auth_credential_revocation SET request_digest=? WHERE operation_id=?",
    )
    .bind(original)
    .bind(operation.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let event = astral_mq::unified_credential_fence::UnifiedCredentialFence::decode(&wire).unwrap();
    let altered_context = astral_mq::unified_session_fence::SessionFenceContext::new(
        "other-test-region".into(),
        operation.to_string(),
    )
    .unwrap();
    let altered = astral_mq::unified_credential_fence::UnifiedCredentialFence::new(
        operation,
        event.payload().clone(),
        &altered_context,
        event.recorded_at().unwrap(),
    )
    .unwrap()
    .encode()
    .unwrap();
    let altered_hash: [u8; 32] = Sha256::digest(&altered).into();
    sqlx::query("UPDATE unified_auth_credential_fence_outbox SET wire_envelope=?,wire_sha256=? WHERE message_id=?")
        .bind(&altered).bind(altered_hash.as_slice()).bind(operation.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    let (mut second, denied) = start(&f, connection.clone(), &node).await;
    let reason = tokio::time::timeout(Duration::from_secs(45), second.wait_unexpected_exit())
        .await
        .unwrap();
    assert!(reason.contains("conflicts"));
    assert!(!denied.contains(session));
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_credential_fence_outbox WHERE message_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state, b"PENDING");
    let original_hash: [u8; 32] = Sha256::digest(&wire).into();
    sqlx::query("UPDATE unified_auth_credential_fence_outbox SET wire_envelope=?,wire_sha256=? WHERE message_id=?")
        .bind(&wire).bind(original_hash.as_slice()).bind(operation.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    let (third, denied) = start(&f, connection.clone(), &node).await;
    wait_receipt(&f, &node, operation, 1).await;
    assert!(denied.contains(session));
    third.shutdown_join().await.unwrap();
    cleanup(&connection, &[&node]).await;
}

#[tokio::test]
#[ignore = "requires guarded MySQL 8 with the credential fence schema"]
async fn credential_fence_schema_rejects_unclaimed_terminal_states() {
    let f = fixture().await;
    let (refresh, _) = issue(&f).await;
    let (operation, wire) = revoke(&f, &refresh).await;
    let node = node();
    let digest: [u8; 32] = Sha256::digest(&wire).into();
    assert!(sqlx::query("UPDATE unified_auth_credential_fence_outbox SET delivery_state='DELIVERED' WHERE message_id=?")
        .bind(operation.as_bytes().as_slice()).execute(&f.pool).await.is_err());
    assert!(sqlx::query("UPDATE unified_auth_credential_fence_outbox SET delivery_state='DELIVERED',lease_generation=1,attempt_count=1,lease_token=? WHERE message_id=?")
        .bind([0u8;16].as_slice()).bind(operation.as_bytes().as_slice()).execute(&f.pool).await.is_err());
    assert!(sqlx::query("INSERT INTO unified_auth_credential_fence_inbox (node_region,node_id,message_id,wire_sha256,receipt_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,received_at,applied_at) VALUES (?,?,?,?,'APPLIED',NULL,NULL,0,NULL,0,UNIX_TIMESTAMP(),UNIX_TIMESTAMP())")
        .bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(operation.as_bytes().as_slice()).bind(digest.as_slice()).execute(&f.pool).await.is_err());
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT delivery_state FROM unified_auth_credential_fence_outbox WHERE message_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(state, b"PENDING");
}
