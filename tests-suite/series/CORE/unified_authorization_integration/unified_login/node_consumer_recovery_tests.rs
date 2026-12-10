//! Runtime consumer recovery against isolated MySQL and RabbitMQ.

use super::*;
use astral_identity::auth::unified::{
    apply_session_fence_delivery, SessionFenceApplyError, SessionFenceInboxAttempt,
    SessionFenceInboxOutcome, SessionFenceInvalidator,
};
use astral_mq::{
    config::NodeIdentity,
    unified_session_fence::{
        session_fence_dead_queue_name, session_fence_queue_name, LapinSessionFencePublisher,
        UnifiedSessionFencePayload, UNIFIED_SESSION_FENCE_EXCHANGE,
    },
};

struct FailedInvalidation;

#[async_trait::async_trait]
impl SessionFenceInvalidator for FailedInvalidation {
    async fn invalidate(
        &self,
        _payload: &UnifiedSessionFencePayload,
    ) -> Result<(), SessionFenceApplyError> {
        Err(SessionFenceApplyError)
    }
}

struct InterruptedInvalidation(tokio::sync::Notify);

#[async_trait::async_trait]
impl SessionFenceInvalidator for InterruptedInvalidation {
    async fn invalidate(
        &self,
        _payload: &UnifiedSessionFencePayload,
    ) -> Result<(), SessionFenceApplyError> {
        self.0.notify_one();
        std::future::pending().await
    }
}

async fn prepared_logout(f: &Fixture) -> (AuthorizationId, AuthorizationId, Vec<u8>) {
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
    let operation = id();
    f.service
        .logout(
            operation,
            issued.refresh_token(),
            &test_fence_context(operation),
        )
        .await
        .unwrap();
    let wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_session_rotation_outbox WHERE message_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    (operation, session, wire)
}

fn node() -> NodeIdentity {
    NodeIdentity::try_from_parts(
        "test-region",
        format!("recover-{}", Uuid::new_v4().simple()),
    )
    .unwrap()
}

fn first_attempt(
    f: &Fixture,
    node: &NodeIdentity,
    operation: AuthorizationId,
) -> SessionFenceInboxAttempt {
    SessionFenceInboxAttempt::new(
        node.clone(),
        operation,
        f.identity.tenant_id,
        0,
        id(),
        b"interrupted-test-owner".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap()
}

struct RunningConsumer {
    connection: Arc<Connection>,
    publisher: LapinSessionFencePublisher,
    consumer: SessionFenceConsumerWorker,
    revoked: Arc<RevokedSessionSet>,
}

async fn start_broker(f: &Fixture, node: &NodeIdentity) -> RunningConsumer {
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
    let connection = Arc::new(
        Connection::connect(&url, ConnectionProperties::default())
            .await
            .unwrap(),
    );
    let channel = connection.create_channel().await.unwrap();
    let publisher = LapinSessionFencePublisher::new(channel).await.unwrap();
    let revoked = Arc::new(RevokedSessionSet::new(64));
    let consumer = SessionFenceConsumerWorker::start(
        f.pool.clone(),
        test_authority(),
        connection.clone(),
        node.clone(),
        revoked.clone(),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    RunningConsumer {
        connection,
        publisher,
        consumer,
        revoked,
    }
}

async fn publish_and_verify(
    f: &Fixture,
    node: &NodeIdentity,
    operation: AuthorizationId,
    session: AuthorizationId,
    running: RunningConsumer,
    expect_live_lease: bool,
) {
    let RunningConsumer {
        connection,
        publisher,
        consumer,
        revoked,
    } = running;
    let attempt = SessionFenceAttempt::new(
        operation,
        f.identity.tenant_id,
        0,
        id(),
        b"recovery-test-publisher".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(
        dispatch_session_fence(
            &f.pool,
            &test_authority(),
            &attempt,
            &publisher,
            CAPTURE_DEADLINE
        )
        .await
        .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    if expect_live_lease {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let still_processing: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_session_fence_inbox WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PROCESSING' AND lease_generation=1 AND lease_until>UNIX_TIMESTAMP()",
        )
        .bind(node.region().as_bytes())
        .bind(node.node().as_bytes())
        .bind(operation.as_bytes().as_slice())
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(still_processing, 1);
        assert!(!revoked.contains(session));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let applied: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_session_fence_inbox WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='APPLIED' AND lease_generation=2 AND attempt_count=2",
        )
        .bind(node.region().as_bytes())
        .bind(node.node().as_bytes())
        .bind(operation.as_bytes().as_slice())
        .fetch_one(&f.pool)
        .await
        .unwrap();
        if applied == 1 && revoked.contains(session) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "consumer failed to recover receipt"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Allow the separate broker ACK to complete, then verify no redelivery.
    tokio::time::sleep(Duration::from_secs(1)).await;
    consumer.shutdown_join().await.unwrap();
    let channel = connection.create_channel().await.unwrap();
    assert!(channel
        .basic_get(
            session_fence_queue_name(node).as_str().into(),
            BasicGetOptions::default()
        )
        .await
        .unwrap()
        .is_none());
    connection.close(200, "done".into()).await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
async fn node_consumer_recovers_pending_generation_and_rejects_wrong_message_id() {
    let f = fixture().await;
    let (operation, session, wire) = prepared_logout(&f).await;
    let node = node();
    assert_eq!(
        apply_session_fence_delivery(
            &f.pool,
            &test_authority(),
            &first_attempt(&f, &node, operation),
            &wire,
            &FailedInvalidation,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap(),
        SessionFenceInboxOutcome::Retry
    );
    let running = start_broker(&f, &node).await;
    let channel = running.connection.create_channel().await.unwrap();
    channel
        .basic_publish(
            UNIFIED_SESSION_FENCE_EXCHANGE.into(),
            "".into(),
            BasicPublishOptions::default(),
            &wire,
            BasicProperties::default().with_message_id(id().to_string().into()),
        )
        .await
        .unwrap()
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if channel
            .basic_get(
                session_fence_dead_queue_name(&node).as_str().into(),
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
            "mismatched message was not rejected"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!running.revoked.contains(session));
    publish_and_verify(&f, &node, operation, session, running, false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
async fn node_consumer_recovers_an_interrupted_processing_lease() {
    let f = fixture().await;
    let (operation, session, wire) = prepared_logout(&f).await;
    let node = node();
    let invalidator = Arc::new(InterruptedInvalidation(tokio::sync::Notify::new()));
    let task = {
        let pool = f.pool.clone();
        let attempt = first_attempt(&f, &node, operation);
        let invalidator = invalidator.clone();
        tokio::spawn(async move {
            apply_session_fence_delivery(
                &pool,
                &test_authority(),
                &attempt,
                &wire,
                invalidator.as_ref(),
                CAPTURE_DEADLINE,
            )
            .await
        })
    };
    tokio::time::timeout(CAPTURE_DEADLINE, invalidator.0.notified())
        .await
        .unwrap();
    task.abort();
    let _ = task.await;
    let running = start_broker(&f, &node).await;
    // The isolated fixture keeps the interrupted lease live long enough to
    // observe waiting, then allows exact recovery after it expires.
    let changed = sqlx::query("UPDATE unified_auth_session_fence_inbox SET lease_until=UNIX_TIMESTAMP()+20 WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PROCESSING'")
        .bind(node.region().as_bytes())
        .bind(node.node().as_bytes())
        .bind(operation.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    publish_and_verify(&f, &node, operation, session, running, true).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
async fn node_consumer_stops_and_preserves_delivery_when_receipt_conflicts() {
    let f = fixture().await;
    let (operation, session, wire) = prepared_logout(&f).await;
    let node = node();
    assert_eq!(
        apply_session_fence_delivery(
            &f.pool,
            &test_authority(),
            &first_attempt(&f, &node, operation),
            &wire,
            &FailedInvalidation,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap(),
        SessionFenceInboxOutcome::Retry
    );
    let changed = sqlx::query("UPDATE unified_auth_session_fence_inbox SET wire_sha256=? WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PENDING'")
        .bind([0u8; 32].as_slice())
        .bind(node.region().as_bytes())
        .bind(node.node().as_bytes())
        .bind(operation.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    let RunningConsumer {
        connection,
        publisher,
        mut consumer,
        revoked,
    } = start_broker(&f, &node).await;
    let attempt = SessionFenceAttempt::new(
        operation,
        f.identity.tenant_id,
        0,
        id(),
        b"conflict-test-publisher".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(
        dispatch_session_fence(
            &f.pool,
            &test_authority(),
            &attempt,
            &publisher,
            CAPTURE_DEADLINE
        )
        .await
        .unwrap(),
        SessionFenceDelivery::BrokerConfirmed
    );
    let reason = tokio::time::timeout(Duration::from_secs(40), consumer.wait_unexpected_exit())
        .await
        .unwrap();
    assert!(reason.contains("receipt observation failed"));
    assert!(!revoked.contains(session));
    let channel = connection.create_channel().await.unwrap();
    let redelivery = channel
        .basic_get(
            session_fence_queue_name(&node).as_str().into(),
            BasicGetOptions::default(),
        )
        .await
        .unwrap()
        .expect("unknown delivery must remain in the queue");
    assert!(redelivery.redelivered);
    assert_eq!(redelivery.data, wire);
    // Leave the inspected delivery unacknowledged; closing its channel
    // returns it to this run-owned queue for isolation cleanup.
    channel.close(200, "done".into()).await.unwrap();
    connection.close(200, "done".into()).await.unwrap();
}
