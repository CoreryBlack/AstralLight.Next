//! Run the peer first. Use a dedicated, empty database and broker vhost for this pair.
use super::*;
use astral_mq::unified_session_fence::LapinSessionFenceSubscription;

pub(super) fn peer_node() -> String {
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    assert!(!run.is_empty() && run.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    assert_eq!(
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
        format!("astral_rehearsal_{run}")
    );
    format!("peer-{run}")
}

pub(super) async fn runner_connection() -> Connection {
    let rabbit_url =
        env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").expect("isolated RabbitMQ URL required");
    let uri: AMQPUri = rabbit_url.parse().unwrap();
    assert!(
        uri.authority.host == "localhost"
            || uri
                .authority
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    Connection::connect(&rabbit_url, ConnectionProperties::default())
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires a cross_host_runner_sender in another process"]
async fn cross_host_runner_peer() {
    let identity = NodeIdentity::try_from_parts("test-region", peer_node()).unwrap();
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let connection = runner_connection().await;
    let mut subscription = LapinSessionFenceSubscription::connect(&connection, &identity, 1)
        .await
        .unwrap();
    eprintln!("peer subscribed, start cross_host_runner_sender");
    let delivery = tokio::time::timeout(Duration::from_secs(90), subscription.next_delivery())
        .await
        .expect("sender did not publish")
        .expect("subscription closed")
        .unwrap();
    let event = UnifiedSessionFence::decode(delivery.bytes()).unwrap();
    let operation = event.operation_id().unwrap();
    assert_eq!(delivery.message_id(), Some(operation.to_string().as_str()));
    let expected: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_session_rotation_outbox WHERE message_id=? AND operation_id=?"
    ).bind(operation.as_bytes().as_slice()).bind(operation.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(delivery.bytes(), expected.as_slice());
    let attempt = SessionFenceInboxAttempt::new(
        identity,
        operation,
        event.payload().target_tenant_id,
        0,
        id(),
        b"peer-worker".to_vec(),
        Duration::from_secs(30),
    )
    .unwrap();
    let invalidator = RecordingInvalidator {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    assert_eq!(
        consume_session_fence_broker_delivery(
            &pool,
            &authority,
            &attempt,
            delivery,
            &invalidator,
            DEADLINE,
        )
        .await
        .unwrap(),
        SessionFenceInboxOutcome::AckReady
    );
    assert_eq!(invalidator.calls.load(Ordering::SeqCst), 1);
    subscription.close().await.unwrap();
    connection.close(200, "done".into()).await.unwrap();
}
