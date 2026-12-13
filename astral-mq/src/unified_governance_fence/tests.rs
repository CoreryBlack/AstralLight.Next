use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}
fn payload() -> GovernanceFenceNoticePayload {
    GovernanceFenceNoticePayload {
        cluster_id: id(1),
        database_fingerprint: [2; 32],
        membership_generation: 1,
        membership_digest: [3; 32],
        batch_id: id(4),
        batch_digest: [5; 32],
        plan_digest: [6; 32],
        transition_generation: 1,
        phase: GovernanceFenceNoticePhase::Prepare,
        rule_deltas: Vec::new(),
    }
}
fn context() -> SessionFenceContext {
    SessionFenceContext::new("local".into(), "trace-1".into()).unwrap()
}

#[test]
fn canonical_notice_roundtrips_and_each_transition_has_stable_identity() {
    let first =
        UnifiedGovernanceFenceNotice::from_payload(payload(), &context(), 1_700_000_000).unwrap();
    let repeated =
        UnifiedGovernanceFenceNotice::from_payload(payload(), &context(), 1_700_000_000).unwrap();
    assert_eq!(first.encode().unwrap(), repeated.encode().unwrap());
    assert_eq!(
        UnifiedGovernanceFenceNotice::decode(&first.encode().unwrap()).unwrap(),
        first
    );
    let mut next = payload();
    next.phase = GovernanceFenceNoticePhase::Published;
    next.transition_generation = 2;
    let next = UnifiedGovernanceFenceNotice::from_payload(next, &context(), 1_700_000_000).unwrap();
    assert_ne!(first.message_id(), next.message_id());
}

#[test]
fn unknown_fields_and_tampering_are_rejected() {
    let notice =
        UnifiedGovernanceFenceNotice::from_payload(payload(), &context(), 1_700_000_000).unwrap();
    let bytes = notice.encode().unwrap();
    let mut extra: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    extra["unexpected"] = serde_json::json!(true);
    assert!(UnifiedGovernanceFenceNotice::decode(&serde_json::to_vec(&extra).unwrap()).is_err());
    let mut altered: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    altered["payload"]["transitionGeneration"] = serde_json::json!(2);
    assert!(UnifiedGovernanceFenceNotice::decode(&serde_json::to_vec(&altered).unwrap()).is_err());
    let mut invalid = payload();
    invalid.membership_generation = 0;
    assert!(
        UnifiedGovernanceFenceNotice::from_payload(invalid, &context(), 1_700_000_000).is_err()
    );
}

/// Requires a task-exclusive broker, not a shared production vhost. The test
/// exercises transport only; broker confirmation is never an APPLIED proof.
#[tokio::test]
#[ignore = "requires an explicitly isolated RabbitMQ instance"]
async fn rabbit_fanout_redelivery_prefetch_and_ack_are_distinct() {
    use crate::config::NodeIdentity;
    use lapin::{options::QueueDeleteOptions, uri::AMQPUri, Connection, ConnectionProperties};
    use std::{net::IpAddr, time::Duration};

    let url = std::env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").expect("isolated broker required");
    let uri: AMQPUri = url.parse().expect("valid broker URI required");
    assert!(
        uri.authority.host == "localhost"
            || uri
                .authority
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    let timeout = Duration::from_secs(15);
    tokio::time::timeout(timeout, async {
        let connection = Connection::connect(&url, ConnectionProperties::default())
            .await
            .unwrap();
        let channel = connection.create_channel().await.unwrap();
        let publisher = LapinGovernanceFencePublisher::new(channel.clone())
            .await
            .unwrap();
        let first =
            UnifiedGovernanceFenceNotice::from_payload(payload(), &context(), 1_700_000_000)
                .unwrap();
        let first_bytes = first.encode().unwrap();
        assert_eq!(
            publisher.publish_canonical(&first_bytes).await,
            GovernanceFencePublishOutcome::Unroutable
        );
        let suffix = uuid::Uuid::new_v4().to_string();
        let a = NodeIdentity::try_from_parts("alrt-test", format!("a-{suffix}")).unwrap();
        let b = NodeIdentity::try_from_parts("alrt-test", format!("b-{suffix}")).unwrap();
        let mut first_node = LapinGovernanceFenceSubscription::connect(&connection, &a, 1)
            .await
            .unwrap();
        let mut second_node = LapinGovernanceFenceSubscription::connect(&connection, &b, 1)
            .await
            .unwrap();
        let mut second_payload = payload();
        second_payload.phase = GovernanceFenceNoticePhase::Published;
        second_payload.transition_generation = 3;
        second_payload.rule_deltas = vec![large_delta()];
        let second =
            UnifiedGovernanceFenceNotice::from_payload(second_payload, &context(), 1_700_000_000)
                .unwrap();
        let second_bytes = second.encode().unwrap();
        assert_eq!(
            publisher.publish_canonical(&first_bytes).await,
            GovernanceFencePublishOutcome::Confirmed
        );
        assert_eq!(
            publisher.publish_canonical(&second_bytes).await,
            GovernanceFencePublishOutcome::Confirmed
        );
        let received = first_node.next_delivery().await.unwrap().unwrap();
        assert_eq!(received.bytes(), first_bytes);
        assert_eq!(
            received.message_id(),
            Some(first.message_id().to_string().as_str())
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(250), first_node.next_delivery())
                .await
                .is_err()
        );
        received.nack(true).await.unwrap();
        let redelivered = first_node.next_delivery().await.unwrap().unwrap();
        assert_eq!(redelivered.bytes(), first_bytes);
        redelivered.ack().await.unwrap();
        let next = first_node.next_delivery().await.unwrap().unwrap();
        assert_eq!(next.bytes(), second_bytes);
        next.ack().await.unwrap();
        let pending = second_node.next_delivery().await.unwrap().unwrap();
        assert_eq!(pending.bytes(), first_bytes);
        drop(pending);
        second_node.close().await.unwrap();
        let mut reconnected = LapinGovernanceFenceSubscription::connect(&connection, &b, 1)
            .await
            .unwrap();
        let replay = reconnected.next_delivery().await.unwrap().unwrap();
        assert_eq!(replay.bytes(), first_bytes);
        replay.ack().await.unwrap();
        let next = reconnected.next_delivery().await.unwrap().unwrap();
        assert_eq!(next.bytes(), second_bytes);
        next.ack().await.unwrap();
        first_node.close().await.unwrap();
        reconnected.close().await.unwrap();
        for name in [
            governance_fence_queue_name(&a),
            governance_fence_dead_queue_name(&a),
            governance_fence_queue_name(&b),
            governance_fence_dead_queue_name(&b),
        ] {
            channel
                .queue_delete(name.into(), QueueDeleteOptions::default())
                .await
                .unwrap();
        }
        connection.close(200, "test complete".into()).await.unwrap();
    })
    .await
    .expect("bounded broker test timed out");
}

#[test]
fn only_published_transports_canonical_changes_above_the_old_wire_limit() {
    let first =
        UnifiedGovernanceFenceNotice::from_payload(payload(), &context(), 1_700_000_000).unwrap();
    let delta = large_delta();
    assert!(first.with_rule_deltas(vec![delta.clone()]).is_err());
    let mut published = payload();
    published.phase = GovernanceFenceNoticePhase::Published;
    published.transition_generation = 3;
    let notice =
        UnifiedGovernanceFenceNotice::from_payload(published, &context(), 1_700_000_000).unwrap();
    assert!(notice
        .clone()
        .with_rule_deltas(vec![delta.clone(), delta.clone()])
        .is_err());
    let wire = notice
        .with_rule_deltas(vec![delta.clone()])
        .unwrap()
        .encode()
        .unwrap();
    assert!(wire.len() > 8192);
    assert_eq!(
        UnifiedGovernanceFenceNotice::decode(&wire)
            .unwrap()
            .into_rule_deltas(),
        [delta]
    );
    let mut invalid = wire;
    let offset = invalid.windows(7).position(|s| s == b"removed").unwrap();
    invalid[offset] = b'x';
    assert!(UnifiedGovernanceFenceNotice::decode(&invalid).is_err());
}

fn large_delta() -> SignedRuleDelta {
    use astral_types::unified_authorization::RuleDelta;
    SignedRuleDelta {
        patch: RuleDelta {
            tenant: id(1),
            rule_set: id(2),
            revision: 2,
            before_generation: 1,
            generation: 2,
            commitment: [4; 32],
            upserts: vec![],
            removed: (0..1000).map(|n| format!("removed-{n:04}")).collect(),
        },
        signature: vec![3; 64],
    }
}
