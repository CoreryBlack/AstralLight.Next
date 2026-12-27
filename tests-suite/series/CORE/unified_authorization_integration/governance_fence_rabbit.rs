//! Isolated integration of the actual PREPARE broker callback and durable FENCED receipt.
use super::*;
use std::{net::IpAddr, sync::Arc};

use astral_db::UnifiedDatabaseAuthority;
use astral_mq::{
    config::NodeIdentity,
    unified_governance_fence::{
        GovernanceFenceNoticePhase, GovernanceFencePublishOutcome, GovernanceFenceTransport,
        LapinGovernanceFencePublisher, LapinGovernanceFenceSubscription,
        UnifiedGovernanceFenceNotice,
    },
    unified_session_fence::SessionFenceContext,
};
use astral_trustgraph::service::unified_governance_fence_node::{
    GovernanceFenceNode, GovernanceFenceNodeConfig, GovernanceFenceNodeWorker,
    NodeSubscriptionObservation,
};
use astral_types::unified_authorization::{
    fence_plan_admission_message, FenceMember, FenceMembership, FencePlan,
    GovernanceAdmissionMaterial, GovernanceBatch, SignedGovernanceAdmission,
};
use ed25519_dalek::{Signer, SigningKey};
use lapin::{uri::AMQPUri, Connection, ConnectionProperties};
use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};

#[tokio::test]
#[ignore = "requires task-exclusive fresh MySQL and RabbitMQ"]
async fn prepare_delivery_drains_and_persists_fenced_before_broker_ack() {
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let url = env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").expect("isolated broker required");
    let uri: AMQPUri = url.parse().unwrap();
    assert!(
        uri.authority.host == "localhost"
            || uri
                .authority
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    let node_signer = SigningKey::from_bytes(&[11; 32]);
    let governance_signer = SigningKey::from_bytes(&[12; 32]);
    let node_id = id();
    let incarnation = id();
    let membership = FenceMembership::prepare(
        id(),
        authority.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(node_id, node_id, node_signer.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let actor = actor();
    let target_card = id();
    let batch = GovernanceBatch::prepare(
        id(),
        vec![synthetic_governance_change(actor, target_card, 1)],
    )
    .unwrap();
    let plan = FencePlan::prepare(&batch, membership.clone()).unwrap();
    let material = GovernanceAdmissionMaterial {
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        actor,
        target_tenant_id: batch.target_tenant_id(),
        scope_id: id(),
        database_fingerprint: authority.fingerprint(),
        scope_digest: [21; 32],
        decisions_digest: [22; 32],
        observed_at: 100,
        issued_at: 101,
        valid_until: 200,
    };
    let admission = SignedGovernanceAdmission {
        signature: governance_signer
            .sign(&material.signature_message().unwrap())
            .to_bytes(),
        material,
    };
    let plan_signature = governance_signer
        .sign(&fence_plan_admission_message(&plan, &admission, &[25; 32]).unwrap())
        .to_bytes();
    let context = SessionFenceContext::new("test-region".into(), "prepare-test".into()).unwrap();
    let notice = UnifiedGovernanceFenceNotice::new(
        &plan,
        GovernanceFenceNoticePhase::Prepare,
        1,
        &context,
        102,
    )
    .unwrap();
    let wire = notice.encode().unwrap();
    let wire_hash: [u8; 32] = Sha256::digest(&wire).into();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,1,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(authority.fingerprint().as_slice()).bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,1,1,'READY',?)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).bind(node_signer.verifying_key().to_bytes().as_slice())
        .bind(incarnation.as_bytes().as_slice()).bind([24u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    let m = &admission.material;
    sqlx::query("INSERT INTO unified_auth_gf_barrier (batch_id,cluster_id,batch_digest,plan_digest,membership_generation,membership_digest,expected_nodes,scope_count,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,request_digest,admission_scope_id,admission_scope_digest,admission_decisions_digest,admission_observed_at,admission_issued_at,admission_valid_until,admission_signature,plan_signature,barrier_state,transition_generation,created_at,updated_at,action_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)")
        .bind(batch.batch_id().as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice()).bind(batch.digest().as_slice()).bind(plan.digest().as_slice())
        .bind(1u64).bind(membership.digest().as_slice()).bind(1u16).bind(1u16).bind(actor.user_id.as_bytes().as_slice())
        .bind(actor.identity_card_id.as_bytes().as_slice()).bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice())
        .bind(m.target_tenant_id.as_bytes().as_slice()).bind([25u8;32].as_slice()).bind(m.scope_id.as_bytes().as_slice()).bind(m.scope_digest.as_slice())
        .bind(m.decisions_digest.as_slice()).bind(m.observed_at).bind(m.issued_at).bind(m.valid_until).bind(admission.signature.as_slice())
        .bind(plan_signature.as_slice()).bind("PREPARING").bind(1u64).bind(102i64).bind(102i64).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_scope (batch_id,scope_ordinal,scope_kind,tenant_id,aggregate_id) VALUES (?,0,'CARD',?,?)")
        .bind(batch.batch_id().as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice()).bind(target_card.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_participant (cluster_id,batch_id,node_id,participant_state,row_generation,updated_at) VALUES (?,?,?,'WAITING',1,102)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_outbox (message_id,batch_id,transition_generation,notice_kind,wire_bytes,wire_sha256,delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,available_at) VALUES (?,?,1,'PREPARE',?,?,'PENDING',NULL,NULL,0,NULL,0,102)")
        .bind(notice.message_id().as_bytes().as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(&wire).bind(wire_hash.as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    // Test-only activation: this fixture does not establish a real READY node.
    let fence = Arc::new(LocalRequestFence::new(16, 16).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let node = Arc::new(
        GovernanceFenceNode::new(GovernanceFenceNodeConfig {
            pool: pool.clone(),
            database: authority,
            membership,
            node: node_id,
            incarnation,
            generation: NonZeroU64::MIN,
            signing_seed: [11; 32],
            governance_key: governance_signer.verifying_key().to_bytes(),
            fence: Arc::clone(&fence),
        })
        .unwrap(),
    );
    let connection = Connection::connect(&url, ConnectionProperties::default())
        .await
        .unwrap();
    let identity =
        NodeIdentity::try_from_parts("alrt-test", format!("prepare-{}", Uuid::new_v4().simple()))
            .unwrap();
    let mut subscription = LapinGovernanceFenceSubscription::connect(&connection, &identity, 1)
        .await
        .unwrap();
    let publisher = LapinGovernanceFencePublisher::new(connection.create_channel().await.unwrap())
        .await
        .unwrap();
    let affected = LocalFenceScope::Card {
        tenant: actor.tenant_id,
        card: target_card,
    };
    let active_request = fence.observe(&[affected]).unwrap();
    assert_eq!(
        publisher.publish_canonical(&wire).await,
        GovernanceFencePublishOutcome::Confirmed
    );
    let delivery = tokio::time::timeout(CAPTURE_DEADLINE, subscription.next_delivery())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let consuming_node = Arc::clone(&node);
    let consuming = tokio::spawn(async move {
        consuming_node
            .consume_prepare_delivery(delivery, CAPTURE_DEADLINE)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while fence.observe(&[affected]).is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let before_drain: Vec<u8> = sqlx::query_scalar(
        "SELECT participant_state FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
    )
    .bind(batch.batch_id().as_bytes().as_slice())
    .bind(node_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(before_drain, b"WAITING");
    assert!(!consuming.is_finished());
    drop(active_request);
    consuming.await.unwrap().unwrap();
    assert!(fence.observe(&[affected]).is_err());
    assert!(fence
        .observe(&[LocalFenceScope::Card {
            tenant: actor.tenant_id,
            card: id()
        }])
        .is_ok());
    let participant: Vec<u8> = sqlx::query_scalar(
        "SELECT participant_state FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
    )
    .bind(batch.batch_id().as_bytes().as_slice())
    .bind(node_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(participant, b"FENCED");
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=?",
    )
    .bind(batch.batch_id().as_bytes().as_slice())
    .bind(node_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        publisher.publish_canonical(&wire).await,
        GovernanceFencePublishOutcome::Confirmed
    );
    let duplicate = tokio::time::timeout(CAPTURE_DEADLINE, subscription.next_delivery())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    node.consume_prepare_delivery(duplicate, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let duplicate_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=?",
    )
    .bind(batch.batch_id().as_bytes().as_slice())
    .bind(node_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(duplicate_count, 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), subscription.next_delivery())
            .await
            .is_err()
    );
    let published = UnifiedGovernanceFenceNotice::new(
        &plan,
        GovernanceFenceNoticePhase::Published,
        3,
        &context,
        103,
    )
    .unwrap();
    let published_wire = published.encode().unwrap();
    assert_eq!(
        publisher.publish_canonical(&published_wire).await,
        GovernanceFencePublishOutcome::Confirmed
    );
    let unready = tokio::time::timeout(CAPTURE_DEADLINE, subscription.next_delivery())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(node
        .consume_prepare_delivery(unready, CAPTURE_DEADLINE)
        .await
        .is_err());
    assert!(fence.is_isolated().unwrap());
    subscription.close().await.unwrap();
    let mut restarted = LapinGovernanceFenceSubscription::connect(&connection, &identity, 1)
        .await
        .unwrap();
    let retained = tokio::time::timeout(CAPTURE_DEADLINE, restarted.next_delivery())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(retained.bytes(), published_wire);
    retained.nack(true).await.unwrap();
    restarted.close().await.unwrap();
    connection.close(200, "test complete".into()).await.unwrap();

    // Exercise the real worker's disconnect path with a separate queue.
    // Reopening the local fence is test setup, not a recovery or READY proof.
    let worker_connection = Connection::connect(&url, ConnectionProperties::default())
        .await
        .unwrap();
    let worker_identity =
        NodeIdentity::try_from_parts("alrt-test", format!("worker-{}", Uuid::new_v4().simple()))
            .unwrap();
    let worker = GovernanceFenceNodeWorker::start(
        Arc::clone(&node),
        &worker_connection,
        &worker_identity,
        1,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let mut observation = worker.observation();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while *observation.borrow() != NodeSubscriptionObservation::Consuming {
            observation.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    worker_connection
        .close(200, "simulate disconnect".into())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while *observation.borrow() != NodeSubscriptionObservation::Failed {
            observation.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(fence.is_isolated().unwrap());
    assert!(worker.shutdown().await.is_err());
}
