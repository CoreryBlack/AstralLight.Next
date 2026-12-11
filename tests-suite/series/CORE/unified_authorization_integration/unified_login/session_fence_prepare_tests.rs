//! Actual refresh credential PREPARE on an isolated fresh schema.
use super::*;
use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{GovernanceFenceVerifier, SessionFenceVerifier},
};
use astral_identity::auth::unified::{
    RefreshFenceCoordinatorAuthorities, RefreshFencePrepareError, RefreshFencePrepareRequest,
    RefreshFencePublicationError, RefreshFencePublicationRequest, RefreshFenceReconcileAuthorities,
    RefreshFenceReconcileRequest, RefreshFencedSourceError, RefreshFencedSourceReconcileError,
    RefreshFencedSourceReconcileRequest, RefreshFencedSourceRequest, SessionNoticeDeliveryProof,
    SessionNoticeDeliveryState, UnifiedSessionFenceSigner,
};
use astral_types::unified_authorization::{FenceMember, FenceMembership, SessionFenceKind};
use ed25519_dalek::SigningKey;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};

struct FixedSessionBarrierTransport {
    outcome: astral_mq::unified_session_barrier::SessionBarrierPublishOutcome,
    calls: AtomicUsize,
}

struct BlockingSessionBarrierTransport {
    started: tokio::sync::Notify,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl astral_mq::unified_session_barrier::SessionBarrierTransport
    for BlockingSessionBarrierTransport
{
    async fn publish_canonical(
        &self,
        _bytes: &[u8],
    ) -> astral_mq::unified_session_barrier::SessionBarrierPublishOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        std::future::pending().await
    }
}

#[async_trait::async_trait]
impl astral_mq::unified_session_barrier::SessionBarrierTransport for FixedSessionBarrierTransport {
    async fn publish_canonical(
        &self,
        _bytes: &[u8],
    ) -> astral_mq::unified_session_barrier::SessionBarrierPublishOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.outcome
    }
}

#[tokio::test]
#[ignore = "requires an isolated MySQL database initialized with the unified schema"]
async fn verified_refresh_stages_prepare_without_mutating_session_source() {
    let f = fixture().await;
    let issued = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let other = f
        .service
        .issue(id(), &f.login, f.password.clone(), f.identity.user_card_id)
        .await
        .unwrap();
    let verified = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(issued.access_token())
        .unwrap();
    let binding = verified.candidate_token_session().binding;
    let authority = test_authority();
    let node_key = SigningKey::from_bytes(&[61; 32]);
    let governance_key = SigningKey::from_bytes(&[62; 32]);
    let signer = UnifiedSessionFenceSigner::new([63; 32]).unwrap();
    let member = FenceMember::new(id(), node_key.verifying_key().to_bytes()).unwrap();
    let membership =
        FenceMembership::prepare(id(), authority.fingerprint(), NonZeroU64::MIN, [member]).unwrap();
    let node_verifier =
        GovernanceFenceVerifier::new(authority.fingerprint(), membership.clone()).unwrap();
    let governance_verifier = UnifiedGovernanceAdmissionVerifier::new(
        authority.clone(),
        governance_key.verifying_key().to_bytes(),
    )
    .unwrap();
    let session_verifier = SessionFenceVerifier::new(
        authority.fingerprint(),
        membership.clone(),
        signer.verification_key(),
    )
    .unwrap();
    let operation = id();
    let context = test_fence_context(operation);
    let mut tx = f.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(authority.fingerprint().as_slice())
        .bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,NULL,0,1,'ISOLATED',NULL)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
        .bind(member.verification_key().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_sf_cluster_state (cluster_id,barrier_count,revision) VALUES (?,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let recovery = RefreshFenceReconcileAuthorities {
        membership: &membership,
        governance_fence: &node_verifier,
        governance_admission: &governance_verifier,
        session_fence: &session_verifier,
    };
    let coordinator = RefreshFenceCoordinatorAuthorities {
        recovery,
        signer: &signer,
    };
    // Model a governance transaction holding the affected card before it
    // reaches membership. Refresh must wait on that card without holding the
    // membership row, otherwise these two transactions form a cycle.
    let mut governance_tx = f.pool.begin().await.unwrap();
    sqlx::query("SELECT user_card_id FROM unified_auth_user_card WHERE user_card_id=? FOR UPDATE")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .fetch_one(&mut *governance_tx)
        .await
        .unwrap();
    let request = RefreshFencePrepareRequest {
        operation_id: operation,
        refresh_token: issued.refresh_token(),
        context: &context,
    };
    let (prepared, ()) = tokio::join!(
        f.service.prepare_refresh_fence(coordinator, request),
        async {
            tokio::time::timeout(CAPTURE_DEADLINE, async {
            loop {
                let waiting: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'SELECT card_state,valid_from,valid_until FROM unified_auth_user_card%'")
                    .fetch_one(&f.pool).await.unwrap();
                if waiting > 0 { break; }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }).await.expect("refresh must reach the held source card");
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                sqlx::query(
                    "SELECT revision FROM unified_auth_gf_cluster WHERE cluster_id=? FOR UPDATE",
                )
                .bind(membership.cluster_id().as_bytes().as_slice())
                .fetch_one(&mut *governance_tx),
            )
            .await
            .expect("refresh must not hold membership while waiting for source")
            .unwrap();
            governance_tx.rollback().await.unwrap();
        }
    );
    let prepared = prepared.unwrap();
    let plan = prepared.signed_plan().clone();
    let admission = prepared.signed_admission().clone();
    let message_id = prepared.notice().message_id();
    assert_eq!(plan.material.kind(), SessionFenceKind::Refresh);
    assert_eq!(plan.material.session_id(), binding.session_id);
    assert_eq!(plan.material.family_id(), binding.family_id);
    assert_ne!(admission.material.request_digest, [0; 32]);
    assert_ne!(admission.material.source_facts_digest, [0; 32]);
    let version: (u64, u64, Vec<u8>) = sqlx::query_as("SELECT session_version,session_epoch,session_state FROM unified_auth_session WHERE session_id=?")
        .bind(binding.session_id.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(
        version,
        (
            binding.generation.get(),
            binding.epoch.get(),
            b"ACTIVE".to_vec()
        )
    );
    let row = sqlx::query("SELECT CAST(barrier_state AS CHAR) AS barrier_state,signed_plan,signed_admission FROM unified_auth_sf_barrier WHERE operation_id=?")
        .bind(operation.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(
        row.try_get::<String, _>("barrier_state").unwrap(),
        "PREPARING"
    );
    assert_eq!(
        row.try_get::<Vec<u8>, _>("signed_plan").unwrap(),
        plan.encode().unwrap()
    );
    assert_eq!(
        row.try_get::<Vec<u8>, _>("signed_admission").unwrap(),
        admission.encode(&plan.material).unwrap()
    );
    let receipt = f
        .service
        .reconcile_refresh_fence_prepare(
            RefreshFenceReconcileAuthorities {
                membership: &membership,
                governance_fence: &node_verifier,
                governance_admission: &governance_verifier,
                session_fence: &session_verifier,
            },
            RefreshFenceReconcileRequest {
                operation_id: operation,
                refresh_token: issued.refresh_token(),
            },
        )
        .await
        .unwrap();
    assert_eq!(receipt.signed_plan(), &plan);
    assert_eq!(receipt.signed_admission(), &admission);
    assert_eq!(receipt.notice().message_id(), message_id);
    assert_eq!(receipt.notice().context().unwrap(), context);
    let confirmed = FixedSessionBarrierTransport {
        outcome: astral_mq::unified_session_barrier::SessionBarrierPublishOutcome::Confirmed,
        calls: AtomicUsize::new(0),
    };
    let prepared_delivery = f
        .service
        .prepare_session_notice_delivery(
            recovery,
            SessionNoticeDeliveryProof::Prepare(&receipt),
            id(),
            0,
        )
        .unwrap();
    assert_eq!(
        f.service
            .send_session_notice_once(
                recovery,
                &prepared_delivery,
                &confirmed,
                Duration::from_secs(10),
            )
            .await
            .unwrap(),
        SessionNoticeDeliveryState::BrokerConfirmed
    );
    assert_eq!(confirmed.calls.load(Ordering::SeqCst), 1);
    assert!(f
        .service
        .send_session_notice_once(
            recovery,
            &prepared_delivery,
            &confirmed,
            Duration::from_secs(10),
        )
        .await
        .is_err());
    assert_eq!(confirmed.calls.load(Ordering::SeqCst), 1);
    // Synthetic READY and no-lease local fence are limited to this disposable
    // fixture; neither is a deployment recovery or ownership proof.
    let incarnation = id();
    sqlx::query("UPDATE unified_auth_gf_member SET incarnation_id=?,node_generation=1,node_state='READY',reconciled_digest=? WHERE cluster_id=? AND node_id=?")
        .bind(incarnation.as_bytes().as_slice()).bind([64_u8; 32].as_slice())
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    sqlx::query("UPDATE unified_auth_gf_cluster SET revision=2 WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let fence = std::sync::Arc::new(
        policy_engine::unified_request_fence::LocalRequestFence::new(32, 16).unwrap(),
    );
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let node = astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode::new(
        astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNodeConfig {
            pool: f.pool.clone(),
            database: authority.clone(),
            membership: membership.clone(),
            node: member.node_id(),
            incarnation,
            generation: NonZeroU64::MIN,
            signing_seed: [61; 32],
            governance_key: governance_key.verifying_key().to_bytes(),
            fence: std::sync::Arc::clone(&fence),
        },
    )
    .unwrap();
    let notice_wire = receipt.notice().encode().unwrap();
    let broker_id = message_id.to_string();
    let other_binding = UnifiedAccessVerifier::new(&f.access_profile)
        .unwrap()
        .verify(other.access_token())
        .unwrap()
        .candidate_token_session()
        .binding;
    let affected_scope = policy_engine::unified_request_fence::LocalFenceScope::Session {
        session: binding.session_id,
    };
    let other_scope = policy_engine::unified_request_fence::LocalFenceScope::Session {
        session: other_binding.session_id,
    };
    let old_request = fence.observe(&[affected_scope]).unwrap();
    let (prepared, ()) = tokio::join!(
        node.prepare_session_message(
            &session_verifier,
            &notice_wire,
            Some(&broker_id),
            CAPTURE_DEADLINE
        ),
        async {
            tokio::time::timeout(CAPTURE_DEADLINE, async {
                while fence.observe(&[affected_scope]).is_ok() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert!(fence.observe(&[other_scope]).is_ok());
            drop(old_request);
        }
    );
    let prepared = prepared.unwrap();
    let ack = node
        .persist_session_ack(&prepared, &session_verifier, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(ack.operation_id(), operation);
    let duplicate = node
        .prepare_session_message(
            &session_verifier,
            &notice_wire,
            Some(&broker_id),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    let duplicate_ack = node
        .persist_session_ack(&duplicate, &session_verifier, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(duplicate_ack.evidence_digest(), ack.evidence_digest());
    let mut missing_ack_tx = f.pool.begin().await.unwrap();
    assert!(matches!(
        f.service
            .stage_fenced_refresh_source(
                &mut missing_ack_tx,
                recovery,
                RefreshFencedSourceRequest {
                    prepare: &receipt,
                    refresh_token: issued.refresh_token(),
                    node_receipts: &[],
                    local_fence: None,
                    local_drain: None,
                    owned_preflight: &[],
                },
                CAPTURE_DEADLINE
            )
            .await,
        Err(RefreshFencedSourceError::Pending)
    ));
    missing_ack_tx.rollback().await.unwrap();
    let mut source_tx = f.pool.begin().await.unwrap();
    let staged_source = f
        .service
        .stage_fenced_refresh_source(
            &mut source_tx,
            recovery,
            RefreshFencedSourceRequest {
                prepare: &receipt,
                refresh_token: issued.refresh_token(),
                node_receipts: std::slice::from_ref(&ack),
                local_fence: None,
                local_drain: None,
                owned_preflight: &[],
            },
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(staged_source.operation_id(), operation);
    let staged: (u64, String) = sqlx::query_as("SELECT s.session_version,CAST(b.barrier_state AS CHAR) FROM unified_auth_session s JOIN unified_auth_sf_barrier b ON b.operation_id=? WHERE s.session_id=?")
        .bind(operation.as_bytes().as_slice()).bind(binding.session_id.as_bytes().as_slice())
        .fetch_one(&mut *source_tx).await.unwrap();
    assert_eq!(
        staged,
        (binding.generation.get() + 1, "COMMITTED".to_string())
    );
    source_tx.rollback().await.unwrap();
    let after_rollback: (u64, String) = sqlx::query_as("SELECT s.session_version,CAST(b.barrier_state AS CHAR) FROM unified_auth_session s JOIN unified_auth_sf_barrier b ON b.operation_id=? WHERE s.session_id=?")
        .bind(operation.as_bytes().as_slice()).bind(binding.session_id.as_bytes().as_slice())
        .fetch_one(&f.pool).await.unwrap();
    assert_eq!(
        after_rollback,
        (binding.generation.get(), "PREPARING".to_string())
    );
    let original_digest = *receipt.wire_digest();
    let original_wire = receipt.notice().encode().unwrap();
    let forged_context = astral_mq::unified_session_fence::SessionFenceContext::new(
        "other-region".into(),
        "other-trace".into(),
    )
    .unwrap();
    let forged_notice = astral_mq::unified_session_barrier::UnifiedSessionBarrierNotice::new(
        &plan.material,
        &membership,
        1,
        astral_mq::unified_session_barrier::SessionBarrierNoticePhase::Prepare,
        1,
        &forged_context,
        receipt.created_at(),
    )
    .unwrap();
    assert_eq!(forged_notice.message_id(), message_id);
    let forged_wire = forged_notice.encode().unwrap();
    let forged_digest: [u8; 32] = Sha256::digest(&forged_wire).into();
    sqlx::query("UPDATE unified_auth_sf_outbox SET wire_bytes=?,wire_sha256=? WHERE message_id=?")
        .bind(&forged_wire)
        .bind(forged_digest.as_slice())
        .bind(message_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .reconcile_refresh_fence_prepare(
                RefreshFenceReconcileAuthorities {
                    membership: &membership,
                    governance_fence: &node_verifier,
                    governance_admission: &governance_verifier,
                    session_fence: &session_verifier
                },
                RefreshFenceReconcileRequest {
                    operation_id: operation,
                    refresh_token: issued.refresh_token()
                },
            )
            .await,
        Err(UnifiedLoginError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sf_outbox SET wire_bytes=?,wire_sha256=? WHERE message_id=?")
        .bind(&original_wire)
        .bind(original_digest.as_slice())
        .bind(message_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_sf_outbox SET wire_sha256=? WHERE message_id=?")
        .bind([99_u8; 32].as_slice())
        .bind(message_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .reconcile_refresh_fence_prepare(
                RefreshFenceReconcileAuthorities {
                    membership: &membership,
                    governance_fence: &node_verifier,
                    governance_admission: &governance_verifier,
                    session_fence: &session_verifier
                },
                RefreshFenceReconcileRequest {
                    operation_id: operation,
                    refresh_token: issued.refresh_token()
                },
            )
            .await,
        Err(UnifiedLoginError::Unknown)
    ));
    sqlx::query("UPDATE unified_auth_sf_outbox SET wire_sha256=? WHERE message_id=?")
        .bind(original_digest.as_slice())
        .bind(message_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let repeated = f
        .service
        .prepare_refresh_fence(
            coordinator,
            RefreshFencePrepareRequest {
                operation_id: operation,
                refresh_token: issued.refresh_token(),
                context: &context,
            },
        )
        .await
        .unwrap();
    assert_eq!(repeated.notice().message_id(), message_id);
    let waiting_operation = id();
    let waiting_context = test_fence_context(waiting_operation);
    assert!(matches!(
        f.service
            .prepare_refresh_fence(
                coordinator,
                RefreshFencePrepareRequest {
                    operation_id: waiting_operation,
                    refresh_token: issued.refresh_token(),
                    context: &waiting_context
                }
            )
            .await,
        Err(RefreshFencePrepareError::Pending)
    ));
    let other_operation = id();
    let other_context = test_fence_context(other_operation);
    let request = RefreshFencePrepareRequest {
        operation_id: other_operation,
        refresh_token: other.refresh_token(),
        context: &other_context,
    };
    let coordinated = f
        .service
        .prepare_refresh_fence(coordinator, request)
        .await
        .unwrap();
    assert_eq!(
        coordinated.signed_plan().material.operation_id(),
        other_operation
    );
    assert_ne!(
        coordinated.signed_plan().material.session_id(),
        binding.session_id
    );
    let coordinated_message = coordinated.notice().message_id();
    let retried = f
        .service
        .prepare_refresh_fence(coordinator, request)
        .await
        .unwrap();
    assert_eq!(retried.notice().message_id(), coordinated_message);
    assert_eq!(retried.signed_plan(), coordinated.signed_plan());

    let reconcile_request = || RefreshFencedSourceReconcileRequest {
        prepare: &receipt,
        refresh_token: issued.refresh_token(),
    };
    assert!(matches!(
        f.service
            .reconcile_fenced_refresh_source(recovery, reconcile_request(), CAPTURE_DEADLINE)
            .await,
        Err(RefreshFencedSourceReconcileError::Pending)
    ));
    let mut committed_tx = f.pool.begin().await.unwrap();
    f.service
        .stage_fenced_refresh_source(
            &mut committed_tx,
            recovery,
            RefreshFencedSourceRequest {
                prepare: &receipt,
                refresh_token: issued.refresh_token(),
                node_receipts: std::slice::from_ref(&ack),
                local_fence: None,
                local_drain: None,
                owned_preflight: &[],
            },
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    committed_tx.commit().await.unwrap();
    let committed = f
        .service
        .reconcile_fenced_refresh_source(recovery, reconcile_request(), CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(committed.operation_id(), operation);
    assert_eq!(committed.plan_digest(), &plan.material.digest().unwrap());
    assert_eq!(committed.source_version(), binding.generation.get() + 1);
    let recovered = f
        .service
        .reconcile_fenced_refresh_source_by_operation(
            recovery,
            RefreshFenceReconcileRequest {
                operation_id: operation,
                refresh_token: issued.refresh_token(),
            },
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(recovered.operation_id(), operation);
    assert_eq!(recovered.plan_digest(), committed.plan_digest());
    assert_eq!(recovered.source_version(), committed.source_version());
    assert!(matches!(
        f.service
            .reconcile_fenced_refresh_source_by_operation(
                recovery,
                RefreshFenceReconcileRequest {
                    operation_id: operation,
                    refresh_token: other.refresh_token()
                },
                CAPTURE_DEADLINE,
            )
            .await,
        Err(RefreshFencedSourceReconcileError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_sf_outbox SET wire_sha256=? WHERE message_id=?")
        .bind([99_u8; 32].as_slice())
        .bind(message_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .reconcile_fenced_refresh_source(recovery, reconcile_request(), CAPTURE_DEADLINE)
            .await,
        Err(RefreshFencedSourceReconcileError::Unknown)
    ));
    assert!(matches!(
        f.service
            .reconcile_fenced_refresh_source_by_operation(
                recovery,
                RefreshFenceReconcileRequest {
                    operation_id: operation,
                    refresh_token: issued.refresh_token()
                },
                CAPTURE_DEADLINE,
            )
            .await,
        Err(RefreshFencedSourceReconcileError::Unknown)
    ));
    sqlx::query("UPDATE unified_auth_sf_outbox SET wire_sha256=? WHERE message_id=?")
        .bind(original_digest.as_slice())
        .bind(message_id.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();

    let publication_request = || RefreshFencePublicationRequest {
        prepare: &receipt,
        committed: &committed,
        refresh_token: issued.refresh_token(),
    };
    let mut publish_tx = f.pool.begin().await.unwrap();
    let staged = f
        .service
        .stage_refresh_fence_publication(
            &mut publish_tx,
            recovery,
            publication_request(),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    let published_message = staged.message_id();
    let staged_state: (String, i64) = sqlx::query_as("SELECT CAST(b.barrier_state AS CHAR),CAST(COUNT(o.message_id) AS SIGNED) FROM unified_auth_sf_barrier b LEFT JOIN unified_auth_sf_outbox o ON o.operation_id=b.operation_id AND o.transition_generation=3 WHERE b.operation_id=? GROUP BY b.barrier_state")
        .bind(operation.as_bytes().as_slice()).fetch_one(&mut *publish_tx).await.unwrap();
    assert_eq!(staged_state, ("PUBLISHED".to_string(), 1));
    publish_tx.rollback().await.unwrap();
    assert!(matches!(
        f.service
            .reconcile_refresh_fence_publication(
                recovery,
                RefreshFenceReconcileRequest {
                    operation_id: operation,
                    refresh_token: issued.refresh_token()
                },
                CAPTURE_DEADLINE,
            )
            .await,
        Err(RefreshFencePublicationError::Unknown)
    ));

    let mut publish_tx = f.pool.begin().await.unwrap();
    let staged = f
        .service
        .stage_refresh_fence_publication(
            &mut publish_tx,
            recovery,
            publication_request(),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(staged.message_id(), published_message);
    let published_digest = *staged.wire_digest();
    publish_tx.commit().await.unwrap();
    let published = f
        .service
        .reconcile_refresh_fence_publication(
            recovery,
            RefreshFenceReconcileRequest {
                operation_id: operation,
                refresh_token: issued.refresh_token(),
            },
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(published.operation_id(), operation);
    assert_eq!(published.message_id(), published_message);
    assert_eq!(published.wire_digest(), &published_digest);
    let published_wire: Vec<u8> =
        sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_sf_outbox WHERE message_id=?")
            .bind(published_message.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let published_broker_id = published_message.to_string();
    let node_observation = node
        .observe_session_published_message(
            &session_verifier,
            &published_wire,
            Some(&published_broker_id),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(node_observation.operation_id(), operation);
    assert_eq!(node_observation.notice_id(), published_message);
    assert_eq!(node_observation.notice_digest(), &published_digest);
    assert!(node.session_published_observation_is_current(&node_observation));
    assert!(node
        .observe_session_published_message(
            &session_verifier,
            &published_wire,
            Some("not-the-message"),
            CAPTURE_DEADLINE,
        )
        .await
        .is_err());
    let unrelated = fence
        .begin(
            id(),
            [87_u8; 32],
            &[
                policy_engine::unified_request_fence::LocalFenceScope::Session {
                    session: other_binding.session_id,
                },
            ],
        )
        .unwrap();
    assert!(matches!(
        unrelated,
        policy_engine::unified_request_fence::LocalFenceBegin::Opened(_)
    ));
    assert!(node.session_published_observation_is_current(&node_observation));
    sqlx::query("UPDATE unified_auth_sf_outbox SET wire_sha256=? WHERE message_id=?")
        .bind([99_u8; 32].as_slice())
        .bind(published_message.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .reconcile_refresh_fence_publication(
                recovery,
                RefreshFenceReconcileRequest {
                    operation_id: operation,
                    refresh_token: issued.refresh_token()
                },
                CAPTURE_DEADLINE,
            )
            .await,
        Err(RefreshFencePublicationError::Unknown)
    ));
    assert!(node
        .observe_session_published_message(
            &session_verifier,
            &published_wire,
            Some(&published_broker_id),
            CAPTURE_DEADLINE,
        )
        .await
        .is_err());
    sqlx::query("UPDATE unified_auth_sf_outbox SET wire_sha256=? WHERE message_id=?")
        .bind(published_digest.as_slice())
        .bind(published_message.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let unroutable = FixedSessionBarrierTransport {
        outcome: astral_mq::unified_session_barrier::SessionBarrierPublishOutcome::Unroutable,
        calls: AtomicUsize::new(0),
    };
    let attempt = f
        .service
        .prepare_session_notice_delivery(
            recovery,
            SessionNoticeDeliveryProof::Published {
                prepare: &receipt,
                publication: &published,
            },
            id(),
            0,
        )
        .unwrap();
    let initial = f
        .service
        .inspect_session_notice_delivery(recovery, &attempt, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(initial.state(), SessionNoticeDeliveryState::Pending);
    assert_eq!(initial.generation(), 0);
    assert_eq!(
        f.service
            .send_session_notice_once(recovery, &attempt, &unroutable, Duration::from_secs(10))
            .await
            .unwrap(),
        SessionNoticeDeliveryState::RetryScheduled
    );
    assert_eq!(unroutable.calls.load(Ordering::SeqCst), 1);
    assert!(f
        .service
        .send_session_notice_once(recovery, &attempt, &unroutable, Duration::from_secs(10))
        .await
        .is_err());
    assert_eq!(unroutable.calls.load(Ordering::SeqCst), 1);

    let ambiguous = FixedSessionBarrierTransport {
        outcome: astral_mq::unified_session_barrier::SessionBarrierPublishOutcome::Unknown,
        calls: AtomicUsize::new(0),
    };
    let attempt = f
        .service
        .prepare_session_notice_delivery(
            recovery,
            SessionNoticeDeliveryProof::Published {
                prepare: &receipt,
                publication: &published,
            },
            id(),
            1,
        )
        .unwrap();
    assert_eq!(
        f.service
            .send_session_notice_once(recovery, &attempt, &ambiguous, Duration::from_secs(10))
            .await
            .unwrap(),
        SessionNoticeDeliveryState::InDoubt
    );
    assert_eq!(ambiguous.calls.load(Ordering::SeqCst), 1);
    let observed = f
        .service
        .inspect_session_notice_delivery(recovery, &attempt, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(observed.state(), SessionNoticeDeliveryState::InDoubt);
    assert_eq!(observed.generation(), 2);
    let after_restart = f
        .service
        .recover_session_notice_delivery(
            recovery,
            RefreshFenceReconcileRequest {
                operation_id: operation,
                refresh_token: issued.refresh_token(),
            },
            astral_mq::unified_session_barrier::SessionBarrierNoticePhase::Published,
            id(),
            1,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    let restored = f
        .service
        .inspect_session_notice_delivery(recovery, &after_restart, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(restored.state(), SessionNoticeDeliveryState::InDoubt);
    assert_eq!(restored.generation(), 2);
    assert!(f
        .service
        .send_session_notice_once(
            recovery,
            &after_restart,
            &ambiguous,
            Duration::from_secs(10)
        )
        .await
        .is_err());
    assert!(f
        .service
        .send_session_notice_once(recovery, &attempt, &ambiguous, Duration::from_secs(10))
        .await
        .is_err());
    assert_eq!(ambiguous.calls.load(Ordering::SeqCst), 1);
    let blocking = BlockingSessionBarrierTransport {
        started: tokio::sync::Notify::new(),
        calls: AtomicUsize::new(0),
    };
    let interrupted = f
        .service
        .prepare_session_notice_delivery(
            recovery,
            SessionNoticeDeliveryProof::Prepare(&coordinated),
            id(),
            0,
        )
        .unwrap();
    {
        let send = f.service.send_session_notice_once(
            recovery,
            &interrupted,
            &blocking,
            Duration::from_secs(10),
        );
        tokio::pin!(send);
        tokio::select! {
            _ = blocking.started.notified() => {},
            _ = &mut send => panic!("broker wait ended before cancellation"),
        }
    }
    assert_eq!(blocking.calls.load(Ordering::SeqCst), 1);
    let interrupted_state = f
        .service
        .inspect_session_notice_delivery(recovery, &interrupted, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(
        interrupted_state.state(),
        SessionNoticeDeliveryState::Sending
    );
    assert_eq!(interrupted_state.generation(), 1);
    assert!(f
        .service
        .send_session_notice_once(recovery, &interrupted, &blocking, Duration::from_secs(10))
        .await
        .is_err());
    assert_eq!(blocking.calls.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    sqlx::query("UPDATE unified_auth_sf_outbox SET lease_until=created_at+1 WHERE message_id=? AND delivery_state='SENDING'")
        .bind(coordinated_message.as_bytes().as_slice()).execute(&f.pool).await.unwrap();
    let recovered_attempt = f
        .service
        .recover_session_notice_delivery(
            recovery,
            RefreshFenceReconcileRequest {
                operation_id: other_operation,
                refresh_token: other.refresh_token(),
            },
            astral_mq::unified_session_barrier::SessionBarrierNoticePhase::Prepare,
            id(),
            0,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    let expired = f
        .service
        .inspect_session_notice_delivery(recovery, &recovered_attempt, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(expired.expired());
    assert_eq!(
        f.service
            .expire_session_notice_attempt(recovery, &recovered_attempt, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        SessionNoticeDeliveryState::InDoubt
    );
    assert!(f
        .service
        .send_session_notice_once(
            recovery,
            &recovered_attempt,
            &blocking,
            Duration::from_secs(10)
        )
        .await
        .is_err());
    assert_eq!(blocking.calls.load(Ordering::SeqCst), 1);
    let mut cleanup = f.pool.begin().await.unwrap();
    sqlx::query("DELETE FROM unified_auth_sf_outbox WHERE message_id=?")
        .bind(published_message.as_bytes().as_slice())
        .execute(&mut *cleanup)
        .await
        .unwrap();
    sqlx::query("DELETE FROM unified_auth_sf_outbox WHERE message_id=?")
        .bind(message_id.as_bytes().as_slice())
        .execute(&mut *cleanup)
        .await
        .unwrap();
    sqlx::query("DELETE FROM unified_auth_sf_outbox WHERE message_id=?")
        .bind(coordinated_message.as_bytes().as_slice())
        .execute(&mut *cleanup)
        .await
        .unwrap();
    for statement in [
        "DELETE FROM unified_auth_sf_ack_history WHERE operation_id=?",
        "DELETE FROM unified_auth_sf_participant WHERE operation_id=?",
        "DELETE FROM unified_auth_sf_scope WHERE operation_id=?",
        "DELETE FROM unified_auth_sf_barrier WHERE operation_id=?",
    ] {
        for cleanup_operation in [operation, other_operation] {
            sqlx::query(statement)
                .bind(cleanup_operation.as_bytes().as_slice())
                .execute(&mut *cleanup)
                .await
                .unwrap();
        }
    }
    for statement in [
        "DELETE FROM unified_auth_sf_cluster_state WHERE cluster_id=?",
        "DELETE FROM unified_auth_gf_member WHERE cluster_id=?",
        "DELETE FROM unified_auth_gf_cluster WHERE cluster_id=?",
    ] {
        sqlx::query(statement)
            .bind(membership.cluster_id().as_bytes().as_slice())
            .execute(&mut *cleanup)
            .await
            .unwrap();
    }
    cleanup.commit().await.unwrap();
}
