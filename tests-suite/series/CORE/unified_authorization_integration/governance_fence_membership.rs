//! Membership capture against an explicitly migrated, isolated MySQL schema.

use std::sync::Arc;

use super::*;
use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{
        lock_fence_membership_in_transaction, reconcile_fenced_ack,
        recover_preparing_plan_under_membership, stage_fenced_ack_in_transaction,
        FenceAckReconcileError, FenceAckWriteError, FenceMembershipCaptureError, FenceNodeState,
        GovernanceFenceVerifier,
    },
    UnifiedDatabaseAuthority,
};
use astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNodeConfig;
use astral_types::unified_authorization::{
    fence_plan_admission_message, FenceAckMaterial, FenceAckPhase, FenceMember, FenceMembership,
    FencePlan, GovernanceAdmissionMaterial, GovernanceBatch, SignedFenceAck,
    SignedGovernanceAdmission,
};
use ed25519_dalek::{Signer, SigningKey};

#[tokio::test]
#[ignore = "requires explicitly guarded isolated MySQL writer"]
async fn one_mysql_session_owns_each_node_until_released() {
    use astral_trustgraph::service::unified_governance_fence_node::{
        GovernanceFenceNode, GovernanceFenceNodeConfig, GovernanceFenceNodeError,
        GovernanceFenceNodeOwnership,
    };
    use policy_engine::unified_request_fence::{LocalRequestFence, MAX_LOCAL_SERVICE_LEASE};
    use std::time::Instant;

    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let node_key = SigningKey::from_bytes(&[11; 32]);
    let governance_key = SigningKey::from_bytes(&[12; 32]);
    let node_id = id();
    let membership = FenceMembership::prepare(
        id(),
        authority.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(node_id, node_key.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let first_fence = Arc::new(LocalRequestFence::new_with_required_service_lease(8, 8).unwrap());
    let second_fence = Arc::new(LocalRequestFence::new_with_required_service_lease(8, 8).unwrap());
    let make_node = |fence, incarnation| {
        GovernanceFenceNode::new_owned(GovernanceFenceNodeConfig {
            pool: pool.clone(),
            database: authority.clone(),
            membership: membership.clone(),
            node: node_id,
            incarnation,
            generation: NonZeroU64::MIN,
            signing_seed: [11; 32],
            governance_key: governance_key.verifying_key().to_bytes(),
            fence,
        })
        .unwrap()
    };
    let first = make_node(Arc::clone(&first_fence), id());
    let second = make_node(Arc::clone(&second_fence), id());
    assert!(matches!(
        GovernanceFenceNode::new_owned(GovernanceFenceNodeConfig {
            pool: pool.clone(),
            database: authority.clone(),
            membership: membership.clone(),
            node: node_id,
            incarnation: id(),
            generation: NonZeroU64::MIN,
            signing_seed: [11; 32],
            governance_key: governance_key.verifying_key().to_bytes(),
            fence: Arc::new(LocalRequestFence::new(8, 8).unwrap()),
        }),
        Err(GovernanceFenceNodeError::Invalid)
    ));
    let started = Instant::now();
    let ownership = Arc::new(
        GovernanceFenceNodeOwnership::acquire(&first, Duration::from_secs(20))
            .await
            .unwrap(),
    );
    assert!(started.elapsed() >= MAX_LOCAL_SERVICE_LEASE);
    assert!(first_fence.is_isolated().unwrap());
    let observation = ownership
        .observe(&first, Duration::from_secs(3))
        .await
        .unwrap();
    assert!(matches!(
        ownership.observe(&second, Duration::from_secs(3)).await,
        Err(GovernanceFenceNodeError::Unknown)
    ));
    assert!(matches!(
        GovernanceFenceNodeOwnership::acquire(&second, Duration::from_secs(20)).await,
        Err(GovernanceFenceNodeError::Unknown)
    ));
    assert!(second_fence.is_isolated().unwrap());
    drop(observation);
    drop(ownership);
    assert!(first_fence.is_isolated().unwrap());
}

/// Exercises an actual process death and MySQL session release. This is only
/// the ownership handoff, not a READY, APPLIED or cross-host failover proof.
#[cfg(unix)]
#[tokio::test]
#[ignore = "requires explicitly guarded isolated MySQL writer"]
async fn node_ownership_handoff_waits_after_process_death() {
    use astral_trustgraph::service::unified_governance_fence_node::{
        GovernanceFenceNode, GovernanceFenceNodeOwnership,
    };
    use policy_engine::unified_request_fence::{LocalRequestFence, MAX_LOCAL_SERVICE_LEASE};
    use std::{
        io::{BufRead, BufReader, Write},
        process::{Child, Command, Stdio},
        sync::mpsc,
        time::Instant,
    };

    struct ChildGuard(Option<Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    const CHILD: &str = "ASTRAL_TEST_NODE_OWNERSHIP_CHILD";
    const CLUSTER: &str = "ASTRAL_TEST_NODE_OWNERSHIP_CLUSTER";
    const NODE: &str = "ASTRAL_TEST_NODE_OWNERSHIP_NODE";
    const READY: &str = "ASTRAL_TEST_NODE_OWNERSHIP_ACQUIRED";
    let child_mode = env::var_os(CHILD).is_some();
    let cluster = if child_mode {
        env::var(CLUSTER).unwrap().parse().unwrap()
    } else {
        id()
    };
    let node_id = if child_mode {
        env::var(NODE).unwrap().parse().unwrap()
    } else {
        id()
    };
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let node_key = SigningKey::from_bytes(&[11; 32]);
    let governance_key = SigningKey::from_bytes(&[12; 32]);
    let membership = FenceMembership::prepare(
        cluster,
        authority.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(node_id, node_key.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(8, 8).unwrap());
    let node = GovernanceFenceNode::new_owned(GovernanceFenceNodeConfig {
        pool,
        database: authority,
        membership,
        node: node_id,
        incarnation: id(),
        generation: NonZeroU64::MIN,
        signing_seed: [11; 32],
        governance_key: governance_key.verifying_key().to_bytes(),
        fence: Arc::clone(&fence),
    })
    .unwrap();

    if child_mode {
        let _owner = GovernanceFenceNodeOwnership::acquire(&node, Duration::from_secs(20))
            .await
            .unwrap();
        println!("{READY}");
        std::io::stdout().flush().unwrap();
        tokio::time::sleep(Duration::from_secs(45)).await;
        panic!("parent did not terminate ownership fixture");
    }

    let mut child = ChildGuard(Some(
        Command::new(env::current_exe().unwrap())
            .arg("node_ownership_handoff_waits_after_process_death")
            .args(["--ignored", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env(CLUSTER, cluster.to_string())
            .env(NODE, node_id.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let output = child.0.as_mut().unwrap().stdout.take().unwrap();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            if line.contains(READY) {
                let _ = ready_tx.send(());
                break;
            }
        }
    });
    ready_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("child did not acquire ownership");
    assert!(
        GovernanceFenceNodeOwnership::acquire(&node, Duration::from_secs(20))
            .await
            .is_err()
    );
    child.0.as_mut().unwrap().kill().unwrap();
    let status = child.0.as_mut().unwrap().wait().unwrap();
    child.0.take();
    assert!(!status.success());
    let retry_until = Instant::now() + Duration::from_secs(10);
    let owner = loop {
        let started = Instant::now();
        match GovernanceFenceNodeOwnership::acquire(&node, Duration::from_secs(20)).await {
            Ok(owner) => {
                assert!(started.elapsed() >= MAX_LOCAL_SERVICE_LEASE);
                break owner;
            }
            Err(_) if Instant::now() < retry_until => {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(error) => panic!("ownership remained unavailable after process death: {error:?}"),
        }
    };
    assert!(fence.is_isolated().unwrap());
    Arc::new(owner)
        .observe(&node, Duration::from_secs(3))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated MySQL database initialized with the unified schema"]
async fn locked_membership_retains_isolated_nodes_and_rejects_a_smaller_pin() {
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let first = FenceMember::new(
        id(),
        SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let second = FenceMember::new(
        id(),
        SigningKey::from_bytes(&[12; 32]).verifying_key().to_bytes(),
    )
    .unwrap();
    let membership = FenceMembership::prepare(
        id(),
        authority.fingerprint(),
        NonZeroU64::MIN,
        [first, second],
    )
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,2,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(authority.fingerprint().as_slice())
        .bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
    for (index, node) in membership.members().iter().enumerate() {
        let incarnation = (index == 0).then(id);
        let node_state = if incarnation.is_some() {
            "READY"
        } else {
            "ISOLATED"
        };
        let digest: Option<Vec<u8>> = incarnation.map(|_| vec![21; 32]);
        sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,?,1,?,?)")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(node.node_id().as_bytes().as_slice())
            .bind(node.verification_key().as_slice()).bind(incarnation.map(|value| value.as_bytes().to_vec()))
            .bind(if incarnation.is_some() { 1_u64 } else { 0_u64 }).bind(node_state).bind(digest)
            .execute(&mut *tx).await.unwrap();
    }
    {
        let locked = lock_fence_membership_in_transaction(
            &mut tx,
            &authority,
            &membership,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(locked.nodes().len(), 2);
        assert_eq!(
            locked
                .nodes()
                .iter()
                .filter(|node| node.state() == FenceNodeState::Isolated)
                .count(),
            1
        );
        assert_eq!(
            locked
                .nodes()
                .iter()
                .filter(|node| node.state() == FenceNodeState::Ready)
                .count(),
            1
        );
    }
    let smaller = FenceMembership::prepare(
        membership.cluster_id(),
        authority.fingerprint(),
        NonZeroU64::MIN,
        [first],
    )
    .unwrap();
    assert!(matches!(
        lock_fence_membership_in_transaction(&mut tx, &authority, &smaller, CAPTURE_DEADLINE).await,
        Err(FenceMembershipCaptureError::Conflict)
    ));
    let verifier =
        GovernanceFenceVerifier::new(authority.fingerprint(), membership.clone()).unwrap();
    let governance_signer = SigningKey::from_bytes(&[13; 32]);
    let governance = UnifiedGovernanceAdmissionVerifier::new(
        authority.clone(),
        governance_signer.verifying_key().to_bytes(),
    )
    .unwrap();
    let snapshot = astral_db::unified_governance_fence::lock_preparing_fence_snapshot(
        &mut tx,
        &authority,
        &membership,
        &verifier,
        &governance,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert!(snapshot.plans().is_empty());
    drop(snapshot);
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated MySQL database initialized with the unified schema"]
async fn signed_fenced_ack_is_staged_only_for_the_current_incarnation() {
    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let node_signer = SigningKey::from_bytes(&[11; 32]);
    let governance_signer = SigningKey::from_bytes(&[12; 32]);
    let node_id = id();
    let incarnation = id();
    let membership = FenceMembership::prepare(
        id(),
        authority.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(node_id, node_signer.verifying_key().to_bytes()).unwrap()],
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
    let admission_material = GovernanceAdmissionMaterial {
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
            .sign(&admission_material.signature_message().unwrap())
            .to_bytes(),
        material: admission_material,
    };
    let plan_signature = governance_signer
        .sign(&fence_plan_admission_message(&plan, &admission, &[25; 32]).unwrap())
        .to_bytes();
    let verifier =
        GovernanceFenceVerifier::new(authority.fingerprint(), membership.clone()).unwrap();
    let governance = UnifiedGovernanceAdmissionVerifier::new(
        authority.clone(),
        governance_signer.verifying_key().to_bytes(),
    )
    .unwrap();
    let mut ack = FenceAckMaterial {
        cluster_id: membership.cluster_id(),
        database_fingerprint: authority.fingerprint(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        node_id,
        incarnation_id: incarnation,
        node_generation: NonZeroU64::MIN,
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        plan_digest: *plan.digest(),
        phase: FenceAckPhase::Fenced,
        evidence_digest: [23; 32],
    };
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,1,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(authority.fingerprint().as_slice()).bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,1,1,'READY',?)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
        .bind(node_signer.verifying_key().to_bytes().as_slice()).bind(incarnation.as_bytes().as_slice()).bind([24_u8; 32].as_slice()).execute(&mut *tx).await.unwrap();
    let m = &admission.material;
    sqlx::query("INSERT INTO unified_auth_gf_barrier (batch_id,cluster_id,batch_digest,plan_digest,membership_generation,membership_digest,expected_nodes,scope_count,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,request_digest,admission_scope_id,admission_scope_digest,admission_decisions_digest,admission_observed_at,admission_issued_at,admission_valid_until,admission_signature,plan_signature,barrier_state,transition_generation,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(batch.batch_id().as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
        .bind(batch.digest().as_slice()).bind(plan.digest().as_slice()).bind(1_u64).bind(membership.digest().as_slice())
        .bind(1_u16).bind(1_u16).bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice())
        .bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice()).bind(m.target_tenant_id.as_bytes().as_slice())
        .bind([25_u8; 32].as_slice()).bind(m.scope_id.as_bytes().as_slice()).bind(m.scope_digest.as_slice()).bind(m.decisions_digest.as_slice())
        .bind(m.observed_at).bind(m.issued_at).bind(m.valid_until).bind(admission.signature.as_slice()).bind(plan_signature.as_slice())
        .bind("PREPARING").bind(1_u64).bind(102_i64).bind(102_i64).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_scope (batch_id,scope_ordinal,scope_kind,tenant_id,aggregate_id) VALUES (?,0,'CARD',?,?)")
        .bind(batch.batch_id().as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice()).bind(target_card.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_participant (cluster_id,batch_id,node_id,participant_state,row_generation,updated_at) VALUES (?,?,?,'WAITING',1,102)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    // Fixtures are restricted to this run-owned, disposable schema. Persist
    // them so reconciliation can use an independent writer connection.
    tx.commit().await.unwrap();
    {
        use astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode;
        use policy_engine::unified_request_fence::{
            LocalFenceScope, LocalGovernanceFencePlan, LocalRequestFence,
        };
        // A READY database row alone cannot renew a node which missed this
        // active barrier. Installing its exact local plan permits the bounded
        // candidate renewal, without claiming external service readiness.
        for installed in [false, true] {
            let fence =
                Arc::new(LocalRequestFence::new_with_required_service_lease(16, 16).unwrap());
            let checkpoint = fence.recovery_checkpoint().unwrap();
            fence
                .install_recovery_service_lease(
                    &checkpoint,
                    std::time::Instant::now(),
                    Duration::from_secs(4),
                )
                .unwrap();
            fence.record_externally_reconciled(&checkpoint).unwrap();
            if installed {
                let local = LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap();
                fence
                    .begin(local.operation(), *local.digest(), local.scopes())
                    .unwrap();
            }
            let epoch = fence.service_lease_epoch().unwrap();
            let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
                pool: pool.clone(),
                database: authority.clone(),
                membership: membership.clone(),
                node: node_id,
                incarnation,
                generation: NonZeroU64::MIN,
                signing_seed: [11; 32],
                governance_key: governance_signer.verifying_key().to_bytes(),
                fence: Arc::clone(&fence),
            })
            .unwrap();
            let outcome = node
                .renew_candidate_service_lease(
                    &epoch,
                    Duration::from_secs(5),
                    Duration::from_secs(4),
                )
                .await;
            if installed {
                assert!(outcome.is_ok());
                assert!(fence.service_lease_epoch_is_current(&epoch));
                assert!(fence
                    .observe(&[LocalFenceScope::Card {
                        tenant: actor.tenant_id,
                        card: target_card,
                    }])
                    .is_err());
                assert!(fence
                    .observe(&[LocalFenceScope::Card {
                        tenant: actor.tenant_id,
                        card: id(),
                    }])
                    .is_ok());
                sqlx::query("UPDATE unified_auth_gf_member SET node_state='ISOLATED',reconciled_digest=NULL WHERE cluster_id=? AND node_id=?")
                    .bind(membership.cluster_id().as_bytes().as_slice())
                    .bind(node_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
                assert!(node
                    .renew_candidate_service_lease(
                        &epoch,
                        Duration::from_secs(5),
                        Duration::from_secs(4),
                    )
                    .await
                    .is_err());
                assert!(fence.is_isolated().unwrap());
                sqlx::query("UPDATE unified_auth_gf_member SET node_state='READY',reconciled_digest=? WHERE cluster_id=? AND node_id=?")
                    .bind([24u8; 32].as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
                    .bind(node_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
            } else {
                assert!(outcome.is_err());
                assert!(fence.is_isolated().unwrap());
                assert!(!fence.service_lease_epoch_is_current(&epoch));
            }
        }
    }
    {
        use astral_db::unified_governance_fence::{
            lock_preparing_fence_snapshot, relock_unchanged_preparing_fence_snapshot,
            PendingFenceSnapshotError,
        };
        let mut tx = pool.begin().await.unwrap();
        let snapshot = lock_preparing_fence_snapshot(
            &mut tx,
            &authority,
            &membership,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(snapshot.plans().len(), 1);
        assert_eq!(snapshot.plans()[0].plan(), &plan);
        assert_eq!(snapshot.revision().get(), 1);
        let stamp = snapshot.stamp();
        drop(snapshot);
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        let current = relock_unchanged_preparing_fence_snapshot(
            &mut tx,
            &authority,
            &stamp,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(current.stamp(), stamp);
        drop(current);
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_cluster SET revision=revision+1 WHERE cluster_id=?")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(matches!(
            relock_unchanged_preparing_fence_snapshot(
                &mut tx,
                &authority,
                &stamp,
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(PendingFenceSnapshotError::Unknown)
        ));
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_member SET node_state='ISOLATED',reconciled_digest=NULL WHERE cluster_id=? AND node_id=?")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        assert!(matches!(
            relock_unchanged_preparing_fence_snapshot(
                &mut tx,
                &authority,
                &stamp,
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(PendingFenceSnapshotError::Unknown)
        ));
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_cluster SET barrier_count=0 WHERE cluster_id=?")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(matches!(
            lock_preparing_fence_snapshot(
                &mut tx,
                &authority,
                &membership,
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(PendingFenceSnapshotError::Unknown)
        ));
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "UPDATE unified_auth_gf_barrier SET barrier_state='COMMIT_UNKNOWN' WHERE batch_id=?",
        )
        .bind(batch.batch_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        assert!(matches!(
            lock_preparing_fence_snapshot(
                &mut tx,
                &authority,
                &membership,
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(PendingFenceSnapshotError::Unknown)
        ));
        tx.rollback().await.unwrap();
    }
    {
        use astral_db::unified_governance_fence::recover_preparing_plan_under_membership;
        let mut tx = pool.begin().await.unwrap();
        let mut locked = lock_fence_membership_in_transaction(
            &mut tx,
            &authority,
            &membership,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let recovered = recover_preparing_plan_under_membership(
            &mut locked,
            batch.batch_id(),
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(recovered.plan(), &plan);
        assert_eq!(recovered.request_digest(), &[25; 32]);
        drop(locked);
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "UPDATE unified_auth_gf_scope SET aggregate_id=? WHERE batch_id=? AND scope_ordinal=0",
        )
        .bind(id().as_bytes().as_slice())
        .bind(batch.batch_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        let mut locked = lock_fence_membership_in_transaction(
            &mut tx,
            &authority,
            &membership,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert!(matches!(
            recover_preparing_plan_under_membership(
                &mut locked,
                batch.batch_id(),
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(FenceAckWriteError::Conflict)
        ));
        drop(locked);
        tx.rollback().await.unwrap();
    }
    let mut tx = pool.begin().await.unwrap();
    ack.incarnation_id = id();
    let stale = SignedFenceAck {
        signature: node_signer
            .sign(&ack.signature_message(&plan).unwrap())
            .to_bytes(),
        material: ack.clone(),
    };
    assert!(matches!(
        stage_fenced_ack_in_transaction(
            &mut tx,
            &authority,
            &plan,
            &stale,
            &verifier,
            &governance,
            CAPTURE_DEADLINE
        )
        .await,
        Err(FenceAckWriteError::Conflict)
    ));
    ack.incarnation_id = incarnation;
    let signed = SignedFenceAck {
        signature: node_signer
            .sign(&ack.signature_message(&plan).unwrap())
            .to_bytes(),
        material: ack,
    };
    let staged = stage_fenced_ack_in_transaction(
        &mut tx,
        &authority,
        &plan,
        &signed,
        &verifier,
        &governance,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(staged.batch_id(), batch.batch_id());
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_ack_history WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(count, 1);
    tx.rollback().await.unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_ack_history WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    assert!(matches!(
        reconcile_fenced_ack(
            &pool,
            &authority,
            &plan,
            &signed,
            &verifier,
            &governance,
            CAPTURE_DEADLINE
        )
        .await,
        Err(FenceAckReconcileError::Unknown)
    ));

    {
        use astral_db::unified_governance_fence::{lock_all_fenced_from_store, AllFencedError};
        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            lock_all_fenced_from_store(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(AllFencedError::Unknown)
        ));
        tx.rollback().await.unwrap();
    }

    let mut tx = pool.begin().await.unwrap();
    stage_fenced_ack_in_transaction(
        &mut tx,
        &authority,
        &plan,
        &signed,
        &verifier,
        &governance,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let receipt = reconcile_fenced_ack(
        &pool,
        &authority,
        &plan,
        &signed,
        &verifier,
        &governance,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(receipt.batch_id(), batch.batch_id());
    assert_eq!(receipt.node_id(), node_id);
    assert_eq!(receipt.incarnation_id(), incarnation);
    assert_eq!(receipt.evidence_digest(), &signed.material.evidence_digest);
    {
        use astral_db::unified_governance_fence::{
            lock_all_fenced, lock_all_fenced_from_store, AllFencedError,
        };
        let mut tx = pool.begin().await.unwrap();
        assert!(matches!(
            lock_all_fenced(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                &[],
                astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                    &verifier,
                    &governance
                ),
                CAPTURE_DEADLINE
            )
            .await,
            Err(AllFencedError::Invalid)
        ));
        let guard = lock_all_fenced(
            &mut tx,
            &authority,
            &plan,
            &[25; 32],
            std::slice::from_ref(&signed),
            astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                &verifier,
                &governance,
            ),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(guard.plan_digest(), plan.digest());
        drop(guard);
        let recovered = lock_all_fenced_from_store(
            &mut tx,
            &authority,
            &plan,
            &[25; 32],
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(recovered.plan_digest(), plan.digest());
        drop(recovered);
        tx.rollback().await.unwrap();

        // Simulate a previously recovered READY incarnation in this rolled
        // back fixture; corrupting its old signed generation must block both
        // supplied and reconstructed all-node observations.
        let mut tx = pool.begin().await.unwrap();
        let old_time: i64 = sqlx::query_scalar(
            "SELECT updated_at FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
        )
        .bind(batch.batch_id().as_bytes().as_slice())
        .bind(node_id.as_bytes().as_slice())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let mut material = signed.material.clone();
        material.incarnation_id = id();
        material.node_generation = NonZeroU64::new(2).unwrap();
        let next = SignedFenceAck {
            signature: node_signer
                .sign(&material.signature_message(&plan).unwrap())
                .to_bytes(),
            material,
        };
        sqlx::query("UPDATE unified_auth_gf_member SET incarnation_id=?,node_generation=2 WHERE cluster_id=? AND node_id=?")
            .bind(next.material.incarnation_id.as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_gf_ack_history (batch_id,node_id,incarnation_id,node_generation,ack_phase,evidence_digest,signature,recorded_at) VALUES (?,?,?,2,'FENCED',?,?,?)")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
            .bind(next.material.incarnation_id.as_bytes().as_slice()).bind(next.material.evidence_digest.as_slice())
            .bind(next.signature.as_slice()).bind(old_time).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_participant SET incarnation_id=?,node_generation=2,fenced_evidence=?,fenced_signature=?,row_generation=3 WHERE batch_id=? AND node_id=?")
            .bind(next.material.incarnation_id.as_bytes().as_slice()).bind(next.material.evidence_digest.as_slice())
            .bind(next.signature.as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        let guard = lock_all_fenced_from_store(
            &mut tx,
            &authority,
            &plan,
            &[25; 32],
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        drop(guard);
        sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND node_generation=1 AND ack_phase='FENCED'")
            .bind([29_u8; 64].as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        assert!(matches!(
            lock_all_fenced_from_store(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(AllFencedError::Unknown)
        ));
        assert!(matches!(
            lock_all_fenced(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                std::slice::from_ref(&next),
                astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                    &verifier,
                    &governance
                ),
                CAPTURE_DEADLINE
            )
            .await,
            Err(AllFencedError::Unknown)
        ));
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_ack_history SET evidence_digest=? WHERE batch_id=? AND node_id=?")
            .bind([28_u8; 32].as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        assert!(matches!(
            lock_all_fenced_from_store(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(AllFencedError::Unknown)
        ));
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_participant SET fenced_signature=? WHERE batch_id=? AND node_id=?")
            .bind([29_u8; 64].as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query(
            "UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=?",
        )
        .bind([29_u8; 64].as_slice())
        .bind(batch.batch_id().as_bytes().as_slice())
        .bind(node_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        assert!(matches!(
            lock_all_fenced_from_store(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                &verifier,
                &governance,
                CAPTURE_DEADLINE
            )
            .await,
            Err(AllFencedError::Unknown)
        ));
        tx.rollback().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_member SET node_state='ISOLATED',reconciled_digest=NULL WHERE cluster_id=? AND node_id=?")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        assert!(matches!(
            lock_all_fenced(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                std::slice::from_ref(&signed),
                astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                    &verifier,
                    &governance
                ),
                CAPTURE_DEADLINE
            )
            .await,
            Err(AllFencedError::Unknown)
        ));
        tx.rollback().await.unwrap();
    }
    {
        use astral_db::unified_governance_fence::lock_active_fence_snapshot;
        use astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode;
        use policy_engine::unified_request_fence::{
            LocalFenceScope, LocalGovernanceFencePlan, LocalRequestFence,
        };

        // This transaction only simulates a fresh recovering incarnation. It
        // must leave the original FENCED participant and history untouched.
        let replacement = id();
        let fence = Arc::new(LocalRequestFence::new(16, 16).unwrap());
        let initial = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&initial).unwrap();
        let old_request = fence
            .observe(&[LocalFenceScope::Card {
                tenant: actor.tenant_id,
                card: id(),
            }])
            .unwrap();
        fence.isolate().unwrap();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_member SET node_state='RECOVERING',incarnation_id=?,node_generation=2,reconciled_digest=NULL WHERE cluster_id=? AND node_id=?")
            .bind(replacement.as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        let snapshot = lock_active_fence_snapshot(
            &mut tx,
            &authority,
            &membership,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
            pool: pool.clone(),
            database: authority.clone(),
            membership: membership.clone(),
            node: node_id,
            incarnation: replacement,
            generation: NonZeroU64::new(2).unwrap(),
            signing_seed: [11; 32],
            governance_key: governance_signer.verifying_key().to_bytes(),
            fence: Arc::clone(&fence),
        })
        .unwrap();
        assert!(node
            .observe_recovered_fences(&snapshot, id(), CAPTURE_DEADLINE)
            .is_err());
        fence
            .restore_plans_while_isolated(&[
                LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap()
            ])
            .unwrap();
        assert!(node
            .observe_recovered_fences(&snapshot, id(), CAPTURE_DEADLINE)
            .is_err());
        drop(old_request);
        let observed = node
            .observe_recovered_fences(&snapshot, id(), CAPTURE_DEADLINE)
            .unwrap();
        assert!(node.recovered_fences_are_current(&observed, &snapshot));
        let claims: Vec<_> = observed.signed().collect();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].material.fence.incarnation_id, replacement);
        assert_eq!(claims[0].material.fence.node_generation.get(), 2);
        assert!(verifier.verify_recovery(&plan, claims[0]).is_ok());
        let prospective: Vec<_> = observed.preparing_acknowledgements().collect();
        assert_eq!(prospective.len(), 1);
        assert_eq!(
            Some(prospective[0].material.evidence_digest),
            claims[0].material.next_live_digest
        );
        assert!(verifier.verify(&plan, prospective[0]).is_ok());
        let mut altered = claims[0].clone();
        altered.material.next_live_digest.as_mut().unwrap()[0] ^= 1;
        assert!(verifier.verify_recovery(&plan, &altered).is_err());
        fence.isolate().unwrap();
        assert!(!node.recovered_fences_are_current(&observed, &snapshot));
        drop(snapshot);
        let historical: (Vec<u8>, u64, Vec<u8>) = sqlx::query_as("SELECT incarnation_id,node_generation,signature FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND ack_phase='FENCED'")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
            .fetch_one(&mut *tx).await.unwrap();
        assert_eq!(historical.0, incarnation.as_bytes().to_vec());
        assert_eq!(historical.1, 1);
        assert_eq!(historical.2, signed.signature.to_vec());
        assert!(matches!(
            astral_db::unified_governance_fence::lock_all_fenced(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                std::slice::from_ref(prospective[0]),
                astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                    &verifier,
                    &governance
                ),
                CAPTURE_DEADLINE
            )
            .await,
            Err(astral_db::unified_governance_fence::AllFencedError::Unknown)
        ));
        tx.rollback().await.unwrap();
    }
    {
        use astral_db::unified_governance_fence::{
            lock_active_fence_snapshot, read_recovered_preparing_acks_in_transaction,
            read_recovery_set_in_transaction, stage_recovered_preparing_acks_in_transaction,
            stage_recovery_set_in_transaction,
        };
        use astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode;
        use policy_engine::unified_request_fence::{LocalGovernanceFencePlan, LocalRequestFence};

        // Only this disposable test schema is mutated; no test runs against a
        // live writer. Preserve and restore the existing fixture afterwards.
        let replacement = id();
        let operation = id();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_member SET node_state='RECOVERING',incarnation_id=?,node_generation=2,reconciled_digest=NULL WHERE cluster_id=? AND node_id=?")
            .bind(replacement.as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_cluster SET revision=2 WHERE cluster_id=?")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let fence = Arc::new(LocalRequestFence::new(16, 16).unwrap());
        fence
            .restore_plans_while_isolated(&[
                LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap()
            ])
            .unwrap();
        let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
            pool: pool.clone(),
            database: authority.clone(),
            membership: membership.clone(),
            node: node_id,
            incarnation: replacement,
            generation: NonZeroU64::new(2).unwrap(),
            signing_seed: [11; 32],
            governance_key: governance_signer.verifying_key().to_bytes(),
            fence: Arc::clone(&fence),
        })
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let mut snapshot = lock_active_fence_snapshot(
            &mut tx,
            &authority,
            &membership,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let observed = node
            .observe_recovered_fences(&snapshot, operation, CAPTURE_DEADLINE)
            .unwrap();
        let claims: Vec<_> = observed.signed().cloned().collect();
        let mut altered = claims.clone();
        altered[0].signature[0] ^= 1;
        assert!(stage_recovery_set_in_transaction(
            &mut snapshot,
            &authority,
            observed.signed_set(),
            &altered,
            &verifier,
            CAPTURE_DEADLINE
        )
        .await
        .is_err());
        stage_recovery_set_in_transaction(
            &mut snapshot,
            &authority,
            observed.signed_set(),
            &claims,
            &verifier,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(
            read_recovery_set_in_transaction(
                &mut snapshot,
                &authority,
                observed.signed_set(),
                &claims,
                &verifier,
                CAPTURE_DEADLINE
            )
            .await
            .unwrap()
            .operation_id(),
            operation
        );
        drop(snapshot);
        sqlx::query(
            "UPDATE unified_auth_gf_recovery_claim SET next_live_digest=? WHERE operation_id=?",
        )
        .bind([91u8; 32].as_slice())
        .bind(operation.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        let mut snapshot = lock_active_fence_snapshot(
            &mut tx,
            &authority,
            &membership,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert!(read_recovery_set_in_transaction(
            &mut snapshot,
            &authority,
            observed.signed_set(),
            &claims,
            &verifier,
            CAPTURE_DEADLINE
        )
        .await
        .is_err());
        drop(snapshot);
        tx.rollback().await.unwrap();
        assert!(node
            .reconcile_recovered_fences(&observed, CAPTURE_DEADLINE)
            .await
            .is_err());
        let receipt = node
            .persist_recovered_fences(&observed, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(receipt.operation_id(), operation);
        assert_eq!(
            receipt.claims_digest(),
            &observed.signed_set().material.claims_digest
        );
        assert!(node
            .persist_recovered_fences(&observed, CAPTURE_DEADLINE)
            .await
            .is_err());
        assert_eq!(
            node.reconcile_recovered_fences(&observed, CAPTURE_DEADLINE)
                .await
                .unwrap()
                .operation_id(),
            operation
        );
        let acks: Vec<_> = observed.preparing_acknowledgements().cloned().collect();
        assert_eq!(acks.len(), 1);
        assert!(node
            .reconcile_recovered_preparing_acks(&observed, CAPTURE_DEADLINE)
            .await
            .is_err());
        let old_updated: i64 = sqlx::query_scalar(
            "SELECT updated_at FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
        )
        .bind(plan.batch_id().as_bytes().as_slice())
        .bind(node_id.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND node_generation=1 AND ack_phase='FENCED'")
                .bind([92u8; 64].as_slice()).bind(plan.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
                .execute(&mut *tx).await.unwrap();
            let mut snapshot = lock_active_fence_snapshot(
                &mut tx,
                &authority,
                &membership,
                &verifier,
                &governance,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            assert!(stage_recovered_preparing_acks_in_transaction(
                &mut snapshot,
                &authority,
                observed.signed_set(),
                &claims,
                &acks,
                &verifier,
                CAPTURE_DEADLINE
            )
            .await
            .is_err());
            drop(snapshot);
            tx.rollback().await.unwrap();
        }
        {
            // Exercise an unacknowledged WAITING participant in a rolled-back
            // disposable transaction; a real broker delivery is not simulated.
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("DELETE FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND node_generation=1 AND ack_phase='FENCED'")
                .bind(plan.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            sqlx::query("UPDATE unified_auth_gf_participant p JOIN unified_auth_gf_barrier b ON b.batch_id=p.batch_id SET p.participant_state='WAITING',p.incarnation_id=NULL,p.node_generation=NULL,p.fenced_evidence=NULL,p.fenced_signature=NULL,p.row_generation=1,p.updated_at=b.created_at WHERE p.batch_id=? AND p.node_id=?")
                .bind(plan.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            let mut snapshot = lock_active_fence_snapshot(
                &mut tx,
                &authority,
                &membership,
                &verifier,
                &governance,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            stage_recovered_preparing_acks_in_transaction(
                &mut snapshot,
                &authority,
                observed.signed_set(),
                &claims,
                &acks,
                &verifier,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            assert_eq!(
                read_recovered_preparing_acks_in_transaction(
                    &mut snapshot,
                    &authority,
                    observed.signed_set(),
                    &claims,
                    &acks,
                    &verifier,
                    CAPTURE_DEADLINE
                )
                .await
                .unwrap()
                .count(),
                1
            );
            drop(snapshot);
            tx.rollback().await.unwrap();
        }
        let rebound = node
            .persist_recovered_preparing_acks(&observed, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(rebound.operation_id(), operation);
        assert_eq!(rebound.count(), 1);
        assert!(node
            .persist_recovered_preparing_acks(&observed, CAPTURE_DEADLINE)
            .await
            .is_err());
        assert_eq!(
            node.reconcile_recovered_preparing_acks(&observed, CAPTURE_DEADLINE)
                .await
                .unwrap()
                .count(),
            1
        );
        {
            use astral_db::unified_governance_fence::{
                verify_preparing_participant_history_in_transaction, PreparingParticipantState,
            };
            let mut tx = pool.begin().await.unwrap();
            let mut membership_lock = lock_fence_membership_in_transaction(
                &mut tx,
                &authority,
                &membership,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            let participant = verify_preparing_participant_history_in_transaction(
                membership_lock.transaction(),
                &plan,
                node_id,
                &verifier,
                std::time::Instant::now() + CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            assert_eq!(participant.row_generation(), 3);
            assert_eq!(
                participant.state(),
                PreparingParticipantState::Fenced {
                    incarnation: replacement,
                    generation: NonZeroU64::new(2).unwrap(),
                }
            );
            sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND node_generation=1 AND ack_phase='FENCED'")
                .bind([93u8; 64].as_slice()).bind(plan.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
                .execute(&mut **membership_lock.transaction()).await.unwrap();
            assert!(verify_preparing_participant_history_in_transaction(
                membership_lock.transaction(),
                &plan,
                node_id,
                &verifier,
                std::time::Instant::now() + CAPTURE_DEADLINE
            )
            .await
            .is_err());
            drop(membership_lock);
            tx.rollback().await.unwrap();
        }
        {
            let mut tx = pool.begin().await.unwrap();
            assert!(matches!(
                astral_db::unified_governance_fence::lock_all_fenced_from_store(
                    &mut tx,
                    &authority,
                    &plan,
                    &[25; 32],
                    &verifier,
                    &governance,
                    CAPTURE_DEADLINE
                )
                .await,
                Err(astral_db::unified_governance_fence::AllFencedError::Unknown)
            ));
            tx.rollback().await.unwrap();
        }
        assert!(fence.is_isolated().unwrap());
        let old: (Vec<u8>, u64, Vec<u8>) = sqlx::query_as("SELECT incarnation_id,node_generation,signature FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND node_generation=1 AND ack_phase='FENCED'")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
        assert_eq!(
            old,
            (
                incarnation.as_bytes().to_vec(),
                1,
                signed.signature.to_vec()
            )
        );
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("DELETE FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND node_generation=2 AND ack_phase='FENCED'")
            .bind(plan.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_participant SET incarnation_id=?,node_generation=1,fenced_evidence=?,fenced_signature=?,row_generation=2,updated_at=? WHERE batch_id=? AND node_id=?")
            .bind(incarnation.as_bytes().as_slice()).bind(signed.material.evidence_digest.as_slice())
            .bind(signed.signature.as_slice()).bind(old_updated).bind(plan.batch_id().as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("DELETE FROM unified_auth_gf_recovery_claim WHERE operation_id=?")
            .bind(operation.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("DELETE FROM unified_auth_gf_recovery_set WHERE operation_id=?")
            .bind(operation.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE unified_auth_gf_member SET node_state='READY',incarnation_id=?,node_generation=1,reconciled_digest=? WHERE cluster_id=? AND node_id=?")
            .bind(incarnation.as_bytes().as_slice()).bind([24u8; 32].as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_cluster SET revision=1 WHERE cluster_id=?")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    {
        // Synthetic PUBLISHED rows exercise only the APPLIED store, not a
        // real governance publication or actual application on a node.
        use astral_db::unified_governance_fence::{
            lock_active_fence_snapshot, lock_all_applied_from_store, lock_all_applied_with_ledger,
            reconcile_applied_ack, recover_published_plan_under_membership,
            relock_unchanged_active_fence_snapshot, stage_applied_ack_in_transaction,
            ActiveFencePhase, AllAppliedError, AppliedAckError,
        };
        let mut applied_material = signed.material.clone();
        applied_material.phase = FenceAckPhase::Applied;
        applied_material.evidence_digest = [67; 32];
        let applied = SignedFenceAck {
            signature: node_signer
                .sign(&applied_material.signature_message(&plan).unwrap())
                .to_bytes(),
            material: applied_material,
        };
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='PUBLISHED',transition_generation=3,updated_at=UNIX_TIMESTAMP() WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        {
            let mut locked = lock_fence_membership_in_transaction(
                &mut tx,
                &authority,
                &membership,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            let recovered = recover_published_plan_under_membership(
                &mut locked,
                batch.batch_id(),
                &verifier,
                &governance,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            assert_eq!(recovered.plan(), &plan);
            assert_eq!(recovered.request_digest(), &[25; 32]);
            assert!(matches!(
                recover_preparing_plan_under_membership(
                    &mut locked,
                    batch.batch_id(),
                    &verifier,
                    &governance,
                    CAPTURE_DEADLINE,
                )
                .await,
                Err(FenceAckWriteError::Conflict)
            ));
        }
        let active = lock_active_fence_snapshot(
            &mut tx,
            &authority,
            &membership,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(active.plans().len(), 1);
        assert_eq!(active.plans()[0].phase(), ActiveFencePhase::Published);
        let stamp = active.stamp();
        drop(active);
        sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='COMMITTED',transition_generation=2 WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        assert!(relock_unchanged_active_fence_snapshot(
            &mut tx,
            &authority,
            &stamp,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .is_err());
        let active = lock_active_fence_snapshot(
            &mut tx,
            &authority,
            &membership,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(active.plans()[0].phase(), ActiveFencePhase::Committed);
        drop(active);
        sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='PUBLISHED',transition_generation=3 WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        assert!(matches!(
            lock_all_applied_from_store(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                &verifier,
                &governance,
                CAPTURE_DEADLINE,
            )
            .await,
            Err(AllAppliedError::Unknown)
        ));
        let staged = stage_applied_ack_in_transaction(
            &mut tx,
            &authority,
            &plan,
            &[25; 32],
            astral_db::unified_governance_fence::SignedFenceAckPair::new(&signed, &applied),
            astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                &verifier,
                &governance,
            ),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(staged.evidence_digest(), &applied.material.evidence_digest);
        tx.rollback().await.unwrap();
        assert!(matches!(
            reconcile_applied_ack(
                &pool,
                &authority,
                &plan,
                &[25; 32],
                astral_db::unified_governance_fence::SignedFenceAckPair::new(&signed, &applied),
                astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                    &verifier,
                    &governance
                ),
                CAPTURE_DEADLINE,
            )
            .await,
            Err(AppliedAckError::Unknown)
        ));

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='PUBLISHED',transition_generation=3,updated_at=UNIX_TIMESTAMP() WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        stage_applied_ack_in_transaction(
            &mut tx,
            &authority,
            &plan,
            &[25; 32],
            astral_db::unified_governance_fence::SignedFenceAckPair::new(&signed, &applied),
            astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                &verifier,
                &governance,
            ),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let receipt = reconcile_applied_ack(
            &pool,
            &authority,
            &plan,
            &[25; 32],
            astral_db::unified_governance_fence::SignedFenceAckPair::new(&signed, &applied),
            astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                &verifier,
                &governance,
            ),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(receipt.node_id(), node_id);
        assert_eq!(receipt.evidence_digest(), &applied.material.evidence_digest);
        let mut tx = pool.begin().await.unwrap();
        let all = lock_all_applied_from_store(
            &mut tx,
            &authority,
            &plan,
            &[25; 32],
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(all.node_count(), membership.members().len());
        assert_eq!(all.plan_digest(), plan.digest());
        drop(all);
        // Synthetic PUBLISHED and APPLIED rows have no signed business ledger.
        // They must never satisfy the stronger completion precondition.
        assert!(matches!(
            lock_all_applied_with_ledger(
                &mut tx,
                &authority,
                &plan,
                &[25; 32],
                &verifier,
                &governance,
                CAPTURE_DEADLINE,
            )
            .await,
            Err(AllAppliedError::Unknown)
        ));
        tx.rollback().await.unwrap();

        // A durable participant alone is insufficient if its signed history
        // was removed or altered, or if the member has been isolated.
        for fault in ["history", "missing", "signature", "isolated"] {
            let mut tx = pool.begin().await.unwrap();
            match fault {
                "history" => {
                    sqlx::query("UPDATE unified_auth_gf_ack_history SET evidence_digest=? WHERE batch_id=? AND node_id=? AND ack_phase='APPLIED'")
                        .bind([68u8; 32].as_slice()).bind(batch.batch_id().as_bytes().as_slice())
                        .bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
                }
                "missing" => {
                    sqlx::query("DELETE FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND ack_phase='APPLIED'")
                        .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
                        .execute(&mut *tx).await.unwrap();
                }
                "signature" => {
                    sqlx::query("UPDATE unified_auth_gf_participant SET applied_signature=? WHERE batch_id=? AND node_id=?")
                        .bind([69u8; 64].as_slice()).bind(batch.batch_id().as_bytes().as_slice())
                        .bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
                    sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND ack_phase='APPLIED'")
                        .bind([69u8; 64].as_slice()).bind(batch.batch_id().as_bytes().as_slice())
                        .bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
                }
                _ => {
                    sqlx::query("UPDATE unified_auth_gf_member SET node_state='ISOLATED',reconciled_digest=NULL WHERE cluster_id=? AND node_id=?")
                        .bind(membership.cluster_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
                        .execute(&mut *tx).await.unwrap();
                }
            }
            assert!(matches!(
                lock_all_applied_from_store(
                    &mut tx,
                    &authority,
                    &plan,
                    &[25; 32],
                    &verifier,
                    &governance,
                    CAPTURE_DEADLINE,
                )
                .await,
                Err(AllAppliedError::Unknown)
            ));
            tx.rollback().await.unwrap();
        }
        let mut altered = applied.clone();
        altered.signature[0] ^= 1;
        assert!(matches!(
            reconcile_applied_ack(
                &pool,
                &authority,
                &plan,
                &[25; 32],
                astral_db::unified_governance_fence::SignedFenceAckPair::new(&signed, &altered),
                astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                    &verifier,
                    &governance
                ),
                CAPTURE_DEADLINE,
            )
            .await,
            Err(AppliedAckError::Conflict)
        ));

        // Restore the disposable fixture for the remaining PREPARE checks.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("DELETE FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND ack_phase='APPLIED'")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_participant p JOIN unified_auth_gf_ack_history h ON h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.node_generation=p.node_generation AND h.ack_phase='FENCED' SET p.participant_state='FENCED',p.applied_evidence=NULL,p.applied_signature=NULL,p.row_generation=2,p.updated_at=h.recorded_at WHERE p.batch_id=? AND p.node_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='PREPARING',transition_generation=1,updated_at=created_at WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }

    let mut invalid = signed.clone();
    invalid.signature[0] ^= 1;
    assert!(matches!(
        reconcile_fenced_ack(
            &pool,
            &authority,
            &plan,
            &invalid,
            &verifier,
            &governance,
            CAPTURE_DEADLINE
        )
        .await,
        Err(FenceAckReconcileError::Invalid)
    ));

    sqlx::query("UPDATE unified_auth_gf_barrier SET request_digest=? WHERE batch_id=?")
        .bind([26_u8; 32].as_slice())
        .bind(batch.batch_id().as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        reconcile_fenced_ack(
            &pool,
            &authority,
            &plan,
            &signed,
            &verifier,
            &governance,
            CAPTURE_DEADLINE
        )
        .await,
        Err(FenceAckReconcileError::Unknown)
    ));

    let mut cleanup = pool.begin().await.unwrap();
    for query in [
        "DELETE FROM unified_auth_gf_ack_history WHERE batch_id=?",
        "DELETE FROM unified_auth_gf_participant WHERE batch_id=?",
        "DELETE FROM unified_auth_gf_scope WHERE batch_id=?",
        "DELETE FROM unified_auth_gf_barrier WHERE batch_id=?",
    ] {
        sqlx::query(query)
            .bind(batch.batch_id().as_bytes().as_slice())
            .execute(&mut *cleanup)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM unified_auth_gf_member WHERE cluster_id=? AND node_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(node_id.as_bytes().as_slice())
        .execute(&mut *cleanup)
        .await
        .unwrap();
    sqlx::query("DELETE FROM unified_auth_gf_cluster WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *cleanup)
        .await
        .unwrap();
    cleanup.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires guarded disposable MySQL schema with updated governance fence migration"]
async fn signed_member_isolation_and_recovery_remain_nonserving_and_reconcilable() {
    use astral_db::unified_governance_fence::{
        reconcile_member_transition, stage_member_transition_in_transaction,
        FenceMemberTransitionError,
    };
    use astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode;
    use astral_types::unified_authorization::{
        FenceMemberTransitionKind, FenceMemberTransitionMaterial, SignedFenceMemberTransition,
    };
    use policy_engine::unified_request_fence::{
        LocalFenceError, LocalFenceScope, LocalRequestFence,
    };
    use std::time::Instant;

    let pool = isolated_pool().await;
    let authority = UnifiedDatabaseAuthority::new(
        env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap();
    let signer = SigningKey::from_bytes(&[11; 32]);
    let governance = SigningKey::from_bytes(&[12; 32]);
    let node_id = id();
    let old_incarnation = id();
    let new_incarnation = id();
    let membership = FenceMembership::prepare(
        id(),
        authority.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(node_id, signer.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let verifier =
        GovernanceFenceVerifier::new(authority.fingerprint(), membership.clone()).unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(authority.fingerprint().as_slice())
        .bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,1,1,'READY',?)")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
        .bind(signer.verifying_key().to_bytes().as_slice()).bind(old_incarnation.as_bytes().as_slice())
        .bind([42u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(8, 8).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_service_lease(&checkpoint, Instant::now(), Duration::from_secs(4))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let old = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database: authority.clone(),
        membership: membership.clone(),
        node: node_id,
        incarnation: old_incarnation,
        generation: NonZeroU64::MIN,
        signing_seed: [11; 32],
        governance_key: governance.verifying_key().to_bytes(),
        fence: Arc::clone(&fence),
    })
    .unwrap();
    let isolate = FenceMemberTransitionMaterial {
        operation_id: id(),
        cluster_id: membership.cluster_id(),
        database_fingerprint: authority.fingerprint(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        node_id,
        expected_revision: NonZeroU64::MIN,
        expected_node_generation: 1,
        expected_incarnation: Some(old_incarnation),
        next_incarnation: old_incarnation,
        kind: FenceMemberTransitionKind::IsolateReady,
    };
    let prepared = old.prepare_member_transition(isolate).unwrap();
    assert!(fence.is_isolated().unwrap());
    assert!(fence
        .observe(&[LocalFenceScope::Tenant { tenant: id() }])
        .is_err());
    let mut tx = pool.begin().await.unwrap();
    let staged = stage_member_transition_in_transaction(
        &mut tx,
        &authority,
        &membership,
        prepared.signed(),
        &verifier,
        None,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(staged.generation(), 2);
    tx.rollback().await.unwrap();
    assert!(matches!(
        reconcile_member_transition(
            &pool,
            &authority,
            &membership,
            prepared.signed(),
            &verifier,
            None,
            CAPTURE_DEADLINE
        )
        .await,
        Err(FenceMemberTransitionError::Unknown)
    ));
    let receipt = old
        .persist_member_transition(&prepared, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(receipt.generation(), 2);
    assert!(old
        .persist_member_transition(&prepared, CAPTURE_DEADLINE)
        .await
        .is_err());
    assert!(old
        .reconcile_member_transition(&prepared, CAPTURE_DEADLINE)
        .await
        .is_ok());

    let restarted = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database: authority.clone(),
        membership: membership.clone(),
        node: node_id,
        incarnation: new_incarnation,
        generation: NonZeroU64::new(3).unwrap(),
        signing_seed: [11; 32],
        governance_key: governance.verifying_key().to_bytes(),
        fence: Arc::clone(&fence),
    })
    .unwrap();
    let recover = FenceMemberTransitionMaterial {
        operation_id: id(),
        cluster_id: membership.cluster_id(),
        database_fingerprint: authority.fingerprint(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        node_id,
        expected_revision: NonZeroU64::new(2).unwrap(),
        expected_node_generation: 2,
        expected_incarnation: Some(old_incarnation),
        next_incarnation: new_incarnation,
        kind: FenceMemberTransitionKind::BeginRecovery,
    };
    let resumed = restarted.prepare_member_transition(recover).unwrap();
    let receipt = restarted
        .persist_member_transition(&resumed, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(receipt.generation(), 3);
    assert!(fence.is_isolated().unwrap());
    let mut tx = pool.begin().await.unwrap();
    let locked =
        lock_fence_membership_in_transaction(&mut tx, &authority, &membership, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert_eq!(locked.nodes()[0].state(), FenceNodeState::Recovering);
    assert_eq!(locked.nodes()[0].incarnation_id(), Some(new_incarnation));
    assert_eq!(locked.cluster_revision().get(), 3);
    drop(locked);
    tx.rollback().await.unwrap();
    assert!(restarted
        .reconcile_member_transition(&resumed, CAPTURE_DEADLINE)
        .await
        .is_ok());
    assert!(old
        .reconcile_member_transition(&prepared, CAPTURE_DEADLINE)
        .await
        .is_err());

    // A signed storage transition and a local release are separate facts. The
    // local fence may clear only after READY is durable and its recovery
    // checkpoint has a bounded service deadline.
    let recovery_checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_service_lease(
            &recovery_checkpoint,
            Instant::now(),
            Duration::from_secs(4),
        )
        .unwrap();
    let finish = FenceMemberTransitionMaterial {
        operation_id: id(),
        cluster_id: membership.cluster_id(),
        database_fingerprint: authority.fingerprint(),
        membership_generation: membership.generation(),
        membership_digest: *membership.digest(),
        node_id,
        expected_revision: NonZeroU64::new(3).unwrap(),
        expected_node_generation: 3,
        expected_incarnation: Some(new_incarnation),
        next_incarnation: new_incarnation,
        kind: FenceMemberTransitionKind::FinishRecovery,
    };
    let finish_message = finish.signature_message(&membership).unwrap();
    let finish_signed = SignedFenceMemberTransition {
        material: finish,
        signature: signer.sign(&finish_message).to_bytes(),
    };
    assert!(verifier.verify_member_transition(&finish_signed).is_ok());
    let finish_digest = [88u8; 32];
    let mut tx = pool.begin().await.unwrap();
    let finished = stage_member_transition_in_transaction(
        &mut tx,
        &authority,
        &membership,
        &finish_signed,
        &verifier,
        Some(&finish_digest),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(finished.generation(), 4);
    tx.commit().await.unwrap();
    let receipt = reconcile_member_transition(
        &pool,
        &authority,
        &membership,
        &finish_signed,
        &verifier,
        Some(&finish_digest),
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(receipt.generation(), 4);
    assert!(fence.is_isolated().unwrap());
    let epoch = fence
        .record_recovery_completed(&recovery_checkpoint, 4, &finish_digest)
        .unwrap();
    assert!(!fence.is_isolated().unwrap());
    assert!(fence
        .observe(&[LocalFenceScope::Tenant { tenant: id() }])
        .is_ok());
    drop(epoch);
    assert!(!fence.is_isolated().unwrap());
    assert!(matches!(
        fence.record_recovery_completed(&recovery_checkpoint, 4, &finish_digest),
        Err(LocalFenceError::Blocked)
    ));

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM unified_auth_gf_member_transition WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("DELETE FROM unified_auth_gf_member WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("DELETE FROM unified_auth_gf_cluster WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}
