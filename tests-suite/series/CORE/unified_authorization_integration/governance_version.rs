//! Exercise a signed rule-set version change through the runtime publisher.

use super::phase_probe::mark;
use std::sync::Arc;

use astral_common::unified_gateway::{
    encode_unified_gateway_headers, UNIFIED_GOVERNANCE_BATCH_PATH,
    UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
};
use serde_json::json;

use super::*;

#[tokio::test]
#[ignore = "requires explicitly guarded isolated MySQL writer"]
async fn self_ruleset_governance_retains_owned_preflight_through_response() {
    exercise_self_ruleset_governance(Topology::Local, false, false, false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded isolated MySQL writer with governance fence"]
async fn distributed_self_ruleset_preflight_preserves_strict_node_ack() {
    let _probe = super::phase_probe::start("ruleset");
    exercise_self_ruleset_governance(Topology::Single, false, false, false).await;
}

#[tokio::test]
#[ignore = "requires fresh isolated MySQL with atomic candidate and governance fence"]
async fn atomic_fenced_ruleset_commit_reconciles_exact_source_version() {
    exercise_self_ruleset_governance(Topology::Single, true, false, false).await;
}

#[tokio::test]
#[ignore = "requires two distinct guarded MySQL instances and a governance fence"]
async fn witnessed_fenced_governance_stages_one_atomic_transaction() {
    exercise_self_ruleset_governance(Topology::Single, false, true, false).await;
}

#[tokio::test]
#[ignore = "requires two distinct guarded MySQL instances and a governance fence"]
async fn witnessed_fenced_commit_keeps_node_isolated_until_recovery() {
    exercise_self_ruleset_governance(Topology::Single, true, true, false).await;
}

#[tokio::test]
#[ignore = "requires two distinct guarded MySQL instances and a governance fence"]
async fn witnessed_fenced_invalid_commit_isolates_without_source_write() {
    exercise_self_ruleset_governance(Topology::Single, true, true, true).await;
}

#[tokio::test]
#[ignore = "requires fresh guarded MySQL for two separate in-process node fences"]
async fn two_node_ruleset_commit_reconciles_the_original_action_time() {
    exercise_self_ruleset_governance(Topology::Pair, true, false, false).await;
}

enum Topology {
    Local,
    Single,
    Pair,
}

async fn exercise_self_ruleset_governance(
    topology: Topology,
    commit_atomic: bool,
    with_witness: bool,
    invalid_timeout: bool,
) {
    use axum::response::IntoResponse;
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};

    let pool = isolated_pool().await;
    mark("fixture");
    let fixture = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "rule_set".into(),
        &["read", "version-publish", "confirm-change"],
        true,
    )
    .await;
    mark("actor_clock");
    let (mut context, _) = database_clock::live_context(&pool, &fixture, 600).await;
    let now = context.issued_at_ms / 1_000;
    mark("candidates");
    let captured = capture_card_candidates(
        &pool,
        fixture.identity,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let current = captured.rules.rule_sets[&fixture.rule_set]
        .current_version
        .as_ref()
        .unwrap();
    mark("membership");
    let mut budget = limits();
    budget.max_revisions = 8;
    budget.max_events = 8;
    budget.max_batches = 8;
    budget.max_batch_items = 16;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let (membership, pair) = match topology {
        Topology::Local => (None, None),
        Topology::Single => (
            Some(ruleset_fixture::member(&pool, &authority()).await),
            None,
        ),
        Topology::Pair => {
            let (membership, nodes) =
                ruleset_fixture::members(&pool, &authority(), &[51, 52]).await;
            (Some((membership, nodes[0].1)), Some(nodes))
        }
    };
    let service = UnifiedBootstrapSelfAuthority::new(
        pool.clone(),
        UnifiedBootstrapAuthorityConfig {
            database: authority(),
            gateway_secret: vec![42; 32],
            signing_seed: [43; 32],
            route: UnifiedBootstrapSelfRoute::new(
                "trustgraph".into(),
                "/main/api/v1/test".into(),
                "rule_set".into(),
                "read".into(),
            )
            .unwrap(),
            registry_generation: registry.generation(),
            registry_hash: *registry.content_hash(),
            anchors: fixture.anchors.clone(),
            limits: budget,
            max_gateway_skew_ms: 60_000,
        },
    )
    .unwrap()
    .with_local_request_fence(Arc::clone(&fence));
    let service = if let Some((membership, _)) = &membership {
        service
            .with_governance_fence_verifier(Arc::new(
                astral_db::unified_governance_fence::GovernanceFenceVerifier::new(
                    authority().fingerprint(),
                    membership.clone(),
                )
                .unwrap(),
            ))
            .unwrap()
    } else {
        service
    };
    let witness_config = if with_witness {
        Some(crate::rollback_witness::witness_pool().await)
    } else {
        None
    };
    let service = if let Some((_, witness_authority)) = &witness_config {
        service
            .with_rollback_witness_pin(
                witness_authority,
                ed25519_dalek::SigningKey::from_bytes(&[74; 32])
                    .verifying_key()
                    .to_bytes(),
            )
            .unwrap()
    } else {
        service
    };
    let rotated_service = if let (Some((_, witness_authority)), Some((membership, _))) =
        (&witness_config, &membership)
    {
        Some(Arc::new(
            UnifiedBootstrapSelfAuthority::new(
                pool.clone(),
                UnifiedBootstrapAuthorityConfig {
                    database: authority(),
                    gateway_secret: vec![42; 32],
                    signing_seed: [79; 32],
                    route: UnifiedBootstrapSelfRoute::new(
                        "trustgraph".into(),
                        "/main/api/v1/test".into(),
                        "rule_set".into(),
                        "read".into(),
                    )
                    .unwrap(),
                    registry_generation: registry.generation(),
                    registry_hash: *registry.content_hash(),
                    anchors: fixture.anchors.clone(),
                    limits: budget,
                    max_gateway_skew_ms: 60_000,
                },
            )
            .unwrap()
            .with_local_request_fence(Arc::clone(&fence))
            .with_governance_fence_verifier(Arc::new(
                astral_db::unified_governance_fence::GovernanceFenceVerifier::new(
                    authority().fingerprint(),
                    membership.clone(),
                )
                .unwrap(),
            ))
            .unwrap()
            .with_rollback_witness_pin(
                witness_authority,
                ed25519_dalek::SigningKey::from_bytes(&[74; 32])
                    .verifying_key()
                    .to_bytes(),
            )
            .unwrap(),
        ))
    } else {
        None
    };
    let service = Arc::new(service);
    mark("signing_clock");
    let now = sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    context.issued_at_ms = now * 1000;
    mark("batch");
    let (batch_id, body) = ruleset_fixture::restrictive_batch(&fixture, &current.hash, now);
    context.method = "POST".into();
    context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    context.operation_id = Some(batch_id);
    context.body_digest = unified_gateway_body_digest(&body);
    mark("sign");
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(batch_id),
    };
    mark("bind");
    let trusted = service.bind_governance(&headers, &observed).unwrap();
    let digest = *trusted.request().batch().digest();
    mark("plan");
    if let Some((membership, incarnation)) = membership {
        if let Some(nodes) = pair {
            use astral_mq::{
                unified_governance_fence::UnifiedGovernanceFenceNotice,
                unified_session_fence::SessionFenceContext,
            };
            use astral_trustgraph::service::unified_governance_fence_node::{
                GovernanceFenceNode, GovernanceFenceNodeConfig,
            };
            use astral_types::unified_authorization::FencePlan;
            use ed25519_dalek::SigningKey;
            let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
            let delivery = SessionFenceContext::new("local".into(), "pair".into()).unwrap();
            service
                .prepare_distributed_governance(&trusted, &plan, &delivery)
                .await
                .unwrap();
            // A fresh reconciliation request must resolve the PREPARE timestamp
            // before any source ledger exists. It may not become a write permit.
            let retry = ObservedGatewayRequest {
                path_and_query: UNIFIED_GOVERNANCE_RECONCILE_PATH,
                ..observed
            };
            tokio::time::timeout(Duration::from_secs(3), async {
                while sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                    .fetch_one(&pool)
                    .await
                    .unwrap()
                    <= now
                {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();
            let bind_receipt = async || {
                let mut fresh = context.clone();
                fresh.path_and_query = UNIFIED_GOVERNANCE_RECONCILE_PATH.into();
                fresh.issued_at_ms =
                    sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                        .fetch_one(&pool)
                        .await
                        .unwrap()
                        * 1000;
                assert!(fresh.issued_at_ms > now * 1000);
                let headers = encode_unified_gateway_headers(&[42; 32], &fresh).unwrap();
                service
                    .bind_governance_reconcile(&headers, &retry)
                    .await?
                    .with_fixture_submission(&trusted)
            };
            let before = bind_receipt().await.unwrap();
            assert_eq!(before.request().batch().digest(), &digest);
            assert!(service.prepare_fenced_commit(&before, &plan).is_err());
            let wire: Vec<u8> = sqlx::query_scalar(
                "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1"
            ).bind(batch_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
            let message = UnifiedGovernanceFenceNotice::decode(&wire)
                .unwrap()
                .message_id()
                .to_string();
            let peer = Arc::new(LocalRequestFence::new(128, 128).unwrap());
            peer.record_externally_reconciled(&peer.recovery_checkpoint().unwrap())
                .unwrap();
            let mut held = Vec::new();
            for ((member, incarnation), (local, seed)) in
                nodes.into_iter().zip([(fence.clone(), 51), (peer, 52)])
            {
                let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
                    pool: pool.clone(),
                    database: authority(),
                    membership: membership.clone(),
                    node: member.node_id(),
                    incarnation,
                    generation: NonZeroU64::MIN,
                    signing_seed: [seed; 32],
                    governance_key: SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
                    fence: local,
                })
                .unwrap();
                let prepared = node
                    .prepare_message(&wire, Some(&message), CAPTURE_DEADLINE)
                    .await
                    .unwrap();
                node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
                held.push((node, prepared));
                let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_participant WHERE batch_id=? AND participant_state='FENCED'").bind(batch_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
                assert_eq!(count, held.len() as i64);
            }
            let permit = fence.evaluation_permit_for_plan(&plan).unwrap();
            let intent = service.prepare_fenced_commit(&trusted, &plan).unwrap();
            let receipt = service
                .commit_atomic_prepared_fenced_governance(
                    &intent,
                    &trusted,
                    &plan,
                    &permit,
                    CAPTURE_DEADLINE,
                )
                .await
                .unwrap();
            let recovered = bind_receipt().await.unwrap();
            assert_eq!(recovered.request().batch().digest(), &digest);
            let result = service
                .reconcile_atomic_fenced_governance(&recovered, &plan)
                .await
                .unwrap();
            assert_eq!(result.atomic().plan(), receipt.atomic().plan());
            // Independent stores disagree: never pick whichever time is convenient.
            sqlx::query(
                "UPDATE unified_auth_gf_barrier SET action_at=action_at-1 WHERE batch_id=?",
            )
            .bind(batch_id.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
            let disputed = bind_receipt().await.unwrap();
            assert!(service
                .reconcile_atomic_fenced_governance(&disputed, &plan)
                .await
                .is_err());
            return;
        }
        exercise_distributed_self_ruleset(
            &pool,
            &service,
            &trusted,
            FencedSelfRulesetSetup {
                anchors: &fixture.anchors,
                fence: &fence,
                node: (membership, incarnation),
            },
            FencedTestMode {
                commit_atomic,
                invalid_timeout,
                witness_config,
                rotated_service,
            },
            (&context, &body),
        )
        .await;
        return;
    }
    let (candidates, deadline) = service.fixture_commit_candidates(&trusted).await.unwrap();
    let response = astral_common::unified_gateway::guarded_response::hold_mutation_responses(
        (axum::http::StatusCode::ACCEPTED, batch_id.to_string()).into_response(),
        candidates,
        deadline,
    )
    .unwrap();
    let stored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 1);
    assert_eq!(fence.operation_drained(batch_id, digest), Ok(false));
    let concurrent = id();
    fence
        .begin(
            concurrent,
            [92; 32],
            &[LocalFenceScope::GlobalRuleSet {
                rule_set: fixture.rule_set,
            }],
        )
        .unwrap();
    assert_eq!(fence.operation_drained(concurrent, [92; 32]), Ok(false));
    // The second cut invalidates an undelivered response. Consuming the
    // rejected body must release both observations without another commit.
    assert!(axum::body::to_bytes(response.into_body(), 8192)
        .await
        .is_err());
    assert_eq!(fence.operation_drained(batch_id, digest), Ok(true));
    assert_eq!(fence.operation_drained(concurrent, [92; 32]), Ok(true));
}

struct FencedTestMode {
    commit_atomic: bool,
    invalid_timeout: bool,
    witness_config: Option<(MySqlPool, astral_db::UnifiedDatabaseAuthority)>,
    rotated_service: Option<Arc<UnifiedBootstrapSelfAuthority>>,
}

struct FencedSelfRulesetSetup<'a> {
    anchors: &'a [astral_types::unified_authorization::PublicationBootstrapAnchor],
    fence: &'a Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    node: (
        astral_types::unified_authorization::FenceMembership,
        AuthorizationId,
    ),
}

async fn exercise_distributed_self_ruleset(
    pool: &MySqlPool,
    service: &Arc<UnifiedBootstrapSelfAuthority>,
    trusted: &astral_trustgraph::service::unified_bootstrap_authority::TrustedUnifiedGovernanceRequest,
    setup: FencedSelfRulesetSetup<'_>,
    mode: FencedTestMode,
    request: (&UnifiedGatewayContext, &[u8]),
) {
    use ed25519_dalek::Signer;
    use ed25519_dalek::SigningKey;
    use policy_engine::unified_request_fence::LocalFenceError;

    let FencedSelfRulesetSetup {
        anchors,
        fence,
        node,
    } = setup;
    let FencedTestMode {
        commit_atomic,
        invalid_timeout,
        witness_config,
        rotated_service,
    } = mode;
    let with_witness = witness_config.is_some();
    let (gateway_context, body) = request;
    let (plan, _lease) =
        ruleset_fixture::prepare(pool, authority(), service, trusted, fence, node).await;
    mark("permit");
    let permit = fence.evaluation_permit_for_plan(&plan).unwrap();
    let mut witnessed = if let Some((witness_pool, witness_authority)) = witness_config {
        use astral_db::unified_governance_keys::{
            GovernanceKeyRecord, GovernanceKeySet, GovernanceKeyStatus,
        };
        use astral_db::unified_rollback_source::RollbackSourceWriter;
        use astral_db::unified_rollback_witness::{
            genesis_signature_message, IndependentRollbackWitness,
        };
        use astral_types::unified_authorization::{
            witness_governance_mutation_digest, RollbackCheckpoint, RollbackTransition,
            SignedRollbackTransition,
        };
        let root = SigningKey::from_bytes(&[74; 32]);
        let key = GovernanceKeyRecord::new(
            SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
            GovernanceKeyStatus::Active {
                first: NonZeroU64::MIN,
            },
        )
        .unwrap();
        let keys = GovernanceKeySet::prepare(authority().fingerprint(), [key]).unwrap();
        let genesis = RollbackCheckpoint {
            generation: NonZeroU64::MIN,
            source_commitment: [76; 32],
            keyset_commitment: *keys.commitment(),
        };
        let genesis_signature = root
            .sign(&genesis_signature_message(&authority().fingerprint(), &genesis).unwrap())
            .to_bytes();
        let source = RollbackSourceWriter::new(
            authority(),
            root.verifying_key().to_bytes(),
            CAPTURE_DEADLINE,
        )
        .unwrap();
        let mut genesis_tx = pool.begin().await.unwrap();
        source
            .stage_genesis(&mut genesis_tx, genesis, &genesis_signature)
            .await
            .unwrap();
        genesis_tx.commit().await.unwrap();
        let transition = RollbackTransition::prepare(
            authority().fingerprint(),
            plan.batch_id(),
            genesis,
            witness_governance_mutation_digest(trusted.request().batch()),
            *keys.commitment(),
        )
        .unwrap();
        let signed = SignedRollbackTransition {
            signature: root.sign(&transition.signature_message()).to_bytes(),
            transition,
        };
        let witness = IndependentRollbackWitness::new(
            witness_pool,
            witness_authority,
            &authority(),
            root.verifying_key().to_bytes(),
            CAPTURE_DEADLINE,
        )
        .unwrap();
        witness
            .provision_genesis(genesis, &keys, genesis_signature)
            .await
            .unwrap();
        witness.reserve(&signed, &keys).await.unwrap();
        let reservation = Arc::new(witness.observe_reserved(plan.batch_id()).await.unwrap());
        Some((source, reservation, witness))
    } else {
        None
    };
    if commit_atomic && with_witness {
        let (source, reservation, witness) = witnessed.as_mut().unwrap();
        *reservation = Arc::new(witness.observe_reserved(plan.batch_id()).await.unwrap());
        let intent = service.prepare_fenced_commit(trusted, &plan).unwrap();
        if invalid_timeout {
            let result = service.commit_witnessed_prepared_fenced_governance(
                &intent, trusted, &plan, &permit,
                astral_trustgraph::service::unified_bootstrap_authority::WitnessedFencedCommitOptions {
                    source, witness, reservation, timeout: Duration::ZERO,
                },
            ).await;
            assert!(result.is_err());
            assert_eq!(fence.is_isolated(), Ok(true));
            assert_eq!(
                witness
                    .observe_operation(reservation.signed())
                    .await
                    .unwrap(),
                astral_db::unified_rollback_witness::WitnessOperationObservation::Pending
            );
            let mut tx = pool.begin().await.unwrap();
            let marker = source.observe_in_transaction(&mut tx).await.unwrap();
            tx.rollback().await.unwrap();
            assert_eq!(
                marker.checkpoint,
                *reservation.signed().transition.previous()
            );
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?",
            )
            .bind(plan.batch_id().as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(count, 0);
            return;
        }
        let receipt = service.commit_witnessed_prepared_fenced_governance(
            &intent, trusted, &plan, &permit,
            astral_trustgraph::service::unified_bootstrap_authority::WitnessedFencedCommitOptions {
                source, witness, reservation, timeout: CAPTURE_DEADLINE,
            },
        ).await.unwrap();
        assert_eq!(
            receipt.fence().ledger().ledger().batch_id(),
            plan.batch_id()
        );
        assert_eq!(receipt.atomic().plan().batch_id(), plan.batch_id());
        assert_eq!(fence.is_isolated(), Ok(true));
        assert_eq!(
            witness
                .observe_operation(reservation.signed())
                .await
                .unwrap(),
            astral_db::unified_rollback_witness::WitnessOperationObservation::Pending
        );
        let root = SigningKey::from_bytes(&[74; 32]);
        let completion = root
            .sign(
                &astral_db::unified_rollback_witness::completion_signature_message(
                    &reservation.signed().transition,
                ),
            )
            .to_bytes();
        witness
            .finalize(reservation.signed(), &completion)
            .await
            .unwrap();
        assert_eq!(
            witness
                .observe_operation(reservation.signed())
                .await
                .unwrap(),
            astral_db::unified_rollback_witness::WitnessOperationObservation::Current
        );
        assert_eq!(fence.is_isolated(), Ok(true));
        // A later normal rotation retains the historical key only for its
        // witnessed epoch. Reconciliation uses it even when the running
        // service's configured signer is the new key.
        use astral_db::unified_governance_keys::{
            GovernanceKeyRecord, GovernanceKeySet, GovernanceKeyStatus,
        };
        use astral_types::unified_authorization::{RollbackTransition, SignedRollbackTransition};
        let old = GovernanceKeyRecord::new(
            SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
            GovernanceKeyStatus::Retired {
                first: NonZeroU64::MIN,
                last: NonZeroU64::new(2).unwrap(),
            },
        )
        .unwrap();
        let new = GovernanceKeyRecord::new(
            SigningKey::from_bytes(&[79; 32]).verifying_key().to_bytes(),
            GovernanceKeyStatus::Active {
                first: NonZeroU64::new(3).unwrap(),
            },
        )
        .unwrap();
        let rotated = GovernanceKeySet::prepare(authority().fingerprint(), [old, new]).unwrap();
        let transition = RollbackTransition::prepare(
            authority().fingerprint(),
            id(),
            *reservation.signed().transition.next(),
            [80; 32],
            *rotated.commitment(),
        )
        .unwrap();
        let signed = SignedRollbackTransition {
            signature: root.sign(&transition.signature_message()).to_bytes(),
            transition,
        };
        witness.reserve(&signed, &rotated).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        source.stage_transition(&mut tx, &signed).await.unwrap();
        tx.commit().await.unwrap();
        witness
            .finalize(
                &signed,
                &root
                    .sign(
                        &astral_db::unified_rollback_witness::completion_signature_message(
                            &signed.transition,
                        ),
                    )
                    .to_bytes(),
            )
            .await
            .unwrap();
        let recovered = witness.recover_operation(plan.batch_id()).await.unwrap();
        let keys = witness.observe_current_keyset().await.unwrap();
        let mut retry_context = gateway_context.clone();
        retry_context.path_and_query = UNIFIED_GOVERNANCE_RECONCILE_PATH.into();
        retry_context.issued_at_ms =
            sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                .fetch_one(pool)
                .await
                .unwrap()
                * 1_000;
        let headers = encode_unified_gateway_headers(&[42; 32], &retry_context).unwrap();
        let observed = ObservedGatewayRequest {
            audience: "trustgraph",
            method: "POST",
            path_and_query: UNIFIED_GOVERNANCE_RECONCILE_PATH,
            body,
            operation_id: Some(plan.batch_id()),
        };
        let rotated_service = rotated_service.as_ref().unwrap();
        let retry = rotated_service
            .bind_governance_reconcile(&headers, &observed)
            .await
            .unwrap();
        let historical = rotated_service
            .reconcile_witnessed_fenced_governance(&retry, &plan, &recovered, &keys)
            .await
            .unwrap();
        assert_eq!(historical.atomic().plan().batch_id(), plan.batch_id());
        assert_eq!(fence.is_isolated(), Ok(true));
        return;
    }
    mark("begin");
    let mut tx = pool.begin().await.unwrap();
    {
        mark("session_lock");
        let mut session = lock_access_session_candidate(
            &mut tx,
            &authority(),
            trusted.request().gateway(),
            trusted.request().gateway().context().issued_at_ms / 1_000,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        mark("actor_lock");
        let mut actor = session
            .lock_actor_policy_scope(&authority(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        mark("scope_lock");
        let mut scope = actor
            .lock_governance_scope(&authority(), trusted.request(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        mark("savepoint");
        sqlx::raw_sql("SAVEPOINT atomic_fenced")
            .execute(&mut **scope.transaction())
            .await
            .unwrap();
        if !with_witness {
            mark("stage_first");
            let atomic = service
                .stage_fenced_governance_with_permit(&mut scope, trusted, &plan, &permit)
                .await
                .unwrap();
            assert_eq!(atomic.atomic_plan().batch_id(), plan.batch_id());
            mark("recheck_first");
            service
                .recheck_fenced_governance_before_commit(&mut scope, &atomic, trusted, &plan)
                .await
                .unwrap();
            drop(atomic);
            mark("rollback_savepoint");
            sqlx::raw_sql("ROLLBACK TO SAVEPOINT atomic_fenced")
                .execute(&mut **scope.transaction())
                .await
                .unwrap();
        }
        if let Some((source, reservation, _)) = &witnessed {
            let wrong_root = SigningKey::from_bytes(&[75; 32]);
            let wrong_source = astral_db::unified_rollback_source::RollbackSourceWriter::new(
                authority(),
                wrong_root.verifying_key().to_bytes(),
                CAPTURE_DEADLINE,
            )
            .unwrap();
            assert!(service
                .stage_witnessed_fenced_governance_with_permit(
                    &mut scope,
                    trusted,
                    &plan,
                    &permit,
                    &wrong_source,
                    reservation,
                )
                .await
                .is_err());
            let staged = service
                .stage_witnessed_fenced_governance_with_permit(
                    &mut scope,
                    trusted,
                    &plan,
                    &permit,
                    source,
                    reservation,
                )
                .await
                .unwrap();
            assert_eq!(staged.atomic_plan().batch_id(), plan.batch_id());
            let marker = source
                .observe_in_transaction(scope.transaction())
                .await
                .unwrap();
            assert_eq!(marker.checkpoint, *reservation.signed().transition.next());
            service
                .recheck_fenced_governance_before_commit(&mut scope, &staged, trusted, &plan)
                .await
                .unwrap();
            drop(staged);
            sqlx::raw_sql("ROLLBACK TO SAVEPOINT atomic_fenced")
                .execute(&mut **scope.transaction())
                .await
                .unwrap();
            let marker = source
                .observe_in_transaction(scope.transaction())
                .await
                .unwrap();
            assert_eq!(
                marker.checkpoint,
                *reservation.signed().transition.previous()
            );
        }
        mark("stage_second");
        let staged = service
            .stage_fenced_governance_with_permit(&mut scope, trusted, &plan, &permit)
            .await
            .unwrap();
        assert!(matches!(
            fence.drain_evidence_for_permit(&permit, &plan),
            Err(LocalFenceError::Blocked)
        ));
        mark("recheck_second");
        service
            .recheck_fenced_governance_before_commit(&mut scope, &staged, trusted, &plan)
            .await
            .unwrap();
        drop(staged);
    }
    mark("rollback");
    tx.rollback().await.unwrap();
    if let Some((_, reservation, witness)) = &witnessed {
        assert_eq!(
            witness
                .observe_operation(reservation.signed())
                .await
                .unwrap(),
            astral_db::unified_rollback_witness::WitnessOperationObservation::Pending
        );
        return;
    }
    mark("intent");
    assert!(fence.drain_evidence_for_permit(&permit, &plan).is_ok());
    let intent = service.prepare_fenced_commit(trusted, &plan).unwrap();
    if commit_atomic {
        let started = std::time::Instant::now();
        let result = service
            .commit_atomic_prepared_fenced_governance(
                &intent,
                trusted,
                &plan,
                &permit,
                CAPTURE_DEADLINE,
            )
            .await;
        if result.is_err() {
            // A failed response can follow COMMIT. Read the stable batch on a
            // new transaction before reporting the diagnostic; never replay.
            let mut recovery = pool.begin().await.unwrap();
            let observed =
                astral_db::unified_atomic_commit::observe_atomic_governance_in_transaction(
                    &mut recovery,
                    &authority(),
                    &service.governance_admission_verifier().unwrap(),
                    plan.batch_id(),
                    plan.batch_digest(),
                    64,
                    CAPTURE_DEADLINE,
                )
                .await;
            eprintln!(
                "atomic commit response={:?}, independent observation={:?}, elapsed={:?}",
                result.as_ref().err(),
                observed.as_ref().err(),
                started.elapsed()
            );
            recovery.rollback().await.unwrap();
        }
        let receipt = result.unwrap();
        assert_eq!(
            receipt.fence().ledger().ledger().batch_id(),
            plan.batch_id()
        );
        assert_eq!(receipt.atomic().plan().batch_id(), plan.batch_id());
        assert_eq!(receipt.atomic().plan().scopes().len(), 1);
        // An independently authenticated actor can reconcile the exact batch
        // without retrying COMMIT; it does not release the node fence.
        let mut retry_context = gateway_context.clone();
        retry_context.path_and_query = UNIFIED_GOVERNANCE_RECONCILE_PATH.into();
        retry_context.issued_at_ms =
            sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                .fetch_one(pool)
                .await
                .unwrap()
                * 1_000;
        let retry_headers = encode_unified_gateway_headers(&[42; 32], &retry_context).unwrap();
        let retry_observed = ObservedGatewayRequest {
            audience: "trustgraph",
            method: "POST",
            path_and_query: UNIFIED_GOVERNANCE_RECONCILE_PATH,
            body,
            operation_id: Some(plan.batch_id()),
        };
        let retry_trusted = service
            .bind_governance_reconcile(&retry_headers, &retry_observed)
            .await
            .unwrap()
            .with_fixture_submission(trusted)
            .unwrap();
        let recovered = service
            .reconcile_atomic_fenced_governance(&retry_trusted, &plan)
            .await
            .unwrap();
        assert_eq!(recovered.atomic().plan(), receipt.atomic().plan());
    } else {
        mark("atomic_commit");
        let receipt = service
            .commit_atomic_prepared_fenced_governance(
                &intent,
                trusted,
                &plan,
                &permit,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap_or_else(|error| {
                super::governance_phase_failed(
                    "atomic fenced COMMIT",
                    trusted.request().gateway().context().issued_at_ms,
                    error,
                )
            });
        mark("verify_receipt");
        assert_eq!(
            receipt.fence().ledger().ledger().batch_id(),
            plan.batch_id()
        );
    }
    mark("verify_source");
    let stored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(plan.batch_id().as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(stored, 1);
    let state: Vec<u8> =
        sqlx::query_scalar("SELECT barrier_state FROM unified_auth_gf_barrier WHERE batch_id=?")
            .bind(plan.batch_id().as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(state, b"PUBLISHED");

    mark("verify_audit_outbox");
    let operations: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_operation WHERE batch_id=?",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(operations > 0);
    let audited: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_operation o \
         JOIN unified_auth_governance_audit a ON a.operation_id=o.operation_id WHERE o.batch_id=?",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let mutation_notices: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_operation o \
         JOIN unified_auth_mutation_outbox m ON m.operation_id=o.operation_id WHERE o.batch_id=?",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(audited, operations);
    assert_eq!(mutation_notices, operations);

    mark("verify_versions");
    let committed_versions: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_atomic_scope_commit \
         WHERE batch_id=?",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(committed_versions, 1);
    let current_version_matches: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_atomic_scope_commit c \
         JOIN unified_auth_atomic_scope_head h USING (tenant_id,event_kind,aggregate_id) \
         WHERE c.batch_id=? AND c.source_generation=h.source_generation \
         AND c.artifact_hash=h.artifact_hash AND c.commitment_hash=h.commitment_hash",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(current_version_matches, committed_versions);

    let published_notices: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_gf_outbox \
         WHERE batch_id=? AND transition_generation=3 AND notice_kind='PUBLISHED' \
         AND delivery_state='PENDING'",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(published_notices, 1);
    let wire:Vec<u8>=sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=3")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let deltas = astral_mq::unified_governance_fence::UnifiedGovernanceFenceNotice::decode(&wire)
        .unwrap()
        .into_rule_deltas();
    assert_eq!(deltas.len(), 1);
    let patch = &deltas[0].patch;
    assert_eq!(patch.revision, 2);
    assert_eq!(patch.removed, ["rule-0"]);
    assert_eq!(patch.upserts.len(), 1);
    assert_eq!(patch.upserts[0].rule_id, "read");
    assert_eq!(
        patch.upserts[0].effect,
        astral_types::unified_authorization::RuleEffect::Deny
    );

    mark("history_anchor");
    let history_anchor = anchors
        .iter()
        .find(|anchor| {
            anchor.scope().kind
                == astral_types::unified_authorization::PublicationScopeKind::SharedRuleSet
        })
        .expect("the fixture has the shared-rule-set genesis anchor");
    let mut history_tx = pool.begin().await.unwrap();
    mark("history");
    let history = astral_db::unified_atomic_commit::verify_atomic_scope_current_in_transaction(
        &mut history_tx,
        &authority(),
        &service.governance_admission_verifier().unwrap(),
        history_anchor,
        8,
        64,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(history.batch_id(), Some(plan.batch_id()));
    assert_eq!(history.scope(), history_anchor.scope());
    mark("metadata");
    let metadata = astral_db::unified_atomic_commit::verify_atomic_scope_metadata_in_transaction(
        &mut history_tx,
        &authority(),
        &service.governance_admission_verifier().unwrap(),
        history_anchor,
        8,
        64,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(metadata.artifact_hash(), history.artifact_hash());
    assert_eq!(metadata.commitment_hash(), &patch.commitment);
    assert_eq!(metadata.publication_revision(), patch.revision);
    assert_eq!(metadata.generation(), patch.generation);
    assert_eq!(metadata.scope().tenant_id, patch.tenant);
    assert_eq!(metadata.scope().aggregate_id, patch.rule_set);
    assert!(metadata.into_rule_content().is_none());
    assert!(history.into_rule_content().is_some());
    history_tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn signed_version_change_denies_immediately_without_a_worker() {
    let pool = isolated_pool().await;
    let f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "rule_set".into(),
        &["read", "version-publish", "confirm-change"],
        true,
    )
    .await;
    let (mut context, _) = database_clock::live_context(&pool, &f, 600).await;
    let now = context.issued_at_ms / 1_000;
    let captured = capture_card_candidates(
        &pool,
        f.identity,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let current = captured.rules.rule_sets[&f.rule_set]
        .current_version
        .as_ref()
        .unwrap();
    let mut budget = limits();
    budget.max_revisions = 8;
    budget.max_events = 8;
    budget.max_batches = 8;
    budget.max_batch_items = 16;
    let service = Arc::new(
        UnifiedBootstrapSelfAuthority::new(
            pool.clone(),
            UnifiedBootstrapAuthorityConfig {
                database: authority(),
                gateway_secret: vec![42; 32],
                signing_seed: [43; 32],
                route: UnifiedBootstrapSelfRoute::new(
                    "trustgraph".into(),
                    "/main/api/v1/test".into(),
                    "rule_set".into(),
                    "read".into(),
                )
                .unwrap(),
                registry_generation: registry.generation(),
                registry_hash: *registry.content_hash(),
                anchors: f.anchors.clone(),
                limits: budget,
                max_gateway_skew_ms: 60_000,
            },
        )
        .unwrap(),
    );
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: "/main/api/v1/test",
        body: b"",
        operation_id: None,
    };
    let engine = service.policy_engine().unwrap();
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let before = service.bind(&headers, &observed).unwrap();
    let request = before.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        engine.evaluate(&request, &before).await,
        UnifiedPolicyDecision::Allow { .. }
    ));

    let version = "v2";
    let content = r#"{"rules":[{"ruleId":"read","resource":"rule_set","action":"read","effect":"DENY","ownerScope":"all"},{"ruleId":"publish","resource":"rule_set","action":"version-publish","effect":"ALLOW","ownerScope":"all"},{"ruleId":"confirm","resource":"rule_set","action":"confirm-change","effect":"ALLOW","ownerScope":"all"}]}"#;
    let batch_id = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": f.identity.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": f.rule_set, "generation": 1, "currentVersion": "v1", "currentHash": hex::encode(&current.hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": f.rule_set,
                "version": version, "content": content,
                "confirmation": {"confirmationId": id(), "affectedScope": "tenant"}}
        }]
    })).unwrap();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    context.operation_id = Some(batch_id);
    context.body_digest = unified_gateway_body_digest(&body);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let governance_observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(batch_id),
    };
    let trusted = service
        .bind_governance(&headers, &governance_observed)
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    {
        let owner = authority();
        let mut session = lock_access_session_candidate(
            &mut tx,
            &owner,
            trusted.request().gateway(),
            now,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut actor = session
            .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let mut scope = actor
            .lock_governance_scope(&owner, trusted.request(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(
            scope
                .delegation_candidate(trusted.request(), CAPTURE_DEADLINE)
                .await
                .unwrap()
                .outcome(),
            DelegationCoverageCandidate::SelfConfirmation
        );
    }
    tx.rollback().await.unwrap();
    assert!(matches!(
        service.commit_governance(&trusted).await,
        Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Conflict)
    ));
    let rejected_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rejected_count, 0);

    // Existing governance rules keep their exact identity and scope; only the
    // read permission is tightened. Use a fresh batch and the full write path.
    let content = r#"{"rules":[{"ruleId":"read","resource":"rule_set","action":"read","effect":"DENY","ownerScope":"all"},{"ruleId":"rule-1","resource":"rule_set","action":"version-publish","effect":"ALLOW","ownerScope":"all"},{"ruleId":"rule-2","resource":"rule_set","action":"confirm-change","effect":"ALLOW","ownerScope":"all"}]}"#;
    let restrictive_batch = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": restrictive_batch, "targetTenantId": f.identity.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": f.rule_set, "generation": 1, "currentVersion": "v1", "currentHash": hex::encode(&current.hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": f.rule_set,
                "version": version, "content": content,
                "confirmation": {"confirmationId": id(), "affectedScope": "tenant"}}
        }]
    })).unwrap();
    // A near-expiry Gateway signature may reach the staged write, but it must
    // not start COMMIT after the transport window has elapsed.
    sqlx::raw_sql("CREATE TRIGGER unified_governance_test_delay BEFORE INSERT ON unified_auth_governance_batch FOR EACH ROW DO SLEEP(17)")
        .execute(&pool).await.unwrap();
    let mut delayed_context = context.clone();
    delayed_context.method = "POST".into();
    delayed_context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    delayed_context.operation_id = Some(restrictive_batch);
    delayed_context.body_digest = unified_gateway_body_digest(&body);
    delayed_context.issued_at_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        - 45_000;
    let delayed_headers = encode_unified_gateway_headers(&[42; 32], &delayed_context).unwrap();
    let delayed_observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(restrictive_batch),
    };
    let delayed = service
        .bind_governance(&delayed_headers, &delayed_observed)
        .unwrap();
    let task = tokio::spawn({
        let service = service.clone();
        async move { service.commit_governance(&delayed).await }
    });
    let wait_until = std::time::Instant::now() + Duration::from_secs(14);
    loop {
        let sleeping: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE STATE='User sleep'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if sleeping > 0 {
            break;
        }
        assert!(
            !task.is_finished() && std::time::Instant::now() < wait_until,
            "governance write did not reach the injected delay"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(matches!(task.await.unwrap(), Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Unknown)));
    let delayed_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(restrictive_batch.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(delayed_count, 0);
    sqlx::raw_sql("DROP TRIGGER unified_governance_test_delay")
        .execute(&pool)
        .await
        .unwrap();
    context.operation_id = Some(restrictive_batch);
    context.body_digest = unified_gateway_body_digest(&body);
    let current_time: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    context.issued_at_ms = current_time * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let governance_observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(restrictive_batch),
    };
    let trusted = service
        .bind_governance(&headers, &governance_observed)
        .unwrap();
    let receipt = service.commit_governance(&trusted).await.unwrap();
    let original = trusted;
    assert_eq!(receipt.ledger().batch_id(), restrictive_batch);

    // The same exact signed body can be reconciled by its actor on the
    // owner-only route; the receipt must bind the committed batch.
    context.method = "POST".into();
    context.path_and_query = UNIFIED_GOVERNANCE_RECONCILE_PATH.into();
    context.operation_id = Some(restrictive_batch);
    context.body_digest = unified_gateway_body_digest(&body);
    context.issued_at_ms = current_time * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let reconcile_observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_RECONCILE_PATH,
        body: &body,
        operation_id: Some(restrictive_batch),
    };
    let trusted = service
        .bind_governance_reconcile(&headers, &reconcile_observed)
        .await
        .unwrap()
        .with_fixture_submission(&original)
        .unwrap();
    let reconciled = service.reconcile_governance(&trusted).await.unwrap();
    assert_eq!(reconciled.ledger().batch_id(), restrictive_batch);
    assert_eq!(reconciled.ledger().operation_count(), 1);
    // A valid session token alone must not recover a batch when the actor's
    // current identity, card or tenant is disabled or the card has expired.
    for (disable, restore, subject) in [
        (
            "UPDATE memory_user SET user_state='DISABLED' WHERE user_id=?",
            "UPDATE memory_user SET user_state='ACTIVE' WHERE user_id=?",
            f.identity.user_id,
        ),
        (
            "UPDATE memory_identity_card SET identity_state='DISABLED' WHERE identity_card_id=?",
            "UPDATE memory_identity_card SET identity_state='ACTIVE' WHERE identity_card_id=?",
            f.identity.identity_card_id,
        ),
        (
            "UPDATE memory_user_card SET status='DISABLED' WHERE user_card_id=?",
            "UPDATE memory_user_card SET status='ACTIVE' WHERE user_card_id=?",
            f.identity.user_card_id,
        ),
        (
            "UPDATE memory_tenant SET tenant_state='DISABLED' WHERE tenant_id=?",
            "UPDATE memory_tenant SET tenant_state='ACTIVE' WHERE tenant_id=?",
            f.identity.tenant_id,
        ),
    ] {
        sqlx::query(disable)
            .bind(subject.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        let mut fresh_context = context.clone();
        fresh_context.issued_at_ms = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let fresh_headers = encode_unified_gateway_headers(&[42; 32], &fresh_context).unwrap();
        let fresh = service
            .bind_governance_reconcile(&fresh_headers, &reconcile_observed)
            .await
            .unwrap();
        assert!(matches!(service.reconcile_governance(&fresh).await,
            Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceReconcileError::Conflict)));
        sqlx::query(restore)
            .bind(subject.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE memory_user_card SET valid_from=NULL,valid_until=? WHERE user_card_id=?")
        .bind(current_time - 1)
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut fresh_context = context.clone();
    fresh_context.issued_at_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let fresh_headers = encode_unified_gateway_headers(&[42; 32], &fresh_context).unwrap();
    let fresh = service
        .bind_governance_reconcile(&fresh_headers, &reconcile_observed)
        .await
        .unwrap();
    assert!(matches!(service.reconcile_governance(&fresh).await,
        Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceReconcileError::Conflict)));
    sqlx::query("UPDATE memory_user_card SET valid_until=NULL WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    // While the owner-only observation is in flight, a conforming writer
    // cannot change its identity card before the guard releases its locks.
    let mut locked_tx = pool.begin().await.unwrap();
    let mut locked_session = astral_db::unified_session_candidate::lock_access_session_candidate(
        &mut locked_tx,
        &authority(),
        trusted.request().gateway(),
        context.issued_at_ms / 1_000,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let mut locked_actor = locked_session
        .lock_current_actor_identity(&authority(), CAPTURE_DEADLINE)
        .await
        .unwrap();
    let mut competing = pool.acquire().await.unwrap();
    sqlx::query("SET innodb_lock_wait_timeout=1")
        .execute(&mut *competing)
        .await
        .unwrap();
    let blocked = tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query("UPDATE memory_user_card SET status='DISABLED' WHERE user_card_id=?")
            .bind(f.identity.user_card_id.as_bytes().as_slice())
            .execute(&mut *competing),
    )
    .await
    .unwrap();
    let blocked = blocked.unwrap_err();
    let database_error = blocked.as_database_error().unwrap();
    assert_eq!(
        database_error
            .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
            .unwrap()
            .number(),
        1205
    );
    sqlx::query("SET SESSION innodb_lock_wait_timeout=DEFAULT")
        .execute(&mut *competing)
        .await
        .unwrap();
    drop(competing);
    locked_actor
        .recheck_time(&authority(), CAPTURE_DEADLINE)
        .await
        .unwrap();
    locked_tx.rollback().await.unwrap();

    // A card that expires while its rows are locked must not remain valid
    // merely because it was active when the session lock was acquired.
    let expiration: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)+12")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE memory_user_card SET valid_until=? WHERE user_card_id=?")
        .bind(expiration)
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut time_tx = pool.begin().await.unwrap();
    let mut time_session = astral_db::unified_session_candidate::lock_access_session_candidate(
        &mut time_tx,
        &authority(),
        trusted.request().gateway(),
        context.issued_at_ms / 1_000,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let mut time_actor = time_session
        .lock_current_actor_identity(&authority(), CAPTURE_DEADLINE)
        .await
        .unwrap();
    let (_, deadline) = time_actor
        .recheck_time_with_deadline(&authority(), CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(std::time::Instant::now() < deadline);
    tokio::time::sleep(Duration::from_secs(13)).await;
    assert!(std::time::Instant::now() >= deadline);
    assert!(time_actor
        .recheck_time(&authority(), CAPTURE_DEADLINE)
        .await
        .is_err());
    time_tx.rollback().await.unwrap();
    sqlx::query("UPDATE memory_user_card SET valid_until=NULL WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    context.method = "GET".into();
    context.path_and_query = "/main/api/v1/test".into();
    context.operation_id = None;
    context.body_digest = unified_gateway_body_digest(b"");
    let current_time: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    context.issued_at_ms = current_time * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let pending = service.bind(&headers, &observed).unwrap();
    let request = pending.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        engine.evaluate(&request, &pending).await,
        UnifiedPolicyDecision::Deny { .. }
    ));

    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_GOVERNANCE_RECONCILE_PATH.into();
    context.operation_id = Some(restrictive_batch);
    context.body_digest = unified_gateway_body_digest(&body);
    context.issued_at_ms = now * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let reconcile_observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_RECONCILE_PATH,
        body: &body,
        operation_id: Some(restrictive_batch),
    };
    let reconciled = service
        .bind_governance_reconcile(&headers, &reconcile_observed)
        .await
        .unwrap()
        .with_fixture_submission(&original)
        .unwrap();
    let published = service.reconcile_governance(&reconciled).await.unwrap();
    assert_eq!(published.ledger().batch_id(), restrictive_batch);
    let batch_digest = *reconciled.request().batch().digest();
    let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[99; 32])
        .verifying_key()
        .to_bytes();
    let wrong_verifier =
        astral_db::unified_governance_admission::UnifiedGovernanceAdmissionVerifier::new(
            authority(),
            wrong_key,
        )
        .unwrap();
    let mut publication_tx = pool.begin().await.unwrap();
    assert!(
        astral_db::unified_atomic_commit::observe_atomic_governance_in_transaction(
            &mut publication_tx,
            &authority(),
            &wrong_verifier,
            restrictive_batch,
            &batch_digest,
            8,
            CAPTURE_DEADLINE,
        )
        .await
        .is_err()
    );
    let verifier = service.governance_admission_verifier().unwrap();
    assert!(
        astral_db::unified_atomic_commit::observe_atomic_governance_in_transaction(
            &mut publication_tx,
            &authority(),
            &verifier,
            restrictive_batch,
            &batch_digest,
            8,
            CAPTURE_DEADLINE,
        )
        .await
        .is_ok()
    );
    sqlx::query("DELETE FROM unified_auth_atomic_scope_commit WHERE batch_id=?")
        .bind(restrictive_batch.as_bytes().as_slice())
        .execute(&mut *publication_tx)
        .await
        .unwrap();
    assert!(
        astral_db::unified_atomic_commit::observe_atomic_governance_in_transaction(
            &mut publication_tx,
            &authority(),
            &verifier,
            restrictive_batch,
            &batch_digest,
            8,
            CAPTURE_DEADLINE,
        )
        .await
        .is_err()
    );
    publication_tx.rollback().await.unwrap();
    context.method = "GET".into();
    context.path_and_query = "/main/api/v1/test".into();
    context.operation_id = None;
    context.body_digest = unified_gateway_body_digest(b"");
    context.issued_at_ms = now * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let after = service.bind(&headers, &observed).unwrap();
    let request = after.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        engine.evaluate(&request, &after).await,
        UnifiedPolicyDecision::Deny { .. }
    ));
    let maintained = UnifiedBootstrapSelfAuthority::new(
        pool.clone(),
        UnifiedBootstrapAuthorityConfig {
            database: authority(),
            gateway_secret: vec![42; 32],
            signing_seed: [43; 32],
            route: UnifiedBootstrapSelfRoute::new(
                "trustgraph".into(),
                "/main/api/v1/test".into(),
                "rule_set".into(),
                "version-publish".into(),
            )
            .unwrap(),
            registry_generation: registry.generation(),
            registry_hash: *registry.content_hash(),
            anchors: f.anchors.clone(),
            limits: budget,
            max_gateway_skew_ms: 60_000,
        },
    )
    .unwrap();
    let authorized = maintained.bind(&headers, &observed).unwrap();
    let request = authorized.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        maintained
            .policy_engine()
            .unwrap()
            .evaluate(&request, &authorized)
            .await,
        UnifiedPolicyDecision::Allow { .. }
    ));
}
