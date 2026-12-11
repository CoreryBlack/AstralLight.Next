//! Exercise a signed rule-set version change through the runtime publisher.

use std::sync::Arc;

use astral_common::unified_gateway::{
    encode_unified_gateway_headers, UNIFIED_GOVERNANCE_BATCH_PATH,
    UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
    UnifiedPublicationWorker,
};
use serde_json::json;

use super::*;

#[tokio::test]
#[ignore = "requires explicitly guarded isolated MySQL writer"]
async fn self_ruleset_governance_retains_owned_preflight_through_response() {
    exercise_self_ruleset_governance(false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded isolated MySQL writer with governance fence"]
async fn distributed_self_ruleset_preflight_preserves_strict_node_ack() {
    exercise_self_ruleset_governance(true).await;
}

async fn exercise_self_ruleset_governance(distributed: bool) {
    use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
    use tower::ServiceExt;

    let pool = isolated_pool().await;
    let fixture = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "rule_set".into(),
        &["read", "version-publish", "confirm-change"],
        true,
    )
    .await;
    let (mut context, _) = database_clock::live_context(&pool, &fixture, 600).await;
    let now = context.issued_at_ms / 1_000;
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
    let mut budget = limits();
    budget.max_revisions = 8;
    budget.max_events = 8;
    budget.max_batches = 8;
    budget.max_batch_items = 16;
    let fence = Arc::new(LocalRequestFence::new(128, 128).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let membership = if distributed {
        use astral_types::unified_authorization::{FenceMember, FenceMembership};
        use ed25519_dalek::SigningKey;
        let member = FenceMember::new(
            id(),
            SigningKey::from_bytes(&[51; 32]).verifying_key().to_bytes(),
        )
        .unwrap();
        let membership =
            FenceMembership::prepare(id(), authority().fingerprint(), NonZeroU64::MIN, [member])
                .unwrap();
        let incarnation = id();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,0,1)")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(authority().fingerprint().as_slice())
            .bind(membership.digest().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,1,1,'READY',?)")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
            .bind(member.verification_key().as_slice()).bind(incarnation.as_bytes().as_slice()).bind([53u8;32].as_slice())
            .execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        Some((membership, incarnation))
    } else {
        None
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
    let service = Arc::new(service);
    let version = "v2";
    let timestamp = "200";
    let content = r#"{"rules":[{"ruleId":"read","resource":"rule_set","action":"read","effect":"DENY","ownerScope":"all"},{"ruleId":"rule-1","resource":"rule_set","action":"version-publish","effect":"ALLOW","ownerScope":"all"},{"ruleId":"rule-2","resource":"rule_set","action":"confirm-change","effect":"ALLOW","ownerScope":"all"}]}"#;
    let hash =
        rule_set_version_digest(version.as_bytes(), content.as_bytes(), timestamp.as_bytes());
    let batch_id = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": fixture.identity.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": fixture.rule_set, "generation": 1, "currentVersion": "v1", "currentHash": hex::encode(&current.hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": fixture.rule_set,
                "version": version, "content": content, "timestamp": timestamp, "hash": hex::encode(hash),
                "confirmation": {"confirmationId": id(), "affectedScope": "tenant", "confirmedAt": now.to_string()}}
        }]
    })).unwrap();
    context.method = "POST".into();
    context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    context.operation_id = Some(batch_id);
    context.body_digest = unified_gateway_body_digest(&body);
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(batch_id),
    };
    let trusted = service.bind_governance(&headers, &observed).unwrap();
    let digest = *trusted.request().batch().digest();
    if let Some((membership, incarnation)) = membership {
        exercise_distributed_self_ruleset(
            &pool,
            &service,
            &trusted,
            &fence,
            membership,
            incarnation,
        )
        .await;
        return;
    }
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri(UNIFIED_GOVERNANCE_BATCH_PATH)
        .body(axum::body::Body::from(body))
        .unwrap();
    *request.headers_mut() = headers;
    request.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        "application/json".parse().unwrap(),
    );
    let response = service.governance_router().oneshot(request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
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
    let _ = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    assert_eq!(fence.operation_drained(batch_id, digest), Ok(true));
    assert_eq!(fence.operation_drained(concurrent, [92; 32]), Ok(true));
}

async fn exercise_distributed_self_ruleset(
    pool: &MySqlPool,
    service: &Arc<UnifiedBootstrapSelfAuthority>,
    trusted: &astral_trustgraph::service::unified_bootstrap_authority::TrustedUnifiedGovernanceRequest,
    fence: &Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    membership: astral_types::unified_authorization::FenceMembership,
    incarnation: AuthorizationId,
) {
    use astral_mq::{
        unified_governance_fence::UnifiedGovernanceFenceNotice,
        unified_session_fence::SessionFenceContext,
    };
    use astral_trustgraph::service::unified_governance_fence_node::{
        GovernanceFenceNode, GovernanceFenceNodeConfig,
    };
    use astral_types::unified_authorization::FencePlan;
    use ed25519_dalek::SigningKey;
    use policy_engine::unified_request_fence::{
        LocalFenceBegin, LocalFenceError, LocalGovernanceFencePlan,
    };

    let plan = FencePlan::prepare(trusted.request().batch(), membership.clone()).unwrap();
    let context = SessionFenceContext::new("local".into(), "self-ruleset-test".into()).unwrap();
    service
        .prepare_distributed_governance(trusted, &plan, &context)
        .await
        .unwrap();
    let local_plan = LocalGovernanceFencePlan::from_fence_plan(&plan).unwrap();
    let LocalFenceBegin::Opened(_lease) = fence
        .begin(
            local_plan.operation(),
            *local_plan.digest(),
            local_plan.scopes(),
        )
        .unwrap()
    else {
        panic!("expected fresh local fence")
    };
    let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database: authority(),
        membership: membership.clone(),
        node: membership.members()[0].node_id(),
        incarnation,
        generation: NonZeroU64::MIN,
        signing_seed: [51; 32],
        governance_key: SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
        fence: Arc::clone(fence),
    })
    .unwrap();
    let wire: Vec<u8> = sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
    let prepared = node
        .prepare_message(
            &wire,
            Some(&notice.message_id().to_string()),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
    let permit = fence.evaluation_permit_for_plan(&plan).unwrap();
    let mut tx = pool.begin().await.unwrap();
    {
        let mut session = lock_access_session_candidate(
            &mut tx,
            &authority(),
            trusted.request().gateway(),
            trusted.request().gateway().context().issued_at_ms / 1_000,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut actor = session
            .lock_actor_policy_scope(&authority(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        let mut scope = actor
            .lock_governance_scope(&authority(), trusted.request(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        let staged = service
            .stage_fenced_governance_with_permit(&mut scope, trusted, &plan, &permit)
            .await
            .unwrap();
        assert!(matches!(
            fence.drain_evidence_for_permit(&permit, &plan),
            Err(LocalFenceError::Blocked)
        ));
        service
            .recheck_fenced_governance_before_commit(&mut scope, &staged, trusted, &plan)
            .await
            .unwrap();
        drop(staged);
    }
    tx.rollback().await.unwrap();
    assert!(fence.drain_evidence_for_permit(&permit, &plan).is_ok());
    let intent = service.prepare_fenced_commit(trusted, &plan).unwrap();
    let receipt = service
        .commit_prepared_fenced_governance(&intent, trusted, &plan, &permit, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(receipt.ledger().ledger().batch_id(), plan.batch_id());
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
    assert_eq!(state, b"COMMITTED");
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn signed_version_change_is_pending_until_published_then_denies() {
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
    let timestamp = "200";
    let content = r#"{"rules":[{"ruleId":"read","resource":"rule_set","action":"read","effect":"DENY","ownerScope":"all"},{"ruleId":"publish","resource":"rule_set","action":"version-publish","effect":"ALLOW","ownerScope":"all"},{"ruleId":"confirm","resource":"rule_set","action":"confirm-change","effect":"ALLOW","ownerScope":"all"}]}"#;
    let hash =
        rule_set_version_digest(version.as_bytes(), content.as_bytes(), timestamp.as_bytes());
    let batch_id = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": f.identity.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": f.rule_set, "generation": 1, "currentVersion": "v1", "currentHash": hex::encode(&current.hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": f.rule_set,
                "version": version, "content": content, "timestamp": timestamp, "hash": hex::encode(hash),
                "confirmation": {"confirmationId": id(), "affectedScope": "tenant", "confirmedAt": now.to_string()}}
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
                .unwrap(),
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
    let hash =
        rule_set_version_digest(version.as_bytes(), content.as_bytes(), timestamp.as_bytes());
    let restrictive_batch = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": restrictive_batch, "targetTenantId": f.identity.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": f.rule_set, "generation": 1, "currentVersion": "v1", "currentHash": hex::encode(&current.hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": f.rule_set,
                "version": version, "content": content, "timestamp": timestamp, "hash": hex::encode(hash),
                "confirmation": {"confirmationId": id(), "affectedScope": "tenant", "confirmedAt": now.to_string()}}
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
        .unwrap();
    let reconciled = service.reconcile_governance(&trusted).await.unwrap();
    assert_eq!(reconciled.ledger().batch_id(), restrictive_batch);
    assert_eq!(reconciled.ledger().operation_count(), 1);
    let mut publication_context = context.clone();
    publication_context.path_and_query = UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH.into();
    let publication_headers =
        encode_unified_gateway_headers(&[42; 32], &publication_context).unwrap();
    let publication_observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH,
        body: &body,
        operation_id: Some(restrictive_batch),
    };
    let publication_trusted = service
        .bind_governance_publication_reconcile(&publication_headers, &publication_observed)
        .unwrap();
    assert!(service
        .reconcile_governance_publication(&publication_trusted)
        .await
        .is_err());

    // A valid session token alone must not recover a batch when the actor's
    // current identity, card or tenant is disabled or the card has expired.
    for (disable, restore, subject) in [
        ("UPDATE unified_auth_user SET user_state='DISABLED' WHERE user_id=?", "UPDATE unified_auth_user SET user_state='ACTIVE' WHERE user_id=?", f.identity.user_id),
        ("UPDATE unified_auth_identity_card SET identity_state='DISABLED' WHERE identity_card_id=?", "UPDATE unified_auth_identity_card SET identity_state='ACTIVE' WHERE identity_card_id=?", f.identity.identity_card_id),
        ("UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?", "UPDATE unified_auth_user_card SET card_state='ACTIVE' WHERE user_card_id=?", f.identity.user_card_id),
        ("UPDATE unified_auth_tenant SET tenant_state='DISABLED' WHERE tenant_id=?", "UPDATE unified_auth_tenant SET tenant_state='ACTIVE' WHERE tenant_id=?", f.identity.tenant_id),
    ] {
        sqlx::query(disable).bind(subject.as_bytes().as_slice()).execute(&pool).await.unwrap();
        let mut fresh_context = context.clone();
        fresh_context.issued_at_ms = i64::try_from(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap();
        let fresh_headers = encode_unified_gateway_headers(&[42; 32], &fresh_context).unwrap();
        let fresh = service.bind_governance_reconcile(&fresh_headers, &reconcile_observed).unwrap();
        assert!(matches!(service.reconcile_governance(&fresh).await,
            Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceReconcileError::Conflict)));
        sqlx::query(restore).bind(subject.as_bytes().as_slice()).execute(&pool).await.unwrap();
    }
    sqlx::query(
        "UPDATE unified_auth_user_card SET valid_from=NULL,valid_until=? WHERE user_card_id=?",
    )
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
        .unwrap();
    assert!(matches!(service.reconcile_governance(&fresh).await,
        Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceReconcileError::Conflict)));
    sqlx::query("UPDATE unified_auth_user_card SET valid_until=NULL WHERE user_card_id=?")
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
        sqlx::query("UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?")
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
    sqlx::query("UPDATE unified_auth_user_card SET valid_until=? WHERE user_card_id=?")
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
    sqlx::query("UPDATE unified_auth_user_card SET valid_until=NULL WHERE user_card_id=?")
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
        UnifiedPolicyDecision::Pending { .. }
    ));

    let worker = UnifiedPublicationWorker::start(service.clone());
    tokio::time::timeout(Duration::from_secs(55), async {
        loop {
            let generation: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_publication_head WHERE tenant_id=? AND event_kind='RULE_SET_VERSION_CHANGED' AND aggregate_id=?")
                .bind(f.identity.tenant_id.as_bytes().as_slice()).bind(f.rule_set.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
            if generation == 2 && worker.is_ready() { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }).await.unwrap();
    worker.shutdown(Duration::from_secs(35)).await.unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    publication_context.issued_at_ms = now * 1_000;
    let publication_headers =
        encode_unified_gateway_headers(&[42; 32], &publication_context).unwrap();
    let publication_trusted = service
        .bind_governance_publication_reconcile(&publication_headers, &publication_observed)
        .unwrap();
    let published = service
        .reconcile_governance_publication(&publication_trusted)
        .await
        .unwrap();
    assert_eq!(published.ledger().batch_id(), restrictive_batch);
    let event = publication_trusted.request().batch().changes()[0].event();
    let anchor = f
        .anchors
        .iter()
        .find(|anchor| {
            anchor.scope().aggregate_id == event.aggregate_id
                && anchor.scope().tenant_id == event.tenant_id
        })
        .unwrap();
    let read =
        astral_db::unified_publication::PublicationReadBudget::new(8, 8, 8, 16, CAPTURE_DEADLINE)
            .unwrap();
    let write_budget =
        astral_db::unified_publication::PublicationWriteBudget::new(read, 8, CAPTURE_DEADLINE)
            .unwrap();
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
        astral_db::unified_publication::reconcile_authorized_publication_event_in_transaction(
            &mut publication_tx,
            &authority(),
            anchor,
            event,
            &wrong_verifier,
            write_budget
        )
        .await
        .is_err()
    );
    let verifier = service.governance_admission_verifier().unwrap();
    assert!(
        astral_db::unified_publication::reconcile_authorized_publication_event_in_transaction(
            &mut publication_tx,
            &authority(),
            anchor,
            event,
            &verifier,
            write_budget
        )
        .await
        .is_ok()
    );
    sqlx::query("DELETE FROM unified_auth_publication_event WHERE message_id=?")
        .bind(event.message_id.as_bytes().as_slice())
        .execute(&mut *publication_tx)
        .await
        .unwrap();
    assert!(matches!(
        astral_db::unified_publication::reconcile_authorized_publication_event_in_transaction(
            &mut publication_tx,
            &authority(),
            anchor,
            event,
            &verifier,
            write_budget,
        )
        .await,
        Err(astral_db::unified_publication::PublicationWriteError::Unknown)
    ));
    publication_tx.rollback().await.unwrap();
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
