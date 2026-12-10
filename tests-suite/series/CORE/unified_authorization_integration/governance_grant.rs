//! Signed governance grants become effective only after worker publication.

use std::sync::Arc;

use astral_common::unified_gateway::{
    encode_unified_gateway_headers, unified_gateway_body_digest, ObservedGatewayRequest,
    UnifiedGatewayContext, UNIFIED_GOVERNANCE_BATCH_PATH,
};
use astral_db::{
    unified_publication::{
        bootstrap_unified_publication, inspect_unified_bootstrap_source,
        DynamicCardBootstrapMaterial, PublicationReadBudget, PublicationWriteBudget,
    },
    unified_snapshot::UnifiedSnapshotLimits,
};
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
    UnifiedPublicationWorker,
};
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::UnifiedPolicyDecision;
use serde_json::json;

use super::*;

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn signed_grant_is_published_and_allows_the_beneficiary() {
    exercise_grant(false, GrantMode::Base, false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn signed_grant_survives_lost_publication_commit_response() {
    exercise_grant(true, GrantMode::Base, false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn overlay_with_base_does_not_require_overlay_only_permission() {
    exercise_grant(false, GrantMode::OverlayWithBase, false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn overlay_without_base_requires_overlay_only_permission() {
    exercise_grant(false, GrantMode::OverlayOnly, false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn signed_dynamic_card_is_denied_then_published_without_a_deployment_pin() {
    exercise_grant(false, GrantMode::Base, true).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GrantMode {
    Base,
    OverlayWithBase,
    OverlayOnly,
}

async fn exercise_grant(lose_commit_response: bool, mode: GrantMode, dynamic_card: bool) {
    let pool = isolated_pool().await;
    let mut f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "binding".into(),
        &["create", "confirm"],
        true,
    )
    .await;
    let owner = authority();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (mut actor_context, _) = database_clock::live_context(&pool, &f, 600).await;
    let expiry = now + 900;
    let target = CandidateIdentity {
        user_id: f.confirmer,
        identity_card_id: id(),
        user_card_id: id(),
        tenant_id: f.identity.tenant_id,
    };
    let target_set = id();
    let base_set = (mode == GrantMode::OverlayWithBase).then(id);
    let target_family = id();
    let target_session = id();
    let target_token = id();
    let target_digest: [u8; 32] = Sha256::digest(Uuid::new_v4().as_bytes()).into();
    let version = b"v1";
    let stamp = b"100";
    let content = br#"{"rules":[{"ruleId":"target","resource":"binding","action":"create","effect":"ALLOW"}]}"#;
    let hash_input = canonical_rule_set_version_bytes(version, content, stamp);
    let hash = rule_set_version_digest(version, content, stamp);
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(target.identity_card_id.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(target.user_card_id.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    let credential = super::super::insert_credential(&mut tx, target.user_id).await;
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',?)")
        .bind(target_family.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).bind(expiry).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,1,1,'ACTIVE',?)")
        .bind(target_session.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).bind(target.identity_card_id.as_bytes().as_slice()).bind(target.user_card_id.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).bind(target_family.as_bytes().as_slice()).bind(credential.as_bytes().as_slice()).bind(expiry).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',?)")
        .bind(target_token.as_bytes().as_slice()).bind(target_session.as_bytes().as_slice()).bind(target_family.as_bytes().as_slice()).bind(target_digest.as_slice()).bind(expiry).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_rule_set (rule_set_id,owner_tenant_id,current_version,rule_set_state,generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(target_set.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).bind(version.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
        .bind(target_set.as_bytes().as_slice()).bind(version.as_slice()).bind(content.as_slice()).bind(stamp.as_slice()).bind(hash_input.as_slice()).bind(hash.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
        .bind(id().as_bytes().as_slice()).bind(target_set.as_bytes().as_slice()).bind(version.as_slice()).bind(f.identity.user_id.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(stamp.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_resource_action (resource_type,action_code) VALUES ('binding','create-overlay-only') ON DUPLICATE KEY UPDATE action_code=action_code")
        .execute(&mut *tx).await.unwrap();
    if let Some(base_set) = base_set {
        let base_binding = id();
        let empty = br#"{"rules":[]}"#;
        let base_input = canonical_rule_set_version_bytes(version, empty, stamp);
        let base_hash = rule_set_version_digest(version, empty, stamp);
        sqlx::query("INSERT INTO unified_auth_rule_set (rule_set_id,owner_tenant_id,current_version,rule_set_state,generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(base_set.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).bind(version.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
            .bind(base_set.as_bytes().as_slice()).bind(version.as_slice()).bind(empty.as_slice()).bind(stamp.as_slice()).bind(base_input.as_slice()).bind(base_hash.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
            .bind(id().as_bytes().as_slice()).bind(base_set.as_bytes().as_slice()).bind(version.as_slice()).bind(f.identity.user_id.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(stamp.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope) VALUES (?,?,?,'BASE','self','self')")
            .bind(base_binding.as_bytes().as_slice()).bind(target.user_card_id.as_bytes().as_slice()).bind(base_set.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_binding_confirmation (confirmation_id,binding_id,rule_set_id,observed_version,confirmer_user_id,scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?,?)")
            .bind(id().as_bytes().as_slice()).bind(base_binding.as_bytes().as_slice()).bind(base_set.as_bytes().as_slice()).bind(version.as_slice()).bind(f.identity.user_id.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(stamp.as_slice()).execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();

    let read_budget = PublicationReadBudget::new(8, 8, 8, 16, CAPTURE_DEADLINE).unwrap();
    let write_budget = PublicationWriteBudget::new(read_budget, 8, CAPTURE_DEADLINE).unwrap();
    let mut scopes = vec![
        PublicationScope {
            tenant_id: target.tenant_id,
            aggregate_id: target.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        },
        PublicationScope {
            tenant_id: target.tenant_id,
            aggregate_id: target_set,
            kind: PublicationScopeKind::SharedRuleSet,
        },
    ];
    if let Some(base_set) = base_set {
        scopes.push(PublicationScope {
            tenant_id: target.tenant_id,
            aggregate_id: base_set,
            kind: PublicationScopeKind::SharedRuleSet,
        });
    }
    let mut dynamic_anchor = None;
    for scope in scopes {
        let candidate = inspect_unified_bootstrap_source(&pool, &owner, scope, write_budget)
            .await
            .unwrap();
        let anchor = if dynamic_card && scope.kind == PublicationScopeKind::CardBindings {
            let material = DynamicCardBootstrapMaterial {
                database_fingerprint: owner.fingerprint(),
                operation_id: id(),
                tenant_id: target.tenant_id,
                user_card_id: target.user_card_id,
                beneficiary_user_id: target.user_id,
                actor: f.identity,
                actor_session_id: actor_context.session_id,
                scope_id: id(),
                request_digest: [51; 32],
                decisions_digest: [52; 32],
                issued_at: now,
                valid_until: now + 60,
            };
            assert_eq!(candidate.artifact_hash(), &material.initial_artifact_hash());
            let signer = SigningKey::from_bytes(&[43; 32]);
            let signature = signer
                .sign(&material.signature_message().unwrap())
                .to_bytes();
            material.anchor(signature).unwrap()
        } else {
            PublicationBootstrapAnchor::prepare(
                scope,
                id(),
                *candidate.artifact_hash(),
                [33; 32],
                b"isolated-only".to_vec(),
                now,
            )
            .unwrap()
        };
        bootstrap_unified_publication(&pool, &owner, &anchor, write_budget)
            .await
            .unwrap();
        if dynamic_card && scope.kind == PublicationScopeKind::CardBindings {
            dynamic_anchor = Some(anchor);
        } else {
            f.anchors.push(anchor);
        }
    }
    let captured = capture_card_candidates(
        &pool,
        f.identity,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let mut budget: UnifiedSnapshotLimits = limits();
    budget.max_scopes = 3;
    budget.max_revisions = 8;
    budget.max_events = 8;
    budget.max_batches = 8;
    budget.max_batch_items = 16;
    let service = Arc::new(
        UnifiedBootstrapSelfAuthority::new(
            pool.clone(),
            UnifiedBootstrapAuthorityConfig {
                database: owner.clone(),
                gateway_secret: vec![42; 32],
                signing_seed: [43; 32],
                route: UnifiedBootstrapSelfRoute::new(
                    "trustgraph".into(),
                    "/main/api/v1/test".into(),
                    "binding".into(),
                    "create".into(),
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
    let mut target_context = UnifiedGatewayContext {
        identity: target,
        session_id: target_session,
        session_generation: NonZeroU64::MIN,
        session_epoch: NonZeroU64::MIN,
        token_id: target_token,
        family_id: target_family,
        token_expires_at: expiry,
        token_digest: target_digest,
        audience: "trustgraph".into(),
        method: "GET".into(),
        path_and_query: "/main/api/v1/test".into(),
        body_digest: unified_gateway_body_digest(b""),
        operation_id: None,
        issued_at_ms: now * 1_000,
    };
    let read_observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: "/main/api/v1/test",
        body: b"",
        operation_id: None,
    };
    let engine = service.policy_engine().unwrap();
    let headers = encode_unified_gateway_headers(&[42; 32], &target_context).unwrap();
    let before = service.bind(&headers, &read_observed).unwrap();
    let policy = before.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        engine.evaluate(&policy, &before).await,
        UnifiedPolicyDecision::Deny { .. }
    ));

    let batch_id = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": target.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": target_set, "generation": 1, "currentVersion": "v1", "currentHash": hex::encode(hash)},
            "expectedBindingSet": {"userCardId": target.user_card_id, "generation": 1},
            "action": {"kind": "BIND_RULE_SET", "beneficiaryUserId": target.user_id,
                "binding": {"bindingId": id(), "userCardId": target.user_card_id, "ruleSetId": target_set,
                    "layer": if mode == GrantMode::Base { "BASE" } else { "OVERLAY" }, "validity": null, "ownerScope": "self", "tenantScope": "self"},
                "confirmation": {"confirmationId": id(), "observedVersion": "v1", "scope": "scope", "confirmedAt": now.to_string()}}
        }]
    })).unwrap();
    actor_context.method = "POST".into();
    actor_context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    actor_context.operation_id = Some(batch_id);
    actor_context.body_digest = unified_gateway_body_digest(&body);
    let headers = encode_unified_gateway_headers(&[42; 32], &actor_context).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(batch_id),
    };
    let trusted = service.bind_governance(&headers, &observed).unwrap();
    let result = service.commit_governance(&trusted).await;
    if mode == GrantMode::OverlayOnly {
        assert!(matches!(result, Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Denied(_))));
        let committed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?",
        )
        .bind(batch_id.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(committed, 0);
        return;
    }
    let receipt = result.unwrap();
    assert_eq!(receipt.ledger().batch_id(), batch_id);
    if lose_commit_response {
        use astral_db::{
            unified_publication::{
                commit_unified_publication, prepare_authorized_unified_publication,
                reconcile_unified_publication, reconcile_unified_publication_event,
                PublicationWriteError,
            },
            unified_publication_lease::{claim_publication_lease, PublicationLeaseRequest},
        };
        use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};
        let anchor = f
            .anchors
            .iter()
            .find(|anchor| anchor.scope().aggregate_id == target.user_card_id)
            .unwrap();
        let verifier = service.governance_admission_verifier().unwrap();
        let prepared =
            prepare_authorized_unified_publication(&pool, &owner, anchor, write_budget, &verifier)
                .await
                .unwrap();
        let request = PublicationLeaseRequest::new(
            anchor.scope(),
            owner.server_id(),
            owner.database_name().into(),
            b"isolated-fault-worker".to_vec(),
            id(),
            Duration::from_secs(60),
        )
        .unwrap();
        let grant = claim_publication_lease(&pool, &request, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let options = (*pool.connect_options()).clone();
        let upstream = format!("127.0.0.1:{}", options.get_port()).parse().unwrap();
        let (address, proxy) = super::super::commit_fault_proxy::start(upstream, false)
            .await
            .unwrap();
        let proxy_pool = MySqlPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(CAPTURE_DEADLINE)
            .connect_with(
                options
                    .host("127.0.0.1")
                    .port(address.port())
                    .ssl_mode(MySqlSslMode::Disabled),
            )
            .await
            .unwrap();
        let result =
            commit_unified_publication(&proxy_pool, &grant, &prepared, CAPTURE_DEADLINE).await;
        assert!(tokio::time::timeout(CAPTURE_DEADLINE, proxy)
            .await
            .unwrap()
            .unwrap()
            .unwrap());
        assert!(matches!(result, Err(PublicationWriteError::Unknown)));
        let reconciled = reconcile_unified_publication(&pool, &prepared, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(reconciled.boundary(), &prepared.plan().next);
        let event = trusted.request().batch().changes()[0].event().clone();
        drop(prepared);
        let after_restart =
            reconcile_unified_publication_event(&pool, &owner, anchor, &event, write_budget)
                .await
                .unwrap();
        assert_eq!(after_restart.boundary().source_generation.get(), 2);
    }
    let worker = UnifiedPublicationWorker::start(service.clone());
    tokio::time::timeout(Duration::from_secs(55), async {
        loop {
            let generation: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_publication_head WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?")
                .bind(target.tenant_id.as_bytes().as_slice()).bind(target.user_card_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
            if generation == 2 && worker.is_ready() { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }).await.unwrap();
    worker.shutdown(Duration::from_secs(35)).await.unwrap();
    let publication_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_publication_record WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND publication_revision=2")
        .bind(target.tenant_id.as_bytes().as_slice()).bind(target.user_card_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(publication_count, 1);
    let current: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    target_context.issued_at_ms = current * 1_000;
    let headers = encode_unified_gateway_headers(&[42; 32], &target_context).unwrap();
    let after = service.bind(&headers, &read_observed).unwrap();
    let policy = after.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        engine.evaluate(&policy, &after).await,
        UnifiedPolicyDecision::Allow { .. }
    ));
    if let Some(anchor) = dynamic_anchor {
        // The real locked transaction must also resolve the dynamic actor card.
        use astral_common::unified_gateway::{
            prepare_unified_authorization_request, verify_unified_gateway_headers,
            UnifiedTargetCandidate,
        };
        use policy_engine::{
            UnifiedMutationProbe, UnifiedMutationProbeDecision, UnifiedMutationRecheck,
            UnifiedMutationRecheckDecision,
        };
        let operation = id();
        target_context.method = "POST".into();
        target_context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
        target_context.operation_id = Some(operation);
        target_context.body_digest = unified_gateway_body_digest(b"{}");
        let current: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&pool)
            .await
            .unwrap();
        target_context.issued_at_ms = current * 1_000;
        let headers = encode_unified_gateway_headers(&[42; 32], &target_context).unwrap();
        let observed = ObservedGatewayRequest {
            audience: "trustgraph",
            method: "POST",
            path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
            body: b"{}",
            operation_id: Some(operation),
        };
        let gateway = verify_unified_gateway_headers(
            &[42; 32],
            &headers,
            &observed,
            current * 1_000,
            60_000,
            1024,
        )
        .unwrap();
        let bound = prepare_unified_authorization_request(
            &gateway,
            "binding",
            "create",
            UnifiedTargetCandidate::TypeOnly,
        )
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        {
            let mut session =
                lock_access_session_candidate(&mut tx, &owner, &gateway, current, CAPTURE_DEADLINE)
                    .await
                    .unwrap();
            let mut actor = session
                .lock_actor_policy_scope(&owner, CAPTURE_DEADLINE)
                .await
                .unwrap();
            let repository = service
                .transaction_policy_repository(&mut actor, &bound)
                .unwrap();
            let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
            let probe = UnifiedMutationProbe::new(&request).unwrap();
            let UnifiedMutationProbeDecision::Candidate(candidate) =
                engine.evaluate(&probe, &repository).await
            else {
                panic!("locked dynamic actor must produce a mutation candidate");
            };
            let recheck = UnifiedMutationRecheck::new(&request, &candidate).unwrap();
            assert_eq!(
                engine.evaluate(&recheck, &repository).await,
                UnifiedMutationRecheckDecision::Unchanged
            );
        }
        tx.rollback().await.unwrap();

        // A database attacker changing the signed admission must fail closed.
        let mut altered = anchor.evidence_reference().to_vec();
        *altered.last_mut().unwrap() ^= 1;
        sqlx::query("UPDATE unified_auth_publication_bootstrap SET evidence_reference=? WHERE bootstrap_id=?")
            .bind(altered).bind(anchor.bootstrap_id().as_bytes().as_slice()).execute(&pool).await.unwrap();
        target_context.method = "GET".into();
        target_context.path_and_query = "/main/api/v1/test".into();
        target_context.operation_id = None;
        target_context.body_digest = unified_gateway_body_digest(b"");
        let current: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&pool)
            .await
            .unwrap();
        target_context.issued_at_ms = current * 1_000;
        let headers = encode_unified_gateway_headers(&[42; 32], &target_context).unwrap();
        let after_tamper = service.bind(&headers, &read_observed).unwrap();
        let policy = after_tamper.policy_request(id(), CAPTURE_DEADLINE).unwrap();
        assert!(matches!(
            engine.evaluate(&policy, &after_tamper).await,
            UnifiedPolicyDecision::Pending { .. }
        ));
        sqlx::query("UPDATE unified_auth_publication_bootstrap SET evidence_reference=? WHERE bootstrap_id=?")
            .bind(anchor.evidence_reference()).bind(anchor.bootstrap_id().as_bytes().as_slice()).execute(&pool).await.unwrap();
    }
}
