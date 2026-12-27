//! Signed grants and their versions commit together.

use super::phase_probe::mark;
use std::{env, sync::Arc};

use astral_common::unified_gateway::{
    encode_unified_gateway_headers, unified_gateway_body_digest, ObservedGatewayRequest,
    UnifiedGatewayContext, UNIFIED_GOVERNANCE_BATCH_PATH,
};
use astral_db::{
    unified_publication::{
        bootstrap_unified_scope, inspect_uninitialized_scope, DynamicCardBootstrapMaterial,
        PublicationReadBudget, ScopeBootstrapBudget,
    },
    unified_snapshot::UnifiedSnapshotLimits,
};
use astral_trustgraph::service::unified_bootstrap_authority::{
    FenceDeliveryLease, FenceNoticeContext, UnifiedBootstrapAuthorityConfig,
    UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
};
use astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNodeConfig;
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::UnifiedPolicyDecision;
use serde_json::json;
use sqlx::Row;

use super::*;

#[test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
fn signed_grant_is_published_and_allows_the_beneficiary() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::Off,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
fn signed_grant_recovers_version_from_operation_id() {
    run_grant(
        true,
        GrantMode::Base,
        false,
        LocalFenceMode::Off,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
fn overlay_with_base_does_not_require_overlay_only_permission() {
    run_grant(
        false,
        GrantMode::OverlayWithBase,
        false,
        LocalFenceMode::Off,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
fn overlay_without_base_requires_overlay_only_permission() {
    run_grant(
        false,
        GrantMode::OverlayOnly,
        false,
        LocalFenceMode::Off,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
fn governance_denial_holds_fence_until_response_is_consumed() {
    run_grant(
        false,
        GrantMode::OverlayOnly,
        false,
        LocalFenceMode::Normal,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
fn signed_dynamic_card_is_denied_then_published_without_a_deployment_pin() {
    run_grant(
        false,
        GrantMode::Base,
        true,
        LocalFenceMode::Off,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
fn local_fence_waits_for_affected_reader_without_blocking_other_cards() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::Normal,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded isolated MySQL writer"]
fn governance_preflight_remains_registered_while_commit_reply_is_delayed() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::DelayedCommit,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded isolated MySQL writer"]
fn governance_lost_commit_reply_isolates_before_releasing_preflight() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::LostCommit,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded isolated MySQL writer"]
fn governance_cancelled_commit_isolates_before_releasing_preflight() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::CancelledCommit,
        false,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded isolated MySQL writer with governance fence"]
fn distributed_commit_lost_reply_isolates_if_reconcile_is_unavailable() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::DistributedLostCommit,
        true,
        true,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded isolated MySQL writer with governance fence"]
fn distributed_commit_cancel_isolates_before_preflight_release() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::DistributedCancelledCommit,
        true,
        true,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded empty run-owned MySQL schema for distributed governance"]
fn signed_prepare_stages_complete_membership_and_outbox_atomically() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::Off,
        true,
        false,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded empty run-owned MySQL schema for distributed governance"]
fn fenced_source_write_and_barrier_transition_commit_atomically() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::Off,
        true,
        true,
        false,
    );
}

#[test]
#[ignore = "requires explicitly guarded empty run-owned MySQL schema for distributed governance"]
fn published_fence_recovers_after_restart_without_the_request_body() {
    run_grant(
        false,
        GrantMode::Base,
        false,
        LocalFenceMode::Off,
        true,
        true,
        true,
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GrantMode {
    Base,
    OverlayWithBase,
    OverlayOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalFenceMode {
    Off,
    Normal,
    DelayedCommit,
    LostCommit,
    CancelledCommit,
    DistributedLostCommit,
    DistributedCancelledCommit,
}

struct DistributedCommitFault {
    mode: LocalFenceMode,
    config: UnifiedBootstrapAuthorityConfig,
}

// This fixture's nested async state is larger than the default test-thread
// stack on Linux. Keep the larger stack local to these tests rather than
// requiring RUST_MIN_STACK for every test or changing any assertion.
fn run_grant(
    lose_commit_response: bool,
    mode: GrantMode,
    dynamic_card: bool,
    local_mode: LocalFenceMode,
    distributed_prepare: bool,
    distributed_commit: bool,
    recover_publication: bool,
) {
    let result = std::thread::Builder::new()
        .name("unified-governance-grant".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("grant test runtime")
                .block_on(exercise_grant(
                    lose_commit_response,
                    mode,
                    dynamic_card,
                    local_mode,
                    distributed_prepare,
                    distributed_commit,
                    recover_publication,
                ));
        })
        .expect("grant test thread")
        .join();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

async fn exercise_grant(
    lose_commit_response: bool,
    mode: GrantMode,
    dynamic_card: bool,
    local_mode: LocalFenceMode,
    distributed_prepare: bool,
    distributed_commit: bool,
    recover_publication: bool,
) {
    let local_fencing = local_mode != LocalFenceMode::Off;
    let _probe = if distributed_commit && !recover_publication && !local_fencing {
        super::phase_probe::start("grant")
    } else {
        None
    };
    let pool = isolated_pool().await;
    mark("schema");
    if distributed_prepare {
        let count: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.tables WHERE table_schema=DATABASE()").fetch_one(&pool).await.unwrap();
        assert_eq!(
            count, 0,
            "distributed grant fixture requires its own empty schema"
        );
        sqlx::raw_sql(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../astral-db/fresh-schema/unified_authorization.sql"
        )))
        .execute(&pool)
        .await
        .unwrap();
    }
    mark("fixture");
    let mut f = fixture_with_rules(
        &pool,
        false,
        "ALLOW",
        "binding".into(),
        &["create", "confirm"],
        true,
    )
    .await;
    mark("actor_clock");
    let owner = authority();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (mut actor_context, _) = database_clock::live_context(&pool, &f, 600).await;
    mark("target_data");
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
    sqlx::query("INSERT INTO memory_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(target.identity_card_id.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(target.user_card_id.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    let credential = super::super::insert_credential(&mut tx, target.user_id).await;
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',?)")
        .bind(target_family.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).bind(expiry).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,1,1,'ACTIVE',?)")
        .bind(target_session.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).bind(target.identity_card_id.as_bytes().as_slice()).bind(target.user_card_id.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).bind(target_family.as_bytes().as_slice()).bind(credential.as_bytes().as_slice()).bind(expiry).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',?)")
        .bind(target_token.as_bytes().as_slice()).bind(target_session.as_bytes().as_slice()).bind(target_family.as_bytes().as_slice()).bind(target_digest.as_slice()).bind(expiry).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(target_set.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).bind(version.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
        .bind(target_set.as_bytes().as_slice()).bind(version.as_slice()).bind(content.as_slice()).bind(stamp.as_slice()).bind(hash_input.as_slice()).bind(hash.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
        .bind(id().as_bytes().as_slice()).bind(target_set.as_bytes().as_slice()).bind(version.as_slice()).bind(f.identity.user_id.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(stamp.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_resource_action (resource_type,action_code) VALUES ('binding','create-overlay-only') ON DUPLICATE KEY UPDATE action_code=action_code")
        .execute(&mut *tx).await.unwrap();
    if let Some(base_set) = base_set {
        let base_binding = id();
        let empty = br#"{"rules":[]}"#;
        let base_input = canonical_rule_set_version_bytes(version, empty, stamp);
        let base_hash = rule_set_version_digest(version, empty, stamp);
        sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(base_set.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).bind(version.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO memory_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
            .bind(base_set.as_bytes().as_slice()).bind(version.as_slice()).bind(empty.as_slice()).bind(stamp.as_slice()).bind(base_input.as_slice()).bind(base_hash.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO memory_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
            .bind(id().as_bytes().as_slice()).bind(base_set.as_bytes().as_slice()).bind(version.as_slice()).bind(f.identity.user_id.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(stamp.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO memory_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope) VALUES (?,?,?,'BASE','SELF','SELF')")
            .bind(base_binding.as_bytes().as_slice()).bind(target.user_card_id.as_bytes().as_slice()).bind(base_set.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO memory_binding_confirmation (confirmation_id,binding_id,rule_set_id,version_bytes,confirmer_user_id,scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?,?)")
            .bind(id().as_bytes().as_slice()).bind(base_binding.as_bytes().as_slice()).bind(base_set.as_bytes().as_slice()).bind(version.as_slice()).bind(f.identity.user_id.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(stamp.as_slice()).execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();

    mark("bootstrap");
    let read_budget = PublicationReadBudget::new(8, 8, 8, 16, CAPTURE_DEADLINE).unwrap();
    let bootstrap_budget = ScopeBootstrapBudget::new(read_budget, 8, CAPTURE_DEADLINE).unwrap();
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
        let candidate = inspect_uninitialized_scope(&pool, &owner, scope, bootstrap_budget)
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
        bootstrap_unified_scope(&pool, &owner, &anchor, bootstrap_budget)
            .await
            .unwrap();
        if dynamic_card && scope.kind == PublicationScopeKind::CardBindings {
            dynamic_anchor = Some(anchor);
        } else {
            f.anchors.push(anchor);
        }
    }
    mark("candidates");
    let captured = capture_card_candidates(
        &pool,
        f.identity,
        now,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    mark("service");
    let registry = captured.registry.as_ref().unwrap();
    let mut budget: UnifiedSnapshotLimits = limits();
    budget.max_scopes = 3;
    budget.max_revisions = 8;
    budget.max_events = 8;
    budget.max_batches = 8;
    budget.max_batch_items = 16;
    let fence = if local_fencing || distributed_prepare {
        let fence = Arc::new(
            policy_engine::unified_request_fence::LocalRequestFence::new(128, 128).unwrap(),
        );
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        Some(fence)
    } else {
        None
    };
    let service_authority = UnifiedBootstrapSelfAuthority::new(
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
    .unwrap();
    mark("membership");
    let membership = if distributed_prepare {
        use astral_types::unified_authorization::{FenceMember, FenceMembership};
        let members = [
            FenceMember::new(
                id(),
                id(),
                SigningKey::from_bytes(&[51; 32]).verifying_key().to_bytes(),
            )
            .unwrap(),
            FenceMember::new(
                id(),
                id(),
                SigningKey::from_bytes(&[52; 32]).verifying_key().to_bytes(),
            )
            .unwrap(),
        ];
        let membership =
            FenceMembership::prepare(id(), owner.fingerprint(), NonZeroU64::MIN, members).unwrap();
        let mut seed = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,2,0,1)")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(owner.fingerprint().as_slice())
            .bind(membership.digest().as_slice()).execute(&mut *seed).await.unwrap();
        for (index, member) in membership.members().iter().enumerate() {
            let incarnation = (index == 0 || distributed_commit).then(id);
            let state = if incarnation.is_some() {
                "READY"
            } else {
                "ISOLATED"
            };
            let digest: Option<Vec<u8>> = incarnation.map(|_| vec![53; 32]);
            sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,?,?,1,?,?)")
                .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
                .bind(member.verification_key().as_slice()).bind(incarnation.map(|value| value.as_bytes().to_vec()))
                .bind(if incarnation.is_some() { 1_u64 } else { 0_u64 }).bind(state).bind(digest)
                .execute(&mut *seed).await.unwrap();
        }
        seed.commit().await.unwrap();
        Some(membership)
    } else {
        None
    };
    let service_authority = if let Some(membership) = &membership {
        service_authority
            .with_governance_fence_verifier(Arc::new(
                astral_db::unified_governance_fence::GovernanceFenceVerifier::new(
                    owner.fingerprint(),
                    membership.clone(),
                )
                .unwrap(),
            ))
            .unwrap()
    } else {
        service_authority
    };
    let service = Arc::new(match &fence {
        Some(fence) => service_authority.with_local_request_fence(Arc::clone(fence)),
        None => service_authority,
    });
    mark("read_bind");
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
    mark("baseline_evaluate");
    assert!(matches!(
        engine.evaluate(&policy, &before).await,
        UnifiedPolicyDecision::Deny { .. }
    ));

    // Install the fault only after the fixture's baseline DENY audit commits.
    mark("build_authority");
    let (service, mut commit_fault) = if matches!(
        local_mode,
        LocalFenceMode::DelayedCommit
            | LocalFenceMode::LostCommit
            | LocalFenceMode::CancelledCommit
    ) {
        use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};
        let options = (*pool.connect_options()).clone();
        let upstream = (std::net::Ipv4Addr::LOCALHOST, options.get_port()).into();
        let (address, observed, release, proxy) =
            super::super::commit_fault_proxy::start_holding_commit_response(upstream)
                .await
                .unwrap();
        let proxy_pool = MySqlPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(CAPTURE_DEADLINE)
            .connect_with(
                options
                    .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                    .port(address.port())
                    .ssl_mode(MySqlSslMode::Disabled),
            )
            .await
            .unwrap();
        let authority = UnifiedBootstrapSelfAuthority::new(
            proxy_pool.clone(),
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
        .unwrap()
        .with_local_request_fence(Arc::clone(fence.as_ref().unwrap()));
        (
            Arc::new(authority),
            Some((observed, release, proxy, proxy_pool)),
        )
    } else {
        (service, None)
    };

    mark("batch");
    let batch_id = id();
    let body = serde_json::to_vec(&json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": target.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": target_set, "generation": 1, "currentVersion": "v1", "currentHash": hex::encode(hash)},
            "expectedBindingSet": {"userCardId": target.user_card_id, "generation": 1},
            "action": {"kind": "BIND_RULE_SET", "beneficiaryUserId": target.user_id,
                "binding": {"bindingId": id(), "userCardId": target.user_card_id, "ruleSetId": target_set,
                    "layer": if mode == GrantMode::Base { "BASE" } else { "OVERLAY" }, "validity": null, "ownerScope": "self", "tenantScope": "self"},
                "confirmation": {"confirmationId": id(), "observedVersion": "v1", "scope": "scope"}}
        }]
    })).unwrap();
    mark("signing_clock");
    actor_context.issued_at_ms =
        sqlx::query_scalar::<_, i64>("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(&pool)
            .await
            .unwrap()
            * 1000;
    mark("digest");
    actor_context.method = "POST".into();
    actor_context.path_and_query = UNIFIED_GOVERNANCE_BATCH_PATH.into();
    actor_context.operation_id = Some(batch_id);
    actor_context.body_digest = unified_gateway_body_digest(&body);
    mark("sign");
    let headers = encode_unified_gateway_headers(&[42; 32], &actor_context).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
        body: &body,
        operation_id: Some(batch_id),
    };
    mark("bind");
    let trusted = service.bind_governance(&headers, &observed).unwrap();
    if mode == GrantMode::OverlayOnly && local_fencing {
        use tower::ServiceExt;
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(UNIFIED_GOVERNANCE_BATCH_PATH)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body.clone()))
            .unwrap();
        request.headers_mut().extend(headers.clone());
        let response = service
            .clone()
            .governance_router()
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
        let audit_id = response
            .headers()
            .get("x-authorization-audit-id")
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<AuthorizationId>()
            .unwrap();
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
                .bind(audit_id.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 1);
        let fence = fence.as_ref().unwrap();
        let operation = id();
        let scope = policy_engine::unified_request_fence::LocalFenceScope::Card {
            tenant: f.identity.tenant_id,
            card: f.identity.user_card_id,
        };
        fence.begin(operation, [89; 32], &[scope]).unwrap();
        assert_eq!(fence.operation_drained(operation, [89; 32]), Ok(false));
        let _ = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(fence.operation_drained(operation, [89; 32]), Ok(true));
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
    mark("missing_writer");
    if let Some(membership) = &membership {
        #[cfg(feature = "sdk-mapping-test-support")]
        {
            let guarded = UnifiedBootstrapSelfAuthority::new(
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
            .unwrap()
            .require_distributed_governance_for_test();
            let guarded_request = guarded.bind_governance(&headers, &observed).unwrap();
            assert!(matches!(
                guarded.commit_governance(&guarded_request).await,
                Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Unknown)
            ));
            use tower::ServiceExt;
            mark("http_guard");
            let mut http_request = axum::http::Request::builder()
                .method("POST")
                .uri(UNIFIED_GOVERNANCE_BATCH_PATH)
                .body(axum::body::Body::from(body.clone()))
                .unwrap();
            *http_request.headers_mut() = headers.clone();
            http_request.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            );
            let response = Arc::new(guarded)
                .governance_router()
                .oneshot(http_request)
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                response
                    .headers()
                    .get("x-operation-id")
                    .unwrap()
                    .to_str()
                    .unwrap(),
                batch_id.to_string()
            );
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?",
            )
            .bind(batch_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(count, 0);
        }
        mark("apply_services");
        let apply_service = if distributed_commit {
            let apply = UnifiedBootstrapSelfAuthority::new(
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
            .unwrap()
            .with_local_request_fence(Arc::clone(fence.as_ref().unwrap()))
            .with_governance_fence_verifier(Arc::new(
                astral_db::unified_governance_fence::GovernanceFenceVerifier::new(
                    owner.fingerprint(),
                    membership.clone(),
                )
                .unwrap(),
            ))
            .unwrap();
            // A genuinely different publication owner: another local fence
            // instance and another signing key, so the node-level owner match
            // rejects it on identity, not on request context alone.
            let foreign_fence = Arc::new(
                policy_engine::unified_request_fence::LocalRequestFence::new(8, 8).unwrap(),
            );
            let foreign = UnifiedBootstrapSelfAuthority::new(
                pool.clone(),
                UnifiedBootstrapAuthorityConfig {
                    database: owner.clone(),
                    gateway_secret: vec![42; 32],
                    signing_seed: [44; 32],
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
            .unwrap()
            .with_local_request_fence(foreign_fence)
            .with_governance_fence_verifier(Arc::new(
                astral_db::unified_governance_fence::GovernanceFenceVerifier::new(
                    owner.fingerprint(),
                    membership.clone(),
                )
                .unwrap(),
            ))
            .unwrap();
            Some((apply, foreign))
        } else {
            None
        };
        let fault = matches!(
            local_mode,
            LocalFenceMode::DistributedLostCommit | LocalFenceMode::DistributedCancelledCommit
        )
        .then(|| DistributedCommitFault {
            mode: local_mode,
            config: UnifiedBootstrapAuthorityConfig {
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
        });
        mark("plan");
        exercise_distributed_prepare(DistributedPrepareFixture {
            pool: &pool,
            owner: &owner,
            service: &service,
            trusted: &trusted,
            body: &body,
            membership,
            target_card: target.user_card_id,
            local_fence: fence.as_ref().unwrap(),
            distributed_commit,
            apply_service: apply_service.as_ref().map(|(apply, _)| apply),
            foreign_service: apply_service.as_ref().map(|(_, foreign)| foreign),
            recover_publication,
            fault,
        })
        .await;
        return;
    }
    let result = if let Some(fence) = &fence {
        use policy_engine::unified_request_fence::{
            LocalFenceError, LocalFenceOperation, LocalFenceScope,
        };
        let affected = LocalFenceScope::Card {
            tenant: target.tenant_id,
            card: target.user_card_id,
        };
        let existing = fence.observe(&[affected]).unwrap();
        let digest = *trusted.request().batch().digest();
        let release = async {
            tokio::time::timeout(Duration::from_secs(25), async {
                loop {
                    if fence.operation_status(batch_id, digest) == Ok(LocalFenceOperation::Active) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("local fence was not installed");
            assert_eq!(fence.recheck(&existing), Err(LocalFenceError::Blocked));
            assert!(fence
                .observe(&[LocalFenceScope::Card {
                    tenant: target.tenant_id,
                    card: f.identity.user_card_id
                }])
                .is_ok());
            let generation: u64 = sqlx::query_scalar(
                "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
            )
            .bind(target.user_card_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                generation, 1,
                "source changed before the affected request drained"
            );
            drop(existing);
        };
        use tower::ServiceExt;
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(UNIFIED_GOVERNANCE_BATCH_PATH)
            .body(axum::body::Body::from(body.clone()))
            .unwrap();
        *request.headers_mut() = headers.clone();
        request.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        if let Some((observed, commit_release, proxy, proxy_pool)) = commit_fault.take() {
            let router = service.clone().governance_router();
            let task = tokio::spawn(async move { router.oneshot(request).await.unwrap() });
            release.await;
            tokio::time::timeout(CAPTURE_DEADLINE, observed)
                .await
                .unwrap()
                .unwrap();
            let actor_scope = LocalFenceScope::Card {
                tenant: f.identity.tenant_id,
                card: f.identity.user_card_id,
            };
            let actor_operation = id();
            fence
                .begin(actor_operation, [91; 32], &[actor_scope])
                .unwrap();
            assert_eq!(
                fence.operation_drained(actor_operation, [91; 32]),
                Ok(false)
            );
            if local_mode == LocalFenceMode::CancelledCommit {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
                drop(commit_release);
            } else {
                if local_mode == LocalFenceMode::DelayedCommit {
                    commit_release.send(()).unwrap();
                } else {
                    drop(commit_release);
                }
                let response = tokio::time::timeout(CAPTURE_DEADLINE, task)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    response.status(),
                    axum::http::StatusCode::SERVICE_UNAVAILABLE
                );
                assert_eq!(response.headers()["x-operation-id"], batch_id.to_string());
            }
            let committed: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?",
            )
            .bind(batch_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(committed, 1);
            if local_mode != LocalFenceMode::DelayedCommit {
                assert_eq!(fence.is_isolated(), Ok(true));
                proxy_pool.close().await;
                proxy.abort();
                return;
            }
            assert_eq!(fence.is_isolated(), Ok(false));
            assert_eq!(fence.operation_drained(actor_operation, [91; 32]), Ok(true));
            fence
                .finish_after_external_reconciliation(actor_operation, [91; 32])
                .unwrap();
            let reconcile = bind_fenced_reconcile(&service, &trusted, &body).await;
            let receipt = service.reconcile_governance(&reconcile).await.unwrap();
            assert_eq!(receipt.ledger().batch_id(), batch_id);
            proxy_pool.close().await;
            proxy.abort();
            return;
        } else {
            let (response, ()) = tokio::join!(
                service.clone().governance_router().oneshot(request),
                release
            );
            let response = response.unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
            let actor_scope = LocalFenceScope::Card {
                tenant: f.identity.tenant_id,
                card: f.identity.user_card_id,
            };
            let actor_operation = id();
            fence
                .begin(actor_operation, [89; 32], &[actor_scope])
                .unwrap();
            assert_eq!(
                fence.operation_drained(actor_operation, [89; 32]),
                Ok(false)
            );
            // The already committed effect is recovered by operation id. Its
            // buffered response is no longer deliverable after the actor cut.
            assert!(axum::body::to_bytes(response.into_body(), 8192)
                .await
                .is_err());
            assert_eq!(fence.operation_drained(actor_operation, [89; 32]), Ok(true));
            fence
                .finish_after_external_reconciliation(actor_operation, [89; 32])
                .unwrap();
            let reconcile = bind_fenced_reconcile(&service, &trusted, &body).await;
            service.reconcile_governance(&reconcile).await
                .inspect(|receipt| assert_eq!(receipt.ledger().batch_id(), batch_id))
                .map_err(|_| astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Unknown)
        }
    } else {
        service.commit_governance(&trusted).await
    };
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
        let after_restart = service.reconcile_governance(&trusted).await.unwrap();
        assert_eq!(after_restart.ledger().batch_id(), batch_id);
    }
    let generation: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?")
                .bind(target.tenant_id.as_bytes().as_slice()).bind(target.user_card_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 2);
    if let Some(fence) = &fence {
        use policy_engine::unified_request_fence::LocalFenceOperation;
        let trusted = bind_fenced_reconcile(&service, &trusted, &body).await;
        service.reconcile_governance(&trusted).await.unwrap();
        // A ledger lookup alone carries no local drain or delivery proof.
        assert_eq!(
            fence.operation_status(batch_id, *trusted.request().batch().digest()),
            Ok(LocalFenceOperation::Active)
        );
        use astral_common::unified_gateway::UNIFIED_GOVERNANCE_RECONCILE_PATH;
        use policy_engine::unified_request_fence::LocalFenceScope;
        use tower::ServiceExt;
        for path in [UNIFIED_GOVERNANCE_RECONCILE_PATH] {
            actor_context.path_and_query = path.into();
            actor_context.issued_at_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
                .try_into()
                .unwrap();
            let headers = encode_unified_gateway_headers(&[42; 32], &actor_context).unwrap();
            let mut request = axum::http::Request::builder()
                .method("POST")
                .uri(path)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.clone()))
                .unwrap();
            *request.headers_mut() = headers;
            request.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                "application/json".parse().unwrap(),
            );
            let response = service
                .clone()
                .governance_router()
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK, "{path}");
            assert_eq!(
                fence.operation_status(batch_id, *trusted.request().batch().digest()),
                Ok(LocalFenceOperation::Completed)
            );
            let scopes = [
                LocalFenceScope::Card {
                    tenant: actor_context.identity.tenant_id,
                    card: actor_context.identity.user_card_id,
                },
                LocalFenceScope::Session {
                    session: actor_context.session_id,
                },
                LocalFenceScope::SessionFamily {
                    family: actor_context.family_id,
                },
                LocalFenceScope::PrincipalSessions {
                    user: actor_context.identity.user_id,
                },
            ];
            let operations: Vec<_> = scopes
                .into_iter()
                .map(|scope| {
                    let operation = id();
                    fence.begin(operation, [87; 32], &[scope]).unwrap();
                    assert_eq!(fence.operation_drained(operation, [87; 32]), Ok(false));
                    operation
                })
                .collect();
            assert!(axum::body::to_bytes(response.into_body(), 8192)
                .await
                .is_err());
            for operation in operations {
                assert_eq!(fence.operation_drained(operation, [87; 32]), Ok(true));
                fence
                    .finish_after_external_reconciliation(operation, [87; 32])
                    .unwrap();
            }
        }
        // Model a previously published operation that also fences its actor.
        // Reconciliation must close the exact operation and recapture the
        // actor before returning the historical receipt.
        let actor_scope = LocalFenceScope::Card {
            tenant: actor_context.identity.tenant_id,
            card: actor_context.identity.user_card_id,
        };
        let self_fence = Arc::new(
            policy_engine::unified_request_fence::LocalRequestFence::new(128, 128).unwrap(),
        );
        let checkpoint = self_fence.recovery_checkpoint().unwrap();
        self_fence
            .record_externally_reconciled(&checkpoint)
            .unwrap();
        let digest = *trusted.request().batch().digest();
        self_fence.begin(batch_id, digest, &[actor_scope]).unwrap();
        let self_service = Arc::new(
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
            .unwrap()
            .with_local_request_fence(Arc::clone(&self_fence)),
        );
        actor_context.path_and_query = UNIFIED_GOVERNANCE_RECONCILE_PATH.into();
        actor_context.issued_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .try_into()
            .unwrap();
        let headers = encode_unified_gateway_headers(&[42; 32], &actor_context).unwrap();
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(UNIFIED_GOVERNANCE_RECONCILE_PATH)
            .body(axum::body::Body::from(body.clone()))
            .unwrap();
        *request.headers_mut() = headers;
        request.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        let response = self_service
            .governance_router()
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            self_fence.operation_status(batch_id, digest),
            Ok(LocalFenceOperation::Completed)
        );
        let pending = id();
        self_fence.begin(pending, [88; 32], &[actor_scope]).unwrap();
        assert_eq!(self_fence.operation_drained(pending, [88; 32]), Ok(false));
        assert!(axum::body::to_bytes(response.into_body(), 8192)
            .await
            .is_err());
        assert_eq!(self_fence.operation_drained(pending, [88; 32]), Ok(true));
    }
    let publication_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_atomic_scope_commit WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND publication_revision=2")
        .bind(target.tenant_id.as_bytes().as_slice()).bind(target.user_card_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(publication_count, 1);
    if mode == GrantMode::Base && !dynamic_card && !lose_commit_response && !local_fencing {
        use astral_db::unified_content_mirror::{
            capture_content_snapshot_with_publications, ContentMirrorLimits,
            ContentPublicationBudget, FullContentCaptureError,
        };
        let content_limits =
            ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
        let publication_budget =
            ContentPublicationBudget::new(16, 128, 128, 32, 256, 1024 * 1024).unwrap();
        let verifier = service.governance_admission_verifier().unwrap();
        let checked = capture_content_snapshot_with_publications(
            &pool,
            &owner,
            content_limits,
            CAPTURE_DEADLINE,
            &f.anchors,
            &verifier,
            publication_budget,
        )
        .await
        .unwrap();
        assert_eq!(checked.checked_scopes(), f.anchors.len());
        let signature: Vec<u8> = sqlx::query_scalar(
            "SELECT admission_signature FROM unified_auth_governance_batch WHERE batch_id=?",
        )
        .bind(batch_id.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        let mut invalid = signature.clone();
        invalid[0] ^= 1;
        sqlx::query(
            "UPDATE unified_auth_governance_batch SET admission_signature=? WHERE batch_id=?",
        )
        .bind(&invalid)
        .bind(batch_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
        assert!(matches!(
            capture_content_snapshot_with_publications(
                &pool,
                &owner,
                content_limits,
                CAPTURE_DEADLINE,
                &f.anchors,
                &verifier,
                publication_budget
            )
            .await,
            Err(FullContentCaptureError::Unknown)
        ));
        sqlx::query(
            "UPDATE unified_auth_governance_batch SET admission_signature=? WHERE batch_id=?",
        )
        .bind(&signature)
        .bind(batch_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    }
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
        use astral_db::unified_content_mirror::{
            capture_content_snapshot_with_signed_dynamic_publications, ContentMirrorLimits,
            ContentPublicationBudget, FullContentCaptureError,
        };
        let content_limits =
            ContentMirrorLimits::new(100_000, 64 * 1024 * 1024, Duration::from_secs(60)).unwrap();
        let content_budget =
            ContentPublicationBudget::new(16, 128, 128, 32, 256, 1024 * 1024).unwrap();
        let governance = service.governance_admission_verifier().unwrap();
        let checked = capture_content_snapshot_with_signed_dynamic_publications(
            &pool,
            &owner,
            content_limits,
            CAPTURE_DEADLINE,
            &f.anchors,
            &governance,
            content_budget,
        )
        .await
        .unwrap();
        assert_eq!(checked.checked_scopes(), f.anchors.len() + 1);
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
        assert!(matches!(
            capture_content_snapshot_with_signed_dynamic_publications(
                &pool,
                &owner,
                content_limits,
                CAPTURE_DEADLINE,
                &f.anchors,
                &governance,
                content_budget
            )
            .await,
            Err(FullContentCaptureError::Unknown)
        ));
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

struct DistributedPrepareFixture<'a> {
    pool: &'a MySqlPool,
    owner: &'a astral_db::UnifiedDatabaseAuthority,
    service: &'a Arc<UnifiedBootstrapSelfAuthority>,
    trusted: &'a astral_trustgraph::service::unified_bootstrap_authority::TrustedUnifiedGovernanceRequest,
    body: &'a [u8],
    membership: &'a astral_types::unified_authorization::FenceMembership,
    target_card: AuthorizationId,
    local_fence: &'a Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    distributed_commit: bool,
    apply_service: Option<&'a UnifiedBootstrapSelfAuthority>,
    foreign_service: Option<&'a UnifiedBootstrapSelfAuthority>,
    recover_publication: bool,
    fault: Option<DistributedCommitFault>,
}

async fn exercise_distributed_prepare(fixture: DistributedPrepareFixture<'_>) {
    let DistributedPrepareFixture {
        pool,
        owner,
        service,
        trusted,
        body,
        membership,
        target_card,
        local_fence,
        distributed_commit,
        apply_service,
        foreign_service,
        recover_publication,
        fault,
    } = fixture;
    use astral_db::unified_session_candidate::lock_access_session_candidate;
    use astral_mq::{
        unified_governance_fence::{GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice},
        unified_session_fence::SessionFenceContext,
    };
    use astral_trustgraph::service::unified_bootstrap_authority::{
        FencePrepareReconcileError, FenceReadinessBudget, StartedGovernanceAdvance,
        UnifiedGovernanceCommitError,
    };
    use astral_types::unified_authorization::FencePlan;

    assert!(matches!(
        service.commit_governance(trusted).await,
        Err(UnifiedGovernanceCommitError::Unknown)
    ));
    let batch = trusted.request().batch();
    let plan = FencePlan::prepare(batch, membership.clone()).unwrap();
    let context = SessionFenceContext::new("test-region".into(), "prepare-test".into()).unwrap();
    let delivery_owner = id();
    let delivery_token = id();
    let transport = FakeGovernanceTransport {
        outcome: astral_mq::unified_governance_fence::GovernanceFencePublishOutcome::Unknown,
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut started_attempt = None;
    mark("prepare_guards");
    if distributed_commit {
        assert!(service
            .start_distributed_governance(
                trusted,
                &plan,
                &context,
                FenceDeliveryLease::new(delivery_owner, delivery_owner, Duration::from_secs(60)),
                CAPTURE_DEADLINE,
                &transport,
            )
            .await
            .is_err());
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_barrier WHERE batch_id=?")
                .bind(batch.batch_id().as_bytes().as_slice())
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(count, 0);
        assert_eq!(transport.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
    mark("prepare_reconcile_guard");
    let reconciliation_request = bind_fenced_reconcile(service, trusted, body).await;
    assert!(matches!(
        service
            .prepare_distributed_governance(&reconciliation_request, &plan, &context)
            .await,
        Err(UnifiedGovernanceCommitError::Conflict)
    ));
    for should_commit in [false, true] {
        if should_commit {
            let receipt = if distributed_commit {
                mark("prepare_and_advance");
                let result = service
                    .start_and_advance_distributed_governance(
                        trusted,
                        &plan,
                        &context,
                        FenceDeliveryLease::new(
                            delivery_owner,
                            delivery_token,
                            Duration::from_secs(60),
                        ),
                        FenceReadinessBudget::new(1, Duration::from_millis(25), CAPTURE_DEADLINE)
                            .unwrap(),
                        &transport,
                    )
                    .await
                    .unwrap();
                mark("verify_prepare");
                let started = match result {
                    StartedGovernanceAdvance::Pending {
                        prepare,
                        reason: UnifiedGovernanceCommitError::Unknown,
                    } => prepare,
                    _ => panic!("missing node acknowledgements must retain the prepare"),
                };
                let (receipt, dispatch) = started.into_parts();
                match dispatch {
                    astral_trustgraph::service::unified_bootstrap_authority::GovernancePrepareDispatch::Attempted { attempt, outcome } => {
                        assert_eq!(outcome.unwrap(), astral_trustgraph::service::unified_bootstrap_authority::FenceDeliveryState::InDoubt);
                        started_attempt = Some(attempt);
                    }
                    _ => panic!("fixture has sufficient budget for one dispatch"),
                }
                assert!(service
                    .recover_prepare_notice_attempt(
                        FenceNoticeContext::new(&plan, batch, &context),
                        &receipt,
                        FenceDeliveryLease::new(
                            delivery_owner,
                            delivery_token,
                            Duration::from_secs(60)
                        ),
                    )
                    .is_err());
                receipt
            } else {
                service
                    .prepare_distributed_governance(trusted, &plan, &context)
                    .await
                    .unwrap()
            };
            assert_eq!(receipt.batch_id(), batch.batch_id());
            assert_eq!(receipt.plan_digest(), plan.digest());
            let row = sqlx::query("SELECT wire_bytes,wire_sha256 FROM unified_auth_gf_outbox WHERE batch_id=? AND message_id=?")
                .bind(batch.batch_id().as_bytes().as_slice()).bind(receipt.message_id().as_bytes().as_slice())
                .fetch_one(pool).await.unwrap();
            let wire: Vec<u8> = row.try_get("wire_bytes").unwrap();
            let digest: Vec<u8> = row.try_get("wire_sha256").unwrap();
            assert_eq!(digest.as_slice(), receipt.wire_digest().as_slice());
            assert_eq!(
                Sha256::digest(&wire).as_slice(),
                receipt.wire_digest().as_slice()
            );
            let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
            assert_eq!(notice.payload().phase, GovernanceFenceNoticePhase::Prepare);
            assert_eq!(notice.message_id(), receipt.message_id());
            assert_eq!(notice.payload().batch_id, batch.batch_id());
            let participants: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_participant WHERE batch_id=? AND participant_state='WAITING'")
                .bind(batch.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
            assert_eq!(participants, 2);
            let active: u32 = sqlx::query_scalar(
                "SELECT barrier_count FROM unified_auth_gf_cluster WHERE cluster_id=?",
            )
            .bind(membership.cluster_id().as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(active, 1);
            mark("context_guard");
            let wrong_context =
                SessionFenceContext::new("test-region".into(), "different-trace".into()).unwrap();
            assert!(matches!(
                service
                    .reconcile_governance_fence_prepare(trusted, &plan, &wrong_context)
                    .await,
                Err(FencePrepareReconcileError::Unknown)
            ));
            continue;
        }
        mark("prepare_begin");
        let mut connection = pool.acquire().await.unwrap();
        connection.close_on_drop();
        let mut tx = connection.begin().await.unwrap();
        let (message_id, wire_digest) = {
            mark("prepare_session");
            let mut session = lock_access_session_candidate(
                &mut tx,
                owner,
                trusted.request().gateway(),
                trusted.request().gateway().context().issued_at_ms / 1_000,
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
            mark("prepare_actor");
            let mut actor = session
                .lock_actor_policy_scope(owner, CAPTURE_DEADLINE)
                .await
                .unwrap();
            mark("prepare_scope");
            let mut scope = actor
                .lock_governance_scope(owner, trusted.request(), CAPTURE_DEADLINE)
                .await
                .unwrap();
            mark("preflight");
            let preflight = service
                .preflight_governance(&mut scope, trusted)
                .await
                .unwrap();
            mark("admission");
            let admission = service
                .sign_governance_admission(&mut scope, trusted, &preflight)
                .await
                .unwrap();
            drop(preflight);
            mark("stage_prepare");
            let staged = service
                .stage_governance_fence_prepare(&mut scope, trusted, &plan, &admission, &context)
                .await
                .unwrap();
            assert_eq!(staged.batch_id(), batch.batch_id());
            assert_eq!(staged.plan_digest(), plan.digest());
            (staged.message_id(), *staged.wire_digest())
        };
        mark("verify_staged");
        let participants: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_participant WHERE batch_id=? AND participant_state='WAITING'")
            .bind(batch.batch_id().as_bytes().as_slice()).fetch_one(&mut *tx).await.unwrap();
        assert_eq!(participants, 2);
        let row = sqlx::query("SELECT wire_bytes,wire_sha256 FROM unified_auth_gf_outbox WHERE batch_id=? AND message_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(message_id.as_bytes().as_slice()).fetch_one(&mut *tx).await.unwrap();
        let wire: Vec<u8> = row.try_get("wire_bytes").unwrap();
        let digest: Vec<u8> = row.try_get("wire_sha256").unwrap();
        assert_eq!(digest.as_slice(), wire_digest.as_slice());
        assert_eq!(Sha256::digest(&wire).as_slice(), wire_digest.as_slice());
        let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
        assert_eq!(notice.message_id(), message_id);
        assert_eq!(notice.payload().phase, GovernanceFenceNoticePhase::Prepare);
        assert_eq!(notice.payload().batch_id, batch.batch_id());
        mark("rollback_prepare");
        tx.rollback().await.unwrap();
        mark("verify_rollback");
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_barrier WHERE batch_id=?")
                .bind(batch.batch_id().as_bytes().as_slice())
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(count, 0);
        let active: u32 = sqlx::query_scalar(
            "SELECT barrier_count FROM unified_auth_gf_cluster WHERE cluster_id=?",
        )
        .bind(membership.cluster_id().as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(active, 0);
        mark("reconcile_prepare_rollback");
        let observed = service
            .reconcile_governance_fence_prepare(trusted, &plan, &context)
            .await;
        assert!(matches!(observed, Err(FencePrepareReconcileError::Unknown)));
    }
    mark("verify_source_unchanged");
    let source_generation: u64 = sqlx::query_scalar(
        "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
    )
    .bind(target_card.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        source_generation, 1,
        "PREPARE must not mutate authorization source"
    );
    if distributed_commit {
        exercise_prepare_delivery(PrepareDeliveryFixture {
            pool,
            service,
            trusted,
            plan: &plan,
            context: &context,
            restarted: apply_service.expect("distributed fixture has a second authority"),
            body,
            attempt: started_attempt
                .as_ref()
                .expect("one prepare dispatch was attempted"),
            owner: delivery_owner,
            token: delivery_token,
            transport: &transport,
        })
        .await;
        exercise_fenced_commit(FencedCommitFixture {
            pool,
            owner,
            service,
            trusted,
            body,
            context: &context,
            plan: &plan,
            target_card,
            local_fence,
            apply_service: apply_service.expect("distributed fixture has a local content owner"),
            foreign_service: foreign_service.expect("distributed fixture has a foreign owner"),
            recover_publication,
            fault,
        })
        .await;
    } else {
        exercise_node_prepare(pool, owner, membership, &plan, target_card).await;
    }
    mark("cleanup");
    let mut cleanup = pool.begin().await.unwrap();
    for query in [
        "DELETE FROM unified_auth_gf_outbox WHERE batch_id=?",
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
    sqlx::query("DELETE FROM unified_auth_gf_member WHERE cluster_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice())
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

async fn exercise_node_prepare(
    pool: &MySqlPool,
    owner: &astral_db::UnifiedDatabaseAuthority,
    membership: &astral_types::unified_authorization::FenceMembership,
    plan: &astral_types::unified_authorization::FencePlan,
    target_card: AuthorizationId,
) {
    use astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode;
    use policy_engine::unified_request_fence::{
        LocalFenceError, LocalFenceOperation, LocalFenceScope, LocalRequestFence,
    };
    let member = &membership.members()[0];
    let row = sqlx::query("SELECT incarnation_id,node_generation FROM unified_auth_gf_member WHERE cluster_id=? AND node_id=?")
        .bind(membership.cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let incarnation: Vec<u8> = row.try_get("incarnation_id").unwrap();
    let incarnation = AuthorizationId::from_bytes(incarnation.try_into().unwrap());
    let generation = NonZeroU64::new(row.try_get::<u64, _>("node_generation").unwrap()).unwrap();
    let left = SigningKey::from_bytes(&[51; 32]);
    let seed = if &left.verifying_key().to_bytes() == member.verification_key() {
        [51; 32]
    } else {
        [52; 32]
    };
    let fence = Arc::new(LocalRequestFence::new(32, 32).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    // Test fixture only; this does not prove real node recovery.
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let node = GovernanceFenceNode::new(GovernanceFenceNodeConfig {
        pool: pool.clone(),
        database: owner.clone(),
        membership: membership.clone(),
        node: member.node_id(),
        incarnation,
        generation,
        signing_seed: seed,
        governance_key: SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
        fence: Arc::clone(&fence),
    })
    .unwrap();
    let row = sqlx::query("SELECT message_id,wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let message_id: Vec<u8> = row.try_get("message_id").unwrap();
    let message_id = AuthorizationId::from_bytes(message_id.try_into().unwrap()).to_string();
    let wire: Vec<u8> = row.try_get("wire_bytes").unwrap();
    assert!(node
        .prepare_message(&wire, None, CAPTURE_DEADLINE)
        .await
        .is_err());
    let affected = LocalFenceScope::Card {
        tenant: plan
            .scopes()
            .items()
            .iter()
            .find_map(|scope| match scope {
                astral_types::unified_authorization::FenceScope::Card { tenant, card }
                    if *card == target_card =>
                {
                    Some(*tenant)
                }
                _ => None,
            })
            .unwrap(),
        card: target_card,
    };
    let reader = fence.observe(&[affected]).unwrap();
    let release = async {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if fence.operation_status(plan.batch_id(), *plan.batch_digest())
                    == Ok(LocalFenceOperation::Active)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            fence.observe(&[affected]),
            Err(LocalFenceError::Blocked)
        ));
        assert!(fence
            .observe(&[LocalFenceScope::Card {
                tenant: match affected {
                    LocalFenceScope::Card { tenant, .. } => tenant,
                    _ => unreachable!(),
                },
                card: id()
            }])
            .is_ok());
        drop(reader);
    };
    let (prepared, ()) = tokio::join!(
        node.prepare_message(&wire, Some(&message_id), CAPTURE_DEADLINE),
        release
    );
    let prepared = prepared.unwrap();
    let receipt = node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
    assert_eq!(receipt.node_id(), member.node_id());
    assert_eq!(receipt.batch_id(), plan.batch_id());
    let permit = node.evaluation_permit(&prepared, &receipt).unwrap();
    assert!(fence.drain_evidence_for_permit(&permit, plan).is_ok());
    assert!(node.persist_ack(&prepared, CAPTURE_DEADLINE).await.is_err());
    assert!(node
        .reconcile_ack(&prepared, CAPTURE_DEADLINE)
        .await
        .is_ok());
    let duplicate = node
        .prepare_message(&wire, Some(&message_id), CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(node.persist_ack(&duplicate, CAPTURE_DEADLINE).await.is_ok());
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=?",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .bind(member.node_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    assert!(matches!(
        fence.observe(&[affected]),
        Err(LocalFenceError::Blocked)
    ));
    // Synthetic publication exercises node observation only; it does not
    // represent a real committed governance mutation or content comparison.
    {
        use astral_mq::{
            unified_governance_fence::{GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice},
            unified_session_fence::SessionFenceContext,
        };
        use sha2::{Digest, Sha256};
        let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(pool)
            .await
            .unwrap();
        let context =
            SessionFenceContext::new("local".into(), "node-published-test".into()).unwrap();
        let notice = UnifiedGovernanceFenceNotice::new(
            plan,
            GovernanceFenceNoticePhase::Published,
            3,
            &context,
            now,
        )
        .unwrap();
        let published_wire = notice.encode().unwrap();
        let digest: [u8; 32] = Sha256::digest(&published_wire).into();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='PUBLISHED',transition_generation=3,updated_at=? WHERE batch_id=?")
            .bind(now).bind(plan.batch_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_gf_outbox (message_id,batch_id,transition_generation,notice_kind,wire_bytes,wire_sha256,delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,available_at) VALUES (?,?,3,'PUBLISHED',?,?,'PENDING',NULL,NULL,0,NULL,0,?)")
            .bind(notice.message_id().as_bytes().as_slice()).bind(plan.batch_id().as_bytes().as_slice())
            .bind(&published_wire).bind(digest.as_slice()).bind(now).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let message_id = notice.message_id().to_string();
        assert!(node
            .observe_published_message(&published_wire, None, CAPTURE_DEADLINE)
            .await
            .is_err());
        let observed = node
            .observe_published_message(&published_wire, Some(&message_id), CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(observed.plan(), plan);
        assert_eq!(observed.notice_digest(), &digest);
        assert!(node.published_observation_is_current(&observed));
        let mut altered = published_wire;
        altered.push(b' ');
        assert!(node
            .observe_published_message(&altered, Some(&message_id), CAPTURE_DEADLINE)
            .await
            .is_err());
        fence.isolate().unwrap();
        assert!(!node.published_observation_is_current(&observed));
    }
    assert!(fence.drain_evidence_for_permit(&permit, plan).is_err());
}

struct FakeGovernanceTransport {
    outcome: astral_mq::unified_governance_fence::GovernanceFencePublishOutcome,
    calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl astral_mq::unified_governance_fence::GovernanceFenceTransport for FakeGovernanceTransport {
    async fn publish_canonical(
        &self,
        bytes: &[u8],
    ) -> astral_mq::unified_governance_fence::GovernanceFencePublishOutcome {
        assert!(
            astral_mq::unified_governance_fence::UnifiedGovernanceFenceNotice::decode(bytes)
                .is_ok()
        );
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.outcome
    }
}

struct PrepareDeliveryFixture<'a> {
    pool: &'a MySqlPool,
    service: &'a UnifiedBootstrapSelfAuthority,
    trusted: &'a astral_trustgraph::service::unified_bootstrap_authority::TrustedUnifiedGovernanceRequest,
    plan: &'a astral_types::unified_authorization::FencePlan,
    context: &'a astral_mq::unified_session_fence::SessionFenceContext,
    restarted: &'a UnifiedBootstrapSelfAuthority,
    body: &'a [u8],
    attempt: &'a astral_trustgraph::service::unified_bootstrap_authority::FenceDeliveryAttempt,
    owner: AuthorizationId,
    token: AuthorizationId,
    transport: &'a FakeGovernanceTransport,
}

async fn exercise_prepare_delivery(fixture: PrepareDeliveryFixture<'_>) {
    let PrepareDeliveryFixture {
        pool,
        service,
        trusted,
        plan,
        context,
        restarted,
        body,
        attempt,
        owner,
        token,
        transport,
    } = fixture;
    use astral_trustgraph::service::unified_bootstrap_authority::{
        FenceDeliveryState, FencePrepareDeliveryObservation,
    };
    mark("delivery_in_doubt");
    assert_eq!(
        service
            .reconcile_fence_delivery(attempt, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        FenceDeliveryState::InDoubt
    );
    assert!(service
        .resume_fence_notice(attempt, transport, CAPTURE_DEADLINE)
        .await
        .is_err());
    assert_eq!(transport.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let progressed = service
        .reconcile_governance_fence_prepare(trusted, plan, context)
        .await
        .unwrap_or_else(|error| {
            super::governance_phase_failed(
                "PREPARE delivery",
                trusted.request().gateway().context().issued_at_ms,
                error,
            )
        });
    assert_eq!(
        progressed.delivery(),
        FencePrepareDeliveryObservation::InDoubt
    );
    assert_eq!(progressed.delivery_generation(), 1);
    mark("recover_context");
    let rebound = bind_fenced_reconcile(restarted, trusted, body).await;
    assert!(service
        .recover_governance_prepare_context(trusted, plan)
        .await
        .is_err());
    mark("recover_context_valid");
    let recovered_context = restarted
        .recover_governance_prepare_context(&rebound, plan)
        .await
        .unwrap();
    assert_eq!(&recovered_context, context);
    mark("revoked_session");
    let session_id = rebound.request().gateway().context().session_id;
    sqlx::query("UPDATE unified_auth_session SET session_state='REVOKED' WHERE session_id=?")
        .bind(session_id.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    assert!(restarted
        .recover_governance_prepare_context(&rebound, plan)
        .await
        .is_err());
    assert!(restarted
        .reconcile_governance_fence_prepare(&rebound, plan, &recovered_context)
        .await
        .is_err());
    sqlx::query("UPDATE unified_auth_session SET session_state='ACTIVE' WHERE session_id=?")
        .bind(session_id.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    mark("notice_tamper");
    let original_wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_gf_outbox SET wire_bytes=? WHERE batch_id=? AND transition_generation=1")
        .bind(vec![1_u8])
        .bind(plan.batch_id().as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    assert!(restarted
        .recover_governance_prepare_context(&rebound, plan)
        .await
        .is_err());
    sqlx::query("UPDATE unified_auth_gf_outbox SET wire_bytes=? WHERE batch_id=? AND transition_generation=1")
        .bind(original_wire)
        .bind(plan.batch_id().as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    mark("recover_proof");
    let recovered_proof = restarted
        .reconcile_governance_fence_prepare(&rebound, plan, &recovered_context)
        .await
        .unwrap();
    assert_eq!(
        recovered_proof.delivery(),
        FencePrepareDeliveryObservation::InDoubt
    );
    mark("restore_delivery");
    let restored = restarted
        .recover_prepare_notice_attempt(
            FenceNoticeContext::new(plan, rebound.request().batch(), context),
            &recovered_proof,
            FenceDeliveryLease::new(owner, token, Duration::from_secs(60)),
        )
        .unwrap();
    assert_eq!(restored.message_id(), attempt.message_id());
    assert_eq!(restored.generation(), attempt.generation());
    assert_eq!(
        restarted
            .reconcile_fence_delivery(&restored, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        FenceDeliveryState::InDoubt
    );
    assert!(restarted
        .resume_fence_notice(&restored, transport, CAPTURE_DEADLINE)
        .await
        .is_err());
    mark("wrong_token");
    let wrong_token = restarted
        .recover_prepare_notice_attempt(
            FenceNoticeContext::new(plan, rebound.request().batch(), context),
            &recovered_proof,
            FenceDeliveryLease::new(owner, id(), Duration::from_secs(60)),
        )
        .unwrap();
    assert!(restarted
        .reconcile_fence_delivery(&wrong_token, CAPTURE_DEADLINE)
        .await
        .is_err());
    assert_eq!(transport.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(service
        .prepare_notice_delivery(
            FenceNoticeContext::new(plan, trusted.request().batch(), context),
            &progressed,
            1,
            FenceDeliveryLease::new(id(), id(), Duration::from_secs(60)),
        )
        .is_err());
    mark("expired_delivery");
    // Simulate a process that died after committing SENDING. Recovery reads
    // the old lease identity and classifies it without contacting the broker.
    sqlx::query("UPDATE unified_auth_gf_outbox SET delivery_state='SENDING',lease_owner=?,lease_until=1 WHERE message_id=?")
        .bind(owner.as_bytes().as_slice()).bind(attempt.message_id().as_bytes().as_slice()).execute(pool).await.unwrap();
    let recovered = service
        .recover_expired_fence_delivery(
            plan,
            trusted.request().batch(),
            &trusted.request().gateway().context().body_digest,
            context,
            astral_mq::unified_governance_fence::GovernanceFenceNoticePhase::Prepare,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(recovered.message_id(), attempt.message_id());
    assert_eq!(
        service
            .expire_fence_delivery(&recovered, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        FenceDeliveryState::InDoubt
    );
    assert!(service
        .resume_fence_notice(&recovered, transport, CAPTURE_DEADLINE)
        .await
        .is_err());
    assert_eq!(transport.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

struct FencedCommitFixture<'a> {
    pool: &'a MySqlPool,
    owner: &'a astral_db::UnifiedDatabaseAuthority,
    service: &'a Arc<UnifiedBootstrapSelfAuthority>,
    trusted: &'a astral_trustgraph::service::unified_bootstrap_authority::TrustedUnifiedGovernanceRequest,
    body: &'a [u8],
    context: &'a astral_mq::unified_session_fence::SessionFenceContext,
    plan: &'a astral_types::unified_authorization::FencePlan,
    target_card: AuthorizationId,
    local_fence: &'a Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    apply_service: &'a UnifiedBootstrapSelfAuthority,
    foreign_service: &'a UnifiedBootstrapSelfAuthority,
    recover_publication: bool,
    fault: Option<DistributedCommitFault>,
}

async fn exercise_fenced_commit(fixture: FencedCommitFixture<'_>) {
    let FencedCommitFixture {
        pool,
        owner,
        service,
        trusted,
        body,
        context,
        plan,
        target_card,
        local_fence,
        apply_service,
        foreign_service,
        recover_publication,
        fault,
    } = fixture;
    use astral_db::{
        unified_governance_fence::{stage_fenced_ack_in_transaction, GovernanceFenceVerifier},
        unified_session_candidate::lock_access_session_candidate,
    };
    use astral_trustgraph::service::unified_bootstrap_authority::FenceReadinessBudget;
    use astral_types::unified_authorization::{FenceAckMaterial, FenceAckPhase, SignedFenceAck};
    use policy_engine::unified_request_fence::{LocalFenceBegin, LocalGovernanceFencePlan};

    mark("local_fence");
    let batch = trusted.request().batch();
    let prepared = service
        .reconcile_governance_fence_prepare(trusted, plan, context)
        .await
        .unwrap_or_else(|error| {
            super::governance_phase_failed(
                "PREPARE reconciliation",
                trusted.request().gateway().context().issued_at_ms,
                error,
            )
        });
    let readiness =
        FenceReadinessBudget::new(1, Duration::from_millis(25), CAPTURE_DEADLINE).unwrap();
    let local_plan = LocalGovernanceFencePlan::from_batch(batch).unwrap();
    let lease = match local_fence
        .begin(
            local_plan.operation(),
            *local_plan.digest(),
            local_plan.scopes(),
        )
        .unwrap()
    {
        LocalFenceBegin::Opened(lease) => Arc::new(lease),
        _ => panic!("fresh fixture must open the local fence"),
    };
    mark("missing_ack");
    // A locally drained fence alone is insufficient without every durable
    // signed participant acknowledgement.
    let mut tx = pool.begin().await.unwrap();
    {
        let mut session = lock_access_session_candidate(
            &mut tx,
            owner,
            trusted.request().gateway(),
            trusted.request().gateway().context().issued_at_ms / 1_000,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        let mut actor = session
            .lock_actor_policy_scope(owner, CAPTURE_DEADLINE)
            .await
            .unwrap();
        let mut scope = actor
            .lock_governance_scope(owner, trusted.request(), CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert!(service
            .stage_fenced_governance(&mut scope, trusted, plan, &lease)
            .await
            .is_err());
    }
    tx.rollback().await.unwrap();
    assert!(matches!(
        service
            .advance_prepared_fenced_governance(trusted, plan, &prepared, readiness)
            .await,
        Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Unknown)
    ));

    // One participant uses the real local node owner; the other remains a
    // test-only signed observation, not evidence of a deployed remote node.
    mark("participants");
    let verifier =
        GovernanceFenceVerifier::new(owner.fingerprint(), plan.membership().clone()).unwrap();
    let governance = service.governance_admission_verifier().unwrap();
    let mut actual_node = None;
    for member in plan.membership().members() {
        let raw: Vec<u8> = sqlx::query_scalar(
            "SELECT incarnation_id FROM unified_auth_gf_member WHERE cluster_id=? AND node_id=?",
        )
        .bind(plan.membership().cluster_id().as_bytes().as_slice())
        .bind(member.node_id().as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        let incarnation = AuthorizationId::from_bytes(raw.try_into().unwrap());
        let left = SigningKey::from_bytes(&[51; 32]);
        let right = SigningKey::from_bytes(&[52; 32]);
        let signer = if &left.verifying_key().to_bytes() == member.verification_key() {
            left
        } else {
            right
        };
        assert_eq!(
            &signer.verifying_key().to_bytes(),
            member.verification_key()
        );
        if member.node_id() == plan.membership().members()[1].node_id() {
            let seed = if signer.verifying_key().to_bytes()
                == SigningKey::from_bytes(&[51; 32]).verifying_key().to_bytes()
            {
                [51; 32]
            } else {
                [52; 32]
            };
            mark("node_prepare");
            let node = astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode::new(GovernanceFenceNodeConfig {
                pool: pool.clone(),
                database: owner.clone(),
                membership: plan.membership().clone(),
                node: member.node_id(),
                incarnation,
                generation: NonZeroU64::MIN,
                signing_seed: seed,
                governance_key: governance.pinned_key(),
                fence: Arc::clone(local_fence),
            }).unwrap();
            let wire: Vec<u8> = sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1")
                .bind(batch.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
            let notice =
                astral_mq::unified_governance_fence::UnifiedGovernanceFenceNotice::decode(&wire)
                    .unwrap();
            let prepared = node
                .prepare_message(
                    &wire,
                    Some(&notice.message_id().to_string()),
                    CAPTURE_DEADLINE,
                )
                .await
                .unwrap();
            mark("node_ack");
            node.persist_ack(&prepared, CAPTURE_DEADLINE).await.unwrap();
            actual_node = Some(node);
            continue;
        }
        mark("sign_ack");
        let material = FenceAckMaterial {
            cluster_id: plan.membership().cluster_id(),
            database_fingerprint: owner.fingerprint(),
            membership_generation: plan.membership().generation(),
            membership_digest: *plan.membership().digest(),
            node_id: member.node_id(),
            incarnation_id: incarnation,
            node_generation: NonZeroU64::MIN,
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            plan_digest: *plan.digest(),
            phase: FenceAckPhase::Fenced,
            evidence_digest: [73; 32],
        };
        let signed = SignedFenceAck {
            signature: signer
                .sign(&material.signature_message(plan).unwrap())
                .to_bytes(),
            material,
        };
        mark("persist_ack");
        let mut tx = pool.begin().await.unwrap();
        stage_fenced_ack_in_transaction(
            &mut tx,
            owner,
            plan,
            &signed,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    mark("advance");
    let progressed = service
        .reconcile_governance_fence_prepare(trusted, plan, context)
        .await
        .unwrap_or_else(|error| {
            super::governance_phase_failed(
                "PREPARE after node acknowledgements",
                trusted.request().gateway().context().issued_at_ms,
                error,
            )
        });
    assert_eq!(progressed.delivery(), astral_trustgraph::service::unified_bootstrap_authority::FencePrepareDeliveryObservation::InDoubt);
    mark("ack_tamper");
    let tampered_member = &plan.membership().members()[0];
    let original_signature: Vec<u8> = sqlx::query_scalar(
        "SELECT fenced_signature FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
    )
    .bind(batch.batch_id().as_bytes().as_slice())
    .bind(tampered_member.node_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let mut tampered_signature = original_signature.clone();
    tampered_signature[0] ^= 1;
    for signature in [&tampered_signature, &original_signature] {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_participant SET fenced_signature=? WHERE batch_id=? AND node_id=?")
            .bind(signature).bind(batch.batch_id().as_bytes().as_slice()).bind(tampered_member.node_id().as_bytes().as_slice())
            .execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND ack_phase='FENCED'")
            .bind(signature).bind(batch.batch_id().as_bytes().as_slice()).bind(tampered_member.node_id().as_bytes().as_slice())
            .execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let checked = service
            .reconcile_governance_fence_prepare(trusted, plan, context)
            .await;
        assert_eq!(checked.is_ok(), signature == &original_signature);
    }
    let permit = local_fence.evaluation_permit_for_plan(plan).unwrap();
    if let Some(fault) = fault {
        use policy_engine::unified_request_fence::LocalFenceScope;
        use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};
        let options = (*pool.connect_options()).clone();
        let upstream = (std::net::Ipv4Addr::LOCALHOST, options.get_port()).into();
        let (address, observed, release, proxy) =
            super::super::commit_fault_proxy::start_holding_commit_response(upstream)
                .await
                .unwrap();
        let proxy_pool = MySqlPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(3))
            .connect_with(
                options
                    .host(&std::net::Ipv4Addr::LOCALHOST.to_string())
                    .port(address.port())
                    .ssl_mode(MySqlSslMode::Disabled),
            )
            .await
            .unwrap();
        let fault_service = Arc::new(
            UnifiedBootstrapSelfAuthority::new(proxy_pool.clone(), fault.config)
                .unwrap()
                .with_local_request_fence(Arc::clone(local_fence))
                .with_governance_fence_verifier(Arc::new(
                    GovernanceFenceVerifier::new(owner.fingerprint(), plan.membership().clone())
                        .unwrap(),
                ))
                .unwrap(),
        );
        let gateway = trusted.request().gateway().context();
        let headers = encode_unified_gateway_headers(&[42; 32], gateway).unwrap();
        let observed_request = ObservedGatewayRequest {
            audience: "trustgraph",
            method: "POST",
            path_and_query: UNIFIED_GOVERNANCE_BATCH_PATH,
            body,
            operation_id: Some(plan.batch_id()),
        };
        let fault_trusted = fault_service
            .bind_governance(&headers, &observed_request)
            .unwrap();
        let intent = fault_service
            .prepare_fenced_commit(&fault_trusted, plan)
            .unwrap();
        let actor = gateway.identity;
        let task_plan = plan.clone();
        let task_permit = permit.clone();
        let mut task = tokio::spawn(async move {
            fault_service
                .commit_atomic_prepared_fenced_governance(
                    &intent,
                    &fault_trusted,
                    &task_plan,
                    &task_permit,
                    CAPTURE_DEADLINE,
                )
                .await
        });
        tokio::select! {
            _ = &mut task => panic!("fenced commit ended before COMMIT response was observed"),
            result = tokio::time::timeout(CAPTURE_DEADLINE, observed) => result.unwrap().unwrap(),
        }
        let actor_operation = id();
        let actor_scope = LocalFenceScope::Card {
            tenant: actor.tenant_id,
            card: actor.user_card_id,
        };
        local_fence
            .begin(actor_operation, [94; 32], &[actor_scope])
            .unwrap();
        assert_eq!(
            local_fence.operation_drained(actor_operation, [94; 32]),
            Ok(false)
        );
        if fault.mode == LocalFenceMode::DistributedCancelledCommit {
            task.abort();
            assert!(matches!(task.await, Err(error) if error.is_cancelled()));
            drop(release);
            proxy.abort();
        } else {
            drop(release);
            proxy.abort();
            let result = tokio::time::timeout(CAPTURE_DEADLINE, task)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(result, Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Unknown)));
        }
        assert_eq!(local_fence.is_isolated(), Ok(true));
        let committed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?",
        )
        .bind(plan.batch_id().as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(committed, 1);
        let state: Vec<u8> = sqlx::query_scalar(
            "SELECT barrier_state FROM unified_auth_gf_barrier WHERE batch_id=?",
        )
        .bind(plan.batch_id().as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(state, b"PUBLISHED");
        proxy_pool.close().await;
        return;
    }
    for commit in [false, true] {
        if commit {
            mark("route_writer_guard");
            let wrong_route = bind_fenced_reconcile(service, trusted, body).await;
            assert!(service.prepare_fenced_commit(&wrong_route, plan).is_err());
            // After every signed FENCED acknowledgement this atomic fixture
            // still has no rollback writer: the distributed advance must stay
            // UNKNOWN and must not commit the batch as a degradation.
            assert!(matches!(
                service
                    .advance_prepared_fenced_governance(trusted, plan, &prepared, readiness)
                    .await,
                Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Unknown)
            ));
            let committed_without_writer: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?",
            )
            .bind(plan.batch_id().as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(committed_without_writer, 0);
            mark("intent");
            let intent = service.prepare_fenced_commit(trusted, plan).unwrap();
            mark("atomic_commit");
            let receipt = service
                .commit_atomic_prepared_fenced_governance(
                    &intent,
                    trusted,
                    plan,
                    &permit,
                    CAPTURE_DEADLINE,
                )
                .await
                .unwrap();
            mark("verify_receipt");
            assert_eq!(
                receipt.fence().ledger().ledger().batch_id(),
                batch.batch_id()
            );
            assert_eq!(receipt.fence().plan_digest(), plan.digest());
            mark("duplicate_guards");
            let intent = service.prepare_fenced_commit(trusted, plan).unwrap();
            assert!(service
                .commit_atomic_prepared_fenced_governance(
                    &intent,
                    trusted,
                    plan,
                    &permit,
                    CAPTURE_DEADLINE,
                )
                .await
                .is_err());
            assert!(matches!(
                service.commit_atomic_prepared_fenced_governance(
                    &intent, trusted, plan, &permit, CAPTURE_DEADLINE,
                ).await,
                Err(astral_trustgraph::service::unified_bootstrap_authority::UnifiedGovernanceCommitError::Unknown)
            ));
            // A separately constructed handle must not bypass the durable
            // PREPARING-to-COMMITTED compare-and-swap either.
            mark("duplicate_handle");
            let duplicate = service.prepare_fenced_commit(trusted, plan).unwrap();
            assert!(service
                .commit_atomic_prepared_fenced_governance(
                    &duplicate,
                    trusted,
                    plan,
                    &permit,
                    CAPTURE_DEADLINE,
                )
                .await
                .is_err());
        } else {
            mark("begin");
            let mut tx = pool.begin().await.unwrap();
            let staged = {
                mark("session_lock");
                let mut session = lock_access_session_candidate(
                    &mut tx,
                    owner,
                    trusted.request().gateway(),
                    trusted.request().gateway().context().issued_at_ms / 1_000,
                    CAPTURE_DEADLINE,
                )
                .await
                .unwrap();
                mark("actor_lock");
                let mut actor = session
                    .lock_actor_policy_scope(owner, CAPTURE_DEADLINE)
                    .await
                    .unwrap();
                mark("scope_lock");
                let mut scope = actor
                    .lock_governance_scope(owner, trusted.request(), CAPTURE_DEADLINE)
                    .await
                    .unwrap();
                mark("stage");
                let staged = service
                    .stage_fenced_governance(&mut scope, trusted, plan, &lease)
                    .await
                    .unwrap();
                assert_eq!(staged.batch_id(), batch.batch_id());
                assert_eq!(staged.plan_digest(), plan.digest());
                mark("verify_stage");
                let staged_generation: u64 = sqlx::query_scalar(
                    "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
                )
                .bind(target_card.as_bytes().as_slice())
                .fetch_one(&mut **scope.transaction())
                .await
                .unwrap();
                let state: String = sqlx::query_scalar(
                "SELECT CAST(barrier_state AS CHAR) FROM unified_auth_gf_barrier WHERE batch_id=?",
            )
            .bind(batch.batch_id().as_bytes().as_slice())
            .fetch_one(&mut **scope.transaction())
            .await
            .unwrap();
                assert_eq!(staged_generation, 2);
                assert_eq!(state, "PUBLISHED");
                mark("wrong_route");
                let wrong_route = bind_fenced_reconcile(service, trusted, body).await;
                assert!(service
                    .recheck_fenced_governance_before_commit(
                        &mut scope,
                        &staged,
                        &wrong_route,
                        plan,
                    )
                    .await
                    .is_err());
                mark("recheck");
                service
                    .recheck_fenced_governance_before_commit(&mut scope, &staged, trusted, plan)
                    .await
                    .unwrap();
                staged
            };
            mark("rollback");
            tx.rollback().await.unwrap();
            drop(staged);
        }
        mark(if commit {
            "verify_commit"
        } else {
            "verify_rollback_state"
        });
        let durable_generation: u64 = sqlx::query_scalar(
            "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
        )
        .bind(target_card.as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        let state: String = sqlx::query_scalar(
            "SELECT CAST(barrier_state AS CHAR) FROM unified_auth_gf_barrier WHERE batch_id=?",
        )
        .bind(batch.batch_id().as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(durable_generation, if commit { 2 } else { 1 });
        assert_eq!(state, if commit { "PUBLISHED" } else { "PREPARING" });
        let ledger: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?",
        )
        .bind(batch.batch_id().as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(ledger, if commit { 1 } else { 0 });
        mark(if commit {
            "bind_commit_reconcile"
        } else {
            "bind_rollback_reconcile"
        });
        let recovery = bind_fenced_reconcile(service, trusted, body).await;
        mark(if commit {
            "reconcile_commit"
        } else {
            "reconcile_rollback"
        });
        let observed = service
            .reconcile_atomic_fenced_governance(&recovery, plan)
            .await;
        if commit {
            let observation = observed.unwrap();
            let receipt = observation.fence();
            assert_eq!(receipt.ledger().ledger().batch_id(), batch.batch_id());
            assert_eq!(receipt.plan_digest(), plan.digest());
        } else {
            assert!(matches!(observed, Err(astral_trustgraph::service::unified_bootstrap_authority::FencedCommitReconcileError::Unknown)));
        }
    }
    mark("recover_ledger");
    // A node can recover the committed signed event ledger without retaining
    // the original HTTP request body; it still has no publication proof.
    {
        use astral_db::unified_governance_reconcile::recover_signed_governance_in_transaction;
        let mut tx = pool.begin().await.unwrap();
        let recovered = recover_signed_governance_in_transaction(
            &mut tx,
            owner,
            &governance,
            batch.batch_id(),
            batch.digest(),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(recovered.capture().header.batch_digest, *batch.digest());
        assert_eq!(recovered.capture().header.actor, batch.actor());
        assert_eq!(recovered.capture().items.len(), batch.changes().len());
        for (stored, original) in recovered.capture().items.iter().zip(batch.changes()) {
            assert_eq!(&stored.event, original.event());
        }
        assert!(recover_signed_governance_in_transaction(
            &mut tx,
            owner,
            &governance,
            batch.batch_id(),
            &[99; 32],
            CAPTURE_DEADLINE,
        )
        .await
        .is_err());
        tx.rollback().await.unwrap();

        let operation = batch.changes()[0].event().operation_id;
        let original: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT confirmation_id FROM unified_auth_governance_audit WHERE operation_id=?",
        )
        .bind(operation.as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(original.is_some());
        sqlx::query(
            "UPDATE unified_auth_governance_audit SET confirmation_id=? WHERE operation_id=?",
        )
        .bind(id().as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        assert!(recover_signed_governance_in_transaction(
            &mut tx,
            owner,
            &governance,
            batch.batch_id(),
            batch.digest(),
            CAPTURE_DEADLINE,
        )
        .await
        .is_err());
        tx.rollback().await.unwrap();
        sqlx::query(
            "UPDATE unified_auth_governance_audit SET confirmation_id=? WHERE operation_id=?",
        )
        .bind(original)
        .bind(operation.as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    }
    mark("late_prepare");
    let live_node = actual_node
        .as_ref()
        .expect("local node must persist its own FENCED acknowledgement");
    let prepare_wire: Vec<u8> = sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1")
        .bind(batch.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let prepare_notice =
        astral_mq::unified_governance_fence::UnifiedGovernanceFenceNotice::decode(&prepare_wire)
            .unwrap();
    let prepare_id = prepare_notice.message_id().to_string();
    let advanced = live_node
        .observe_advanced_prepare_message(&prepare_wire, Some(&prepare_id), CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(
        advanced.phase(),
        astral_db::unified_governance_fence::AdvancedFencePhase::Published
    );
    assert!(live_node.advanced_prepare_is_current(&advanced));
    let mut altered_wire = prepare_wire.clone();
    altered_wire.push(b' ');
    assert!(live_node
        .observe_advanced_prepare_message(&altered_wire, Some(&prepare_id), CAPTURE_DEADLINE)
        .await
        .is_err());
    // An equivalent JSON batch with a different exact request body must not
    // be mistaken for the original signed request.
    mark("changed_body");
    let mut changed_body = body.to_vec();
    changed_body.push(b' ');
    let other = bind_fenced_reconcile(service, trusted, &changed_body).await;
    assert!(matches!(service.reconcile_atomic_fenced_governance(&other, plan).await,
        Err(astral_trustgraph::service::unified_bootstrap_authority::FencedCommitReconcileError::Unknown)));

    // Matching but altered participant/history bytes must still fail the
    // pinned node signature check.
    mark("signature_tamper");
    let member = &plan.membership().members()[0];
    let signature: Vec<u8> = sqlx::query_scalar(
        "SELECT fenced_signature FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
    )
    .bind(batch.batch_id().as_bytes().as_slice())
    .bind(member.node_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let mut altered = signature.clone();
    altered[0] ^= 1;
    for value in [&altered, &signature] {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_participant SET fenced_signature=? WHERE batch_id=? AND node_id=?")
            .bind(value).bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND ack_phase='FENCED'")
            .bind(value).bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let recovery = bind_fenced_reconcile(service, trusted, body).await;
        let result = service
            .reconcile_atomic_fenced_governance(&recovery, plan)
            .await;
        if value == &altered {
            assert!(result.is_err());
        } else {
            assert!(result.is_ok());
        }
    }
    mark("rebind");
    // Model a PREPARING rebind followed by COMMITTED: both generations
    // remain signed evidence even though the participant holds only the last.
    {
        use astral_types::unified_authorization::{
            FenceAckMaterial, FenceAckPhase, SignedFenceAck,
        };
        let row = sqlx::query("SELECT incarnation_id,node_generation,fenced_evidence,fenced_signature,row_generation,updated_at FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
        let old_incarnation: Vec<u8> = row.try_get("incarnation_id").unwrap();
        let old_generation: u64 = row.try_get("node_generation").unwrap();
        let old_evidence: Vec<u8> = row.try_get("fenced_evidence").unwrap();
        let old_signature: Vec<u8> = row.try_get("fenced_signature").unwrap();
        let old_version: u64 = row.try_get("row_generation").unwrap();
        let old_time: i64 = row.try_get("updated_at").unwrap();
        assert_eq!((old_generation, old_version), (1, 2));
        let left = SigningKey::from_bytes(&[51; 32]);
        let right = SigningKey::from_bytes(&[52; 32]);
        let signer = if &left.verifying_key().to_bytes() == member.verification_key() {
            left
        } else {
            right
        };
        let material = FenceAckMaterial {
            cluster_id: plan.membership().cluster_id(),
            database_fingerprint: owner.fingerprint(),
            membership_generation: plan.membership().generation(),
            membership_digest: *plan.membership().digest(),
            node_id: member.node_id(),
            incarnation_id: id(),
            node_generation: NonZeroU64::new(2).unwrap(),
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            plan_digest: *plan.digest(),
            phase: FenceAckPhase::Fenced,
            evidence_digest: [93; 32],
        };
        let next = SignedFenceAck {
            signature: signer
                .sign(&material.signature_message(plan).unwrap())
                .to_bytes(),
            material,
        };
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO unified_auth_gf_ack_history (batch_id,node_id,incarnation_id,node_generation,ack_phase,evidence_digest,signature,recorded_at) VALUES (?,?,?,2,'FENCED',?,?,?)")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
            .bind(next.material.incarnation_id.as_bytes().as_slice()).bind(next.material.evidence_digest.as_slice())
            .bind(next.signature.as_slice()).bind(old_time).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_participant SET incarnation_id=?,node_generation=2,fenced_evidence=?,fenced_signature=?,row_generation=3 WHERE batch_id=? AND node_id=?")
            .bind(next.material.incarnation_id.as_bytes().as_slice()).bind(next.material.evidence_digest.as_slice()).bind(next.signature.as_slice())
            .bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let recovery = bind_fenced_reconcile(service, trusted, body).await;
        assert!(service
            .reconcile_atomic_fenced_governance(&recovery, plan)
            .await
            .is_ok());
        let mut damaged = old_signature.clone();
        damaged[0] ^= 1;
        sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND node_generation=1 AND ack_phase='FENCED'")
            .bind(&damaged).bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).execute(pool).await.unwrap();
        assert!(service
            .reconcile_atomic_fenced_governance(&recovery, plan)
            .await
            .is_err());
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND node_generation=1 AND ack_phase='FENCED'")
            .bind(&old_signature).bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("DELETE FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND node_generation=2 AND ack_phase='FENCED'")
            .bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_participant SET incarnation_id=?,node_generation=?,fenced_evidence=?,fenced_signature=?,row_generation=? WHERE batch_id=? AND node_id=?")
            .bind(&old_incarnation).bind(old_generation).bind(&old_evidence).bind(&old_signature).bind(old_version)
            .bind(batch.batch_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    mark("isolated_member");
    // Historical commit observation remains possible after a member becomes
    // isolated; it must not turn that observation into a service release.
    sqlx::query("UPDATE unified_auth_gf_member SET node_state='ISOLATED',reconciled_digest=NULL WHERE cluster_id=? AND node_id=?")
        .bind(plan.membership().cluster_id().as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
        .execute(pool).await.unwrap();
    let recovery = bind_fenced_reconcile(service, trusted, body).await;
    let committed = service
        .reconcile_atomic_fenced_governance(&recovery, plan)
        .await
        .unwrap();
    assert!(matches!(
        local_fence.operation_status(batch.batch_id(), *batch.digest()),
        Ok(policy_engine::unified_request_fence::LocalFenceOperation::Active)
    ));
    mark("publication_setup");
    exercise_fence_publication(FencePublicationFixture {
        pool,
        owner,
        service,
        trusted,
        body,
        committed: committed.fence(),
        plan,
        target_card,
        context,
        apply_service,
        foreign_service,
        local_fence,
        node: live_node,
        recover_publication,
    })
    .await;
}

struct FencePublicationFixture<'a> {
    pool: &'a MySqlPool,
    owner: &'a astral_db::UnifiedDatabaseAuthority,
    service: &'a Arc<UnifiedBootstrapSelfAuthority>,
    trusted: &'a astral_trustgraph::service::unified_bootstrap_authority::TrustedUnifiedGovernanceRequest,
    body: &'a [u8],
    committed: &'a astral_db::unified_governance_fence::CommittedFenceReceipt,
    plan: &'a astral_types::unified_authorization::FencePlan,
    target_card: AuthorizationId,
    context: &'a astral_mq::unified_session_fence::SessionFenceContext,
    apply_service: &'a UnifiedBootstrapSelfAuthority,
    foreign_service: &'a UnifiedBootstrapSelfAuthority,
    local_fence: &'a Arc<policy_engine::unified_request_fence::LocalRequestFence>,
    node: &'a astral_trustgraph::service::unified_governance_fence_node::GovernanceFenceNode,
    recover_publication: bool,
}

async fn exercise_fence_publication(fixture: FencePublicationFixture<'_>) {
    let FencePublicationFixture {
        pool,
        owner,
        service,
        trusted,
        body,
        committed,
        plan,
        target_card,
        context,
        apply_service,
        foreign_service,
        local_fence,
        node,
        recover_publication,
    } = fixture;
    use astral_mq::unified_governance_fence::{
        GovernanceFenceNoticePhase, GovernanceFencePublishOutcome, UnifiedGovernanceFenceNotice,
    };
    use astral_trustgraph::service::unified_bootstrap_authority::FenceDeliveryState;
    let batch = trusted.request().batch();
    let request_digest = trusted.request().gateway().context().body_digest;
    assert_eq!(committed.plan_digest(), plan.digest());
    assert!(service
        .recover_fence_published_after_restart(plan, &[99; 32])
        .await
        .is_err());
    let recovered = if recover_publication {
        service
            .recover_fence_published_after_restart(plan, &request_digest)
            .await
            .unwrap()
    } else {
        service
            .recover_fence_published(plan, &request_digest, context)
            .await
            .unwrap()
    };
    assert_eq!(
        recovered.ledger().ledger().capture().items.len(),
        batch.changes().len()
    );
    let content_limits = astral_db::unified_content_mirror::ContentMirrorLimits::new(
        100_000,
        64 * 1024 * 1024,
        Duration::from_secs(60),
    )
    .unwrap();
    let wrong = astral_mq::unified_session_fence::SessionFenceContext::new(
        "test-region".into(),
        "other-trace".into(),
    )
    .unwrap();
    let unroutable = FakeGovernanceTransport {
        outcome: GovernanceFencePublishOutcome::Unroutable,
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    mark("publication_delivery");
    let receipt = service
        .reconcile_fence_published(plan, batch, &request_digest, context)
        .await
        .unwrap();
    assert_eq!(receipt.message_id(), recovered.message_id());
    assert_eq!(receipt.wire_digest(), recovered.wire_digest());
    let attempt = service
        .published_notice_delivery(
            FenceNoticeContext::new(plan, batch, context),
            &receipt,
            0,
            FenceDeliveryLease::new(id(), id(), Duration::from_secs(60)),
        )
        .unwrap();
    assert_eq!(
        service
            .dispatch_fence_notice(&attempt, &unroutable, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        FenceDeliveryState::RetryScheduled
    );
    let row = sqlx::query("SELECT wire_bytes,wire_sha256 FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=3")
                .bind(batch.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let wire: Vec<u8> = row.try_get("wire_bytes").unwrap();
    let digest: Vec<u8> = row.try_get("wire_sha256").unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
    assert_eq!(
        notice.payload().phase,
        GovernanceFenceNoticePhase::Published
    );
    assert_eq!(notice.message_id(), receipt.message_id());
    assert_eq!(digest.as_slice(), receipt.wire_digest().as_slice());
    assert_eq!(
        Sha256::digest(&wire).as_slice(),
        receipt.wire_digest().as_slice()
    );
    let state: String = sqlx::query_scalar(
        "SELECT CAST(barrier_state AS CHAR) FROM unified_auth_gf_barrier WHERE batch_id=?",
    )
    .bind(batch.batch_id().as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(state, "PUBLISHED");
    assert!(service
        .reconcile_fence_published(plan, batch, &request_digest, &wrong)
        .await
        .is_err());
    // Reconciliation exposes the atomic source outcome but cannot close a
    // distributed fence before node application and recovery are proven.
    mark("publication_reconcile");
    let reconcile = bind_fenced_reconcile(service, trusted, body).await;
    service.reconcile_governance(&reconcile).await.unwrap();
    assert!(matches!(
        local_fence.operation_status(batch.batch_id(), *batch.digest()),
        Ok(policy_engine::unified_request_fence::LocalFenceOperation::Active)
    ));
    let duplicate_wire: Vec<u8> = sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=1")
        .bind(batch.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let duplicate_notice = UnifiedGovernanceFenceNotice::decode(&duplicate_wire).unwrap();
    mark("duplicate_notice");
    let duplicate_id = duplicate_notice.message_id().to_string();
    let duplicate = node
        .observe_advanced_prepare_message(&duplicate_wire, Some(&duplicate_id), CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(
        duplicate.phase(),
        astral_db::unified_governance_fence::AdvancedFencePhase::Published
    );
    assert!(node.advanced_prepare_is_current(&duplicate));
    let published_wire: Vec<u8> = sqlx::query_scalar("SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=3")
        .bind(batch.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    let notice = UnifiedGovernanceFenceNotice::decode(&published_wire).unwrap();
    mark("observe_notice");
    let notice_id = notice.message_id().to_string();
    let observed = node
        .observe_published_message(&published_wire, Some(&notice_id), CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(node
        .recover_observed_publication(foreign_service, &observed)
        .await
        .is_err());
    mark("recover_notice");
    let recovered = node
        .recover_observed_publication(apply_service, &observed)
        .await
        .unwrap();
    assert_eq!(recovered.message_id(), notice.message_id());
    assert_eq!(
        recovered.ledger().ledger().capture().items.len(),
        batch.changes().len()
    );
    assert_eq!(observed.context(), context);
    mark("apply_guard");
    assert!(node
        .apply_observed_published_content(
            foreign_service,
            observed,
            batch,
            context,
            astral_trustgraph::service::unified_bootstrap_authority::FenceContentBounds::new(
                content_limits
            ),
            CAPTURE_DEADLINE,
        )
        .await
        .is_err());
    mark("observe_again");
    let observed = node
        .observe_published_message(&published_wire, Some(&notice_id), CAPTURE_DEADLINE)
        .await
        .unwrap();
    mark("apply_guard_second");
    assert!(node
        .apply_observed_published_content(
            apply_service,
            observed,
            batch,
            &wrong,
            astral_trustgraph::service::unified_bootstrap_authority::FenceContentBounds::new(
                content_limits
            ),
            CAPTURE_DEADLINE,
        )
        .await
        .is_err());
    assert_eq!(local_fence.is_isolated(), Ok(false));
    mark("observe_final");
    let observed = node
        .observe_published_message(&published_wire, Some(&notice_id), CAPTURE_DEADLINE)
        .await
        .unwrap();
    mark("apply");
    let applied = node
        .apply_recovered_published_content(
            apply_service,
            observed,
            astral_trustgraph::service::unified_bootstrap_authority::FenceContentBounds::new(
                content_limits,
            ),
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
    mark("published_proof");
    let publication = service
        .reconcile_fence_published(plan, batch, &request_digest, context)
        .await
        .unwrap();
    mark("historical_gate");
    {
        // The historical gate is exercised with a real signed ledger and
        // synthetic node claims, all rolled back. These claims do not prove
        // real remote application or permit release of the local fence.
        use astral_db::unified_governance_fence::{
            lock_all_applied_with_ledger, stage_applied_ack_in_transaction, GovernanceFenceVerifier,
        };
        use astral_types::unified_authorization::{
            FenceAckMaterial, FenceAckPhase, SignedFenceAck,
        };

        let verifier =
            GovernanceFenceVerifier::new(owner.fingerprint(), plan.membership().clone()).unwrap();
        let governance = service.governance_admission_verifier().unwrap();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_gf_member SET node_state='READY',reconciled_digest=? WHERE cluster_id=? AND node_state='ISOLATED'")
            .bind([76_u8; 32].as_slice())
            .bind(plan.membership().cluster_id().as_bytes().as_slice())
            .execute(&mut *tx).await.unwrap();
        for member in plan.membership().members() {
            let row = sqlx::query("SELECT incarnation_id,node_generation,fenced_evidence,fenced_signature FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?")
                .bind(batch.batch_id().as_bytes().as_slice())
                .bind(member.node_id().as_bytes().as_slice())
                .fetch_one(&mut *tx).await.unwrap();
            let incarnation: Vec<u8> = row.try_get("incarnation_id").unwrap();
            let generation: u64 = row.try_get("node_generation").unwrap();
            let evidence: Vec<u8> = row.try_get("fenced_evidence").unwrap();
            let signature: Vec<u8> = row.try_get("fenced_signature").unwrap();
            let fenced = SignedFenceAck {
                material: FenceAckMaterial {
                    cluster_id: plan.membership().cluster_id(),
                    database_fingerprint: owner.fingerprint(),
                    membership_generation: plan.membership().generation(),
                    membership_digest: *plan.membership().digest(),
                    node_id: member.node_id(),
                    incarnation_id: AuthorizationId::from_bytes(incarnation.try_into().unwrap()),
                    node_generation: NonZeroU64::new(generation).unwrap(),
                    batch_id: plan.batch_id(),
                    batch_digest: *plan.batch_digest(),
                    plan_digest: *plan.digest(),
                    phase: FenceAckPhase::Fenced,
                    evidence_digest: evidence.try_into().unwrap(),
                },
                signature: signature.try_into().unwrap(),
            };
            let left = SigningKey::from_bytes(&[51; 32]);
            let right = SigningKey::from_bytes(&[52; 32]);
            let signer = if &left.verifying_key().to_bytes() == member.verification_key() {
                left
            } else {
                right
            };
            assert_eq!(
                &signer.verifying_key().to_bytes(),
                member.verification_key()
            );
            let mut material = fenced.material.clone();
            material.phase = FenceAckPhase::Applied;
            material.evidence_digest = [77; 32];
            let applied = SignedFenceAck {
                signature: signer
                    .sign(&material.signature_message(plan).unwrap())
                    .to_bytes(),
                material,
            };
            stage_applied_ack_in_transaction(
                &mut tx,
                owner,
                plan,
                &request_digest,
                astral_db::unified_governance_fence::SignedFenceAckPair::new(&fenced, &applied),
                astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                    &verifier,
                    &governance,
                ),
                CAPTURE_DEADLINE,
            )
            .await
            .unwrap();
        }
        mark("lock_applied");
        let complete = lock_all_applied_with_ledger(
            &mut tx,
            owner,
            plan,
            &request_digest,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(complete.node_count(), plan.membership().members().len());
        assert_eq!(complete.plan_digest(), plan.digest());
        drop(complete);
        mark("verify_applied");
        let complete = service
            .lock_published_all_applied(&mut tx, plan, &request_digest, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert!(complete.matches(service, plan, &request_digest));
        assert_eq!(complete.message_id(), publication.message_id());
        assert_eq!(complete.node_count(), plan.membership().members().len());
        drop(complete);
        sqlx::query("UPDATE unified_auth_gf_outbox SET wire_sha256=? WHERE batch_id=? AND transition_generation=3")
            .bind([79_u8; 32].as_slice())
            .bind(batch.batch_id().as_bytes().as_slice())
            .execute(&mut *tx).await.unwrap();
        assert!(service
            .lock_published_all_applied(&mut tx, plan, &request_digest, CAPTURE_DEADLINE)
            .await
            .is_err());
        sqlx::query("UPDATE unified_auth_gf_outbox SET wire_sha256=? WHERE batch_id=? AND transition_generation=3")
            .bind(publication.wire_digest().as_slice())
            .bind(batch.batch_id().as_bytes().as_slice())
            .execute(&mut *tx).await.unwrap();
        sqlx::query(
            "UPDATE unified_auth_governance_batch SET admission_signature=? WHERE batch_id=?",
        )
        .bind([78_u8; 64].as_slice())
        .bind(batch.batch_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        assert!(lock_all_applied_with_ledger(
            &mut tx,
            owner,
            plan,
            &request_digest,
            &verifier,
            &governance,
            CAPTURE_DEADLINE,
        )
        .await
        .is_err());
        assert!(service
            .lock_published_all_applied(&mut tx, plan, &request_digest, CAPTURE_DEADLINE)
            .await
            .is_err());
        tx.rollback().await.unwrap();
    }
    mark("restart");
    let recovered_publication = service
        .recover_fence_published(plan, &request_digest, context)
        .await
        .unwrap();
    let restart_observation = service
        .recover_fence_published_after_restart(plan, &request_digest)
        .await
        .unwrap();
    assert_eq!(restart_observation.message_id(), publication.message_id());
    assert_eq!(restart_observation.wire_digest(), publication.wire_digest());
    assert!(service
        .recover_fence_published_after_restart(plan, &[99; 32])
        .await
        .is_err());
    assert!(recovered_publication.matches(service, plan, &request_digest));
    assert_eq!(recovered_publication.message_id(), publication.message_id());
    assert_eq!(
        recovered_publication.wire_digest(),
        publication.wire_digest()
    );
    assert_eq!(
        recovered_publication
            .ledger()
            .ledger()
            .capture()
            .items
            .len(),
        batch.changes().len()
    );
    assert!(service
        .recover_fence_published(plan, &request_digest, &wrong)
        .await
        .is_err());
    assert!(service
        .recover_fence_published(plan, &[99; 32], context)
        .await
        .is_err());
    assert_eq!(applied.notice_id(), publication.message_id());
    assert_eq!(applied.plan_digest(), plan.digest());
    assert!(node.published_content_is_locally_current(apply_service, &applied));
    mark("applied_proof_checks");
    {
        use astral_types::unified_authorization::{
            FenceAckMaterial, FenceAckPhase, SignedFenceAck,
        };
        let node_id = node.node_id();
        let member = plan.membership().member(node_id).unwrap();
        let left = SigningKey::from_bytes(&[51; 32]);
        let right = SigningKey::from_bytes(&[52; 32]);
        let signer = if &left.verifying_key().to_bytes() == member.verification_key() {
            left
        } else {
            right
        };
        let row = sqlx::query("SELECT incarnation_id,node_generation,fenced_evidence,fenced_signature FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?")
            .bind(batch.batch_id().as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
        let incarnation: Vec<u8> = row.try_get("incarnation_id").unwrap();
        let generation: u64 = row.try_get("node_generation").unwrap();
        let evidence: Vec<u8> = row.try_get("fenced_evidence").unwrap();
        let signature: Vec<u8> = row.try_get("fenced_signature").unwrap();
        let fenced = SignedFenceAck {
            material: FenceAckMaterial {
                cluster_id: plan.membership().cluster_id(),
                database_fingerprint: owner.fingerprint(),
                membership_generation: plan.membership().generation(),
                membership_digest: *plan.membership().digest(),
                node_id,
                incarnation_id: AuthorizationId::from_bytes(incarnation.try_into().unwrap()),
                node_generation: NonZeroU64::new(generation).unwrap(),
                batch_id: plan.batch_id(),
                batch_digest: *plan.batch_digest(),
                plan_digest: *plan.digest(),
                phase: FenceAckPhase::Fenced,
                evidence_digest: evidence.try_into().unwrap(),
            },
            signature: signature.try_into().unwrap(),
        };
        assert!(node.published_content_is_locally_current(apply_service, &applied));
        // A legitimate APPLIED row remains readable after publication; an
        // altered signed claim or a pre-publication timestamp must fail.
        {
            use astral_types::unified_authorization::FenceAckPhase;
            let fenced_at: i64 = sqlx::query_scalar(
                "SELECT updated_at FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
            )
            .bind(batch.batch_id().as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
            let published_at: i64 = sqlx::query_scalar(
                "SELECT updated_at FROM unified_auth_gf_barrier WHERE batch_id=?",
            )
            .bind(batch.batch_id().as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
            let mut material = fenced.material.clone();
            material.phase = FenceAckPhase::Applied;
            material.evidence_digest = [92; 32];
            let signature = signer
                .sign(&material.signature_message(plan).unwrap())
                .to_bytes();
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("INSERT INTO unified_auth_gf_ack_history (batch_id,node_id,incarnation_id,node_generation,ack_phase,evidence_digest,signature,recorded_at) VALUES (?,?,?,?,'APPLIED',?,?,?)")
                .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
                .bind(material.incarnation_id.as_bytes().as_slice()).bind(material.node_generation.get())
                .bind(material.evidence_digest.as_slice()).bind(signature.as_slice()).bind(published_at).execute(&mut *tx).await.unwrap();
            sqlx::query("UPDATE unified_auth_gf_participant SET participant_state='APPLIED',applied_evidence=?,applied_signature=?,row_generation=row_generation+1,updated_at=? WHERE batch_id=? AND node_id=?")
                .bind(material.evidence_digest.as_slice()).bind(signature.as_slice()).bind(published_at)
                .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            assert!(service
                .recover_fence_published_after_restart(plan, &request_digest)
                .await
                .is_ok());
            let mut damaged = signature;
            damaged[0] ^= 1;
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=? WHERE batch_id=? AND node_id=? AND ack_phase='APPLIED'")
                .bind(damaged.as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            sqlx::query("UPDATE unified_auth_gf_participant SET applied_signature=? WHERE batch_id=? AND node_id=?")
                .bind(damaged.as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            assert!(service
                .recover_fence_published_after_restart(plan, &request_digest)
                .await
                .is_err());
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("UPDATE unified_auth_gf_ack_history SET signature=?,recorded_at=? WHERE batch_id=? AND node_id=? AND ack_phase='APPLIED'")
                .bind(signature.as_slice()).bind(published_at - 1).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            sqlx::query("UPDATE unified_auth_gf_participant SET applied_signature=?,updated_at=? WHERE batch_id=? AND node_id=?")
                .bind(signature.as_slice()).bind(published_at - 1).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            assert!(service
                .recover_fence_published_after_restart(plan, &request_digest)
                .await
                .is_err());
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("DELETE FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND ack_phase='APPLIED'")
                .bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            sqlx::query("UPDATE unified_auth_gf_participant SET participant_state='FENCED',applied_evidence=NULL,applied_signature=NULL,row_generation=row_generation-1,updated_at=? WHERE batch_id=? AND node_id=?")
                .bind(fenced_at).bind(batch.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
        }
    }
    assert!(local_fence
        .observe(&[
            policy_engine::unified_request_fence::LocalFenceScope::Card {
                tenant: batch.target_tenant_id(),
                card: target_card,
            }
        ])
        .is_err());
    assert!(local_fence
        .observe(&[
            policy_engine::unified_request_fence::LocalFenceScope::Card {
                tenant: batch.target_tenant_id(),
                card: id(),
            }
        ])
        .is_ok());
    let saved: Vec<u8> = sqlx::query_scalar("SELECT wire_sha256 FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=3")
        .bind(batch.batch_id().as_bytes().as_slice()).fetch_one(pool).await.unwrap();
    mark("damage_checks");
    let mut altered = saved.clone();
    altered[0] ^= 1;
    sqlx::query("UPDATE unified_auth_gf_outbox SET wire_sha256=? WHERE batch_id=? AND transition_generation=3")
        .bind(&altered).bind(batch.batch_id().as_bytes().as_slice()).execute(pool).await.unwrap();
    assert!(service
        .reconcile_fence_published(plan, batch, &request_digest, context)
        .await
        .is_err());
    assert!(service
        .recover_fence_published(plan, &request_digest, context)
        .await
        .is_err());
    sqlx::query("UPDATE unified_auth_gf_outbox SET wire_sha256=? WHERE batch_id=? AND transition_generation=3")
        .bind(&saved).bind(batch.batch_id().as_bytes().as_slice()).execute(pool).await.unwrap();
    assert!(service
        .reconcile_fence_published(plan, batch, &request_digest, context)
        .await
        .is_ok());

    assert_eq!(
        unroutable.calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        service
            .reconcile_fence_delivery(&attempt, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        FenceDeliveryState::RetryScheduled
    );
    // Advance only this disposable fixture's retry availability.
    sqlx::query("UPDATE unified_auth_gf_outbox SET available_at=1 WHERE message_id=?")
        .bind(attempt.message_id().as_bytes().as_slice())
        .execute(pool)
        .await
        .unwrap();
    mark("delivery_retry");
    let proof = service
        .reconcile_fence_published(plan, batch, &request_digest, context)
        .await
        .unwrap();
    let next = service
        .published_notice_delivery(
            FenceNoticeContext::new(plan, batch, context),
            &proof,
            1,
            FenceDeliveryLease::new(id(), id(), Duration::from_secs(60)),
        )
        .unwrap();
    mark("confirm_delivery");
    let confirmed = FakeGovernanceTransport {
        outcome: GovernanceFencePublishOutcome::Confirmed,
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    assert_eq!(
        service
            .dispatch_fence_notice(&next, &confirmed, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        FenceDeliveryState::BrokerConfirmed
    );
    assert_eq!(
        service
            .reconcile_fence_delivery(&next, CAPTURE_DEADLINE)
            .await
            .unwrap(),
        FenceDeliveryState::BrokerConfirmed
    );
    assert!(service
        .reconcile_fence_delivery(&attempt, CAPTURE_DEADLINE)
        .await
        .is_err());
    assert_eq!(confirmed.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    local_fence.isolate().unwrap();
    assert!(!node.published_content_is_locally_current(apply_service, &applied));
    assert!(!node.advanced_prepare_is_current(&duplicate));
}

async fn bind_fenced_reconcile(
    service: &UnifiedBootstrapSelfAuthority,
    original: &astral_trustgraph::service::unified_bootstrap_authority::TrustedUnifiedGovernanceRequest,
    body: &[u8],
) -> astral_trustgraph::service::unified_bootstrap_authority::TrustedUnifiedGovernanceRequest {
    use astral_common::unified_gateway::UNIFIED_GOVERNANCE_RECONCILE_PATH;
    let mut context = original.request().gateway().context().clone();
    context.path_and_query = UNIFIED_GOVERNANCE_RECONCILE_PATH.into();
    context.body_digest = unified_gateway_body_digest(body);
    context.issued_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let actual = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: UNIFIED_GOVERNANCE_RECONCILE_PATH,
        body,
        operation_id: context.operation_id,
    };
    service
        .bind_governance_reconcile(&headers, &actual)
        .await
        .unwrap()
        .with_fixture_submission(original)
        .unwrap()
}
