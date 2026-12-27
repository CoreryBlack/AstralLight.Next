//! Combined session, source and publication reads on disposable MySQL.

use std::{num::NonZeroU64, time::Duration};

use astral_common::unified_gateway::{
    prepare_unified_authorization_request, sign_unified_gateway_context,
    unified_gateway_body_digest, verify_unified_gateway_context, ObservedGatewayRequest,
    UnifiedGatewayContext, UnifiedTargetCandidate, VerifiedUnifiedGatewayContext,
};
use astral_db::{
    unified_candidate::{
        capture_card_candidates, lock_governance_binding_candidates, CandidateDependencyBuildError,
        CaptureBudget, CaptureCoverage, CaptureError, GovernanceBindingLockError,
        GovernanceDelegationCaptureRequest,
    },
    unified_deny_audit::UnifiedPolicyAuditedRepository,
    unified_publication::PublicationReadAuthority,
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
    unified_snapshot::{
        capture_unified_snapshot_candidate, compare_bound_candidate_evaluations,
        BoundCandidateError, UnifiedCandidatePolicyRepository, UnifiedSnapshotError,
        UnifiedSnapshotLimits,
    },
};
use astral_types::unified_authorization::{
    binding_confirmation_set_digest, canonical_rule_set_version_bytes, rule_set_version_digest,
    AuthorizationId, BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity,
    ExpectedBindingSet, ExpectedRuleSet, GovernanceAction, GovernanceBatch, GovernanceDraft,
    IntegrityCheckedRuleSetVersion, OwnerScope, PreparedGovernanceChange,
    PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind, RuleEffect,
    RuleSetChangeConfirmationRecord, TenantScope, ValidityWindow,
};
use policy_engine::unified_governance::{
    plan_binding_sequence, plan_governance_rule_impacts, DelegationCoverageCandidate,
    OverlayClassificationCandidate, RuleImpactSide,
};
use policy_engine::unified_rules::{
    CandidateFreshness, CandidateOutcome, CandidateRequest, CandidateTarget,
};
use policy_engine::{
    PolicyEngine, UnifiedCaptureNonce, UnifiedEvidenceCoverage, UnifiedPendingReason,
    UnifiedPolicyDecision, UnifiedPolicyRepository,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySqlPool};
use uuid::Uuid;

use super::{actor, id, isolated_pool, CAPTURE_DEADLINE};

#[path = "bootstrap_authority.rs"]
mod bootstrap_authority;
#[cfg(unix)]
#[path = "case_3a.rs"]
mod case_3a;
#[path = "database_clock.rs"]
mod database_clock;
// Diagnostic only. The service owns the monotonic deadline and the decision.
#[track_caller]
fn governance_phase_failed(phase: &str, issued_at_ms: i64, error: impl std::fmt::Debug) -> ! {
    let age_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|now| now.as_millis() as i128 - i128::from(issued_at_ms));
    panic!("{phase} failed: {error:?}, signed request age_ms={age_ms:?}, fixture window_ms=60000. Run the full workflow near MySQL. Reconcile unknown outcomes before retrying.");
}

#[path = "governance_grant.rs"]
mod governance_grant;
#[path = "governance_recovery.rs"]
mod governance_recovery;
#[path = "governance_version.rs"]
mod governance_version;
#[path = "identity_content_capture.rs"]
mod identity_content_capture;
#[path = "identity_creation_schema.rs"]
mod identity_creation_schema;
#[path = "phase_probe.rs"]
mod phase_probe;
#[path = "ruleset_fixture.rs"]
pub(super) mod ruleset_fixture;
#[path = "sdk_business_operation.rs"]
mod sdk_business_operation;
#[cfg(feature = "sdk-mapping-test-support")]
#[path = "sdk_mapping_governance.rs"]
mod sdk_mapping_governance;
#[path = "sdk_policy.rs"]
pub(crate) mod sdk_policy;
#[path = "tenant_relation.rs"]
mod tenant_relation;

struct Fixture {
    identity: CandidateIdentity,
    token_id: AuthorizationId,
    binding: AuthorizationId,
    rule_set: AuthorizationId,
    confirmer: AuthorizationId,
    resource: String,
    gateway: VerifiedUnifiedGatewayContext,
    anchors: Vec<PublicationBootstrapAnchor>,
}

// Observe the specific blocked bootstrap read in this disposable schema.
// The order of its SELECT columns is not part of the snapshot contract.
async fn wait_for_publication_reader(
    pool: &MySqlPool,
    timeout: Duration,
) -> Result<(), tokio::time::error::Elapsed> {
    tokio::time::timeout(timeout, async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.PROCESSLIST
                 WHERE DB=DATABASE() AND ID<>CONNECTION_ID() AND STATE LIKE 'Waiting%lock%'
                 AND INFO LIKE 'SELECT %' AND LOCATE('initial_source_generation', INFO)>0
                 AND LOCATE('FROM unified_auth_publication_bootstrap ', INFO)>0",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
}

fn limits() -> UnifiedSnapshotLimits {
    UnifiedSnapshotLimits {
        max_bindings: 8,
        max_scopes: 2,
        max_revisions: 2,
        max_events: 2,
        max_batches: 2,
        max_batch_items: 2,
        timeout: Duration::from_secs(30),
    }
}

fn authority() -> PublicationReadAuthority {
    PublicationReadAuthority::new(
        std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap()
}

fn verify(context: UnifiedGatewayContext) -> VerifiedUnifiedGatewayContext {
    let request = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: "/main/api/v1/test",
        body: b"",
        operation_id: None,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    verify_unified_gateway_context(
        &[42; 32], context, &signature, &request, 100_000, 30_000, 1024,
    )
    .unwrap()
}

async fn install_anchor(pool: &MySqlPool, anchor: &PublicationBootstrapAnchor) {
    let scope = anchor.scope();
    let kind = match scope.kind {
        PublicationScopeKind::CardBindings => "CARD_BINDING_CHANGED",
        PublicationScopeKind::SharedRuleSet => "RULE_SET_VERSION_CHANGED",
    };
    let boundary = anchor.boundary();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_publication_bootstrap (bootstrap_id,tenant_id,event_kind,aggregate_id,initial_source_generation,artifact_hash,initial_commitment,approval_digest,evidence_reference,created_at) VALUES (?,?,?,?,1,?,?,?,?,?)")
        .bind(anchor.bootstrap_id().as_bytes().as_slice()).bind(scope.tenant_id.as_bytes().as_slice()).bind(kind)
        .bind(scope.aggregate_id.as_bytes().as_slice()).bind(boundary.artifact_hash.as_slice())
        .bind(boundary.commitment_hash.as_slice()).bind(anchor.approval_digest().as_slice()).bind(anchor.evidence_reference()).bind(anchor.created_at()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_atomic_scope_head (tenant_id,event_kind,aggregate_id,publication_revision,source_generation,artifact_hash,commitment_hash) VALUES (?,?,?,1,1,?,?)")
        .bind(scope.tenant_id.as_bytes().as_slice()).bind(kind).bind(scope.aggregate_id.as_bytes().as_slice())
        .bind(boundary.artifact_hash.as_slice()).bind(boundary.commitment_hash.as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

async fn fixture(pool: &MySqlPool) -> Fixture {
    fixture_with_descendants(pool, false).await
}

async fn fixture_with_descendants(pool: &MySqlPool, descendants: bool) -> Fixture {
    fixture_with_effect(pool, descendants, "ALLOW").await
}

async fn fixture_with_effect(pool: &MySqlPool, descendants: bool, effect: &str) -> Fixture {
    let resource = format!("r{}", Uuid::new_v4().simple());
    fixture_with_resource_and_effect(pool, descendants, effect, resource).await
}

async fn fixture_with_resource_and_effect(
    pool: &MySqlPool,
    descendants: bool,
    effect: &str,
    resource: String,
) -> Fixture {
    fixture_with_rule(pool, descendants, effect, resource, "read").await
}

async fn fixture_with_rule(
    pool: &MySqlPool,
    descendants: bool,
    effect: &str,
    resource: String,
    action: &str,
) -> Fixture {
    fixture_with_rules(pool, descendants, effect, resource, &[action], false).await
}

async fn fixture_with_rules(
    pool: &MySqlPool,
    descendants: bool,
    effect: &str,
    resource: String,
    actions: &[&str],
    all_owners: bool,
) -> Fixture {
    fixture_with_registered_rules(
        pool,
        descendants,
        effect,
        resource,
        actions,
        actions,
        all_owners,
    )
    .await
}

async fn fixture_with_registered_rules(
    pool: &MySqlPool,
    descendants: bool,
    effect: &str,
    resource: String,
    actions: &[&str],
    registered_actions: &[&str],
    all_owners: bool,
) -> Fixture {
    fixture_with_recovery_option(
        pool,
        descendants,
        effect,
        resource,
        actions,
        registered_actions,
        FixtureOptions {
            all_owners,
            sdk_recovery: false,
        },
    )
    .await
}

struct FixtureOptions {
    all_owners: bool,
    sdk_recovery: bool,
}

async fn fixture_with_recovery_option(
    pool: &MySqlPool,
    descendants: bool,
    effect: &str,
    resource: String,
    actions: &[&str],
    registered_actions: &[&str],
    options: FixtureOptions,
) -> Fixture {
    let FixtureOptions {
        all_owners,
        sdk_recovery,
    } = options;
    assert!(matches!(effect, "ALLOW" | "DENY"));
    assert!(!actions.is_empty());
    assert!(actions
        .iter()
        .all(|action| registered_actions.contains(action)));
    let identity = actor();
    let token_id = id();
    let session = id();
    let family = id();
    let binding = id();
    let rule_set = id();
    let confirmer = id();
    let token_digest: [u8; 32] = Sha256::digest(Uuid::new_v4().as_bytes()).into();
    let version = b"v1";
    let timestamp = b"100";
    let scope = if descendants {
        "self+descendants"
    } else {
        "self"
    };
    let action = actions[0];
    let content = if all_owners || actions.len() != 1 || sdk_recovery {
        let mut rules: Vec<_> = actions
            .iter()
            .enumerate()
            .map(|(index, action)| {
                serde_json::json!({
                    "ruleId": format!("rule-{index}"), "resource": resource, "action": action,
                    "effect": effect, "ownerScope": if all_owners { "all" } else { "self" },
                    "tenantScope": scope,
                })
            })
            .collect();
        if sdk_recovery {
            rules.push(serde_json::json!({
                "ruleId": "sdk-recovery", "resource": "sdk_business_operation", "action": "read",
                "effect": effect, "ownerScope": "self", "tenantScope": "self",
            }));
        }
        serde_json::to_vec(&serde_json::json!({"rules": rules})).unwrap()
    } else if descendants {
        format!(r#"{{"rules":[{{"ruleId":"one","resource":"{resource}","action":"{action}","effect":"{effect}","tenantScope":"{scope}"}}]}}"#)
            .into_bytes()
    } else {
        format!(r#"{{"rules":[{{"ruleId":"one","resource":"{resource}","action":"{action}","effect":"{effect}"}}]}}"#)
            .into_bytes()
    };
    let hash_input = canonical_rule_set_version_bytes(version, &content, timestamp);
    let hash = rule_set_version_digest(version, &content, timestamp);
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_registry_head (singleton_id,generation) VALUES (1,1) ON DUPLICATE KEY UPDATE generation=generation").execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant_tree_head (singleton_id,generation) VALUES (1,1) ON DUPLICATE KEY UPDATE generation=generation").execute(&mut *tx).await.unwrap();
    sqlx::query(
        "INSERT INTO unified_auth_resource (resource_type,registration_state) VALUES (?,'ACTIVE') ON DUPLICATE KEY UPDATE resource_type=resource_type",
    )
    .bind(&resource)
    .execute(&mut *tx)
    .await
    .unwrap();
    for action in registered_actions {
        sqlx::query(
            "INSERT INTO unified_auth_resource_action (resource_type,action_code) VALUES (?,?) ON DUPLICATE KEY UPDATE action_code=action_code",
        )
        .bind(&resource)
        .bind(action)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    if sdk_recovery {
        sqlx::query("INSERT INTO unified_auth_resource (resource_type,registration_state) VALUES ('sdk_business_operation','ACTIVE') ON DUPLICATE KEY UPDATE resource_type=resource_type")
            .execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_resource_action (resource_type,action_code) VALUES ('sdk_business_operation','read') ON DUPLICATE KEY UPDATE action_code=action_code")
            .execute(&mut *tx).await.unwrap();
    }
    for user in [identity.user_id, confirmer] {
        sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
            .bind(user.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(identity.tenant_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')").bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)").bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    let credential = super::insert_credential(&mut tx, identity.user_id).await;
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',400)").bind(family.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,8,9,'ACTIVE',450)").bind(session.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(credential.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',500)").bind(token_id.as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(token_digest.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)").bind(rule_set.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).bind(version.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)").bind(rule_set.as_bytes().as_slice()).bind(version.as_slice()).bind(&content).bind(timestamp.as_slice()).bind(&hash_input).bind(hash.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope) VALUES (?,?,?,'BASE',?,?)").bind(binding.as_bytes().as_slice()).bind(identity.user_card_id.as_bytes().as_slice()).bind(rule_set.as_bytes().as_slice()).bind(if all_owners { "ALL" } else { "SELF" }).bind(if descendants { "SELF_AND_DESCENDANTS" } else { "SELF" }).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_binding_confirmation (confirmation_id,binding_id,rule_set_id,version_bytes,confirmer_user_id,scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?,?)").bind(id().as_bytes().as_slice()).bind(binding.as_bytes().as_slice()).bind(rule_set.as_bytes().as_slice()).bind(version.as_slice()).bind(confirmer.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(timestamp.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)").bind(id().as_bytes().as_slice()).bind(rule_set.as_bytes().as_slice()).bind(version.as_slice()).bind(confirmer.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(timestamp.as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let gateway = verify(UnifiedGatewayContext {
        identity,
        session_id: session,
        session_generation: NonZeroU64::new(8).unwrap(),
        session_epoch: NonZeroU64::new(9).unwrap(),
        token_id,
        family_id: family,
        token_expires_at: 500,
        token_digest,
        audience: "trustgraph".into(),
        method: "GET".into(),
        path_and_query: "/main/api/v1/test".into(),
        body_digest: unified_gateway_body_digest(b""),
        operation_id: None,
        issued_at_ms: 100_000,
    });
    let captured = capture_card_candidates(
        pool,
        identity,
        200,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let projection = captured.projection_candidate(200).unwrap();
    let anchors = vec![
        PublicationBootstrapAnchor::prepare(
            PublicationScope {
                tenant_id: identity.tenant_id,
                aggregate_id: identity.user_card_id,
                kind: PublicationScopeKind::CardBindings,
            },
            id(),
            projection.relation_hash,
            [21; 32],
            b"isolated-only".to_vec(),
            100,
        )
        .unwrap(),
        PublicationBootstrapAnchor::prepare(
            PublicationScope {
                tenant_id: identity.tenant_id,
                aggregate_id: rule_set,
                kind: PublicationScopeKind::SharedRuleSet,
            },
            id(),
            projection.shared_rule_sets[0].facts_hash,
            [22; 32],
            b"isolated-only".to_vec(),
            100,
        )
        .unwrap(),
    ];
    for anchor in &anchors {
        install_anchor(pool, anchor).await;
    }
    Fixture {
        identity,
        token_id,
        binding,
        rule_set,
        confirmer,
        resource,
        gateway,
        anchors,
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn access_session_lock_fences_revocation_rotation_and_expiry() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let locked = lock_access_session_candidate(&mut tx, &owner, &f.gateway, 200, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(locked.observed_at(), 200);
    assert_eq!(locked.dependency().coverage, CaptureCoverage::Unknown);
    assert_eq!(locked.dependency().dependency.valid_until, 400);

    let family_id = f.gateway.context().family_id;
    let session_id = f.gateway.context().session_id;
    let token_id = f.token_id;
    let family_pool = pool.clone();
    let family_update = tokio::spawn(async move {
        sqlx::query(
            "UPDATE unified_auth_session_family SET family_state='REVOKED' WHERE family_id=?",
        )
        .bind(family_id.as_bytes().as_slice())
        .execute(&family_pool)
        .await
    });
    let session_pool = pool.clone();
    let session_update = tokio::spawn(async move {
        sqlx::query("UPDATE unified_auth_session SET session_epoch=10 WHERE session_id=?")
            .bind(session_id.as_bytes().as_slice())
            .execute(&session_pool)
            .await
    });
    let token_pool = pool.clone();
    let token_update = tokio::spawn(async move {
        sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE token_id=?")
            .bind(token_id.as_bytes().as_slice())
            .execute(&token_pool)
            .await
    });
    let observed_waits = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND (trx_query LIKE 'UPDATE unified_auth_%' OR trx_query LIKE 'UPDATE memory_%')",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok();
    tx.rollback().await.unwrap();
    drop(connection);
    let family_result = family_update.await.unwrap().unwrap();
    let session_result = session_update.await.unwrap().unwrap();
    let token_result = token_update.await.unwrap().unwrap();
    assert!(
        observed_waits,
        "not all three session facts reached lock wait"
    );
    assert_eq!(family_result.rows_affected(), 1);
    assert_eq!(session_result.rows_affected(), 1);
    assert_eq!(token_result.rows_affected(), 1);

    // Restore only test fixture state so each invalid condition is isolated.
    sqlx::query("UPDATE unified_auth_session_family SET family_state='ACTIVE' WHERE family_id=?")
        .bind(family_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE unified_auth_session SET session_epoch=9 WHERE session_id=?")
        .bind(session_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        lock_access_session_candidate(&mut tx, &owner, &f.gateway, 200, CAPTURE_DEADLINE).await,
        Err(SessionCandidateError::Inactive)
    ));
    tx.rollback().await.unwrap();
    sqlx::query("UPDATE unified_auth_access_token SET token_state='ACTIVE' WHERE token_id=?")
        .bind(token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut changed = f.gateway.context().clone();
    changed.session_epoch = NonZeroU64::new(10).unwrap();
    let changed = verify(changed);
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        lock_access_session_candidate(&mut tx, &owner, &changed, 200, CAPTURE_DEADLINE).await,
        Err(SessionCandidateError::Invalid)
    ));
    tx.rollback().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        lock_access_session_candidate(&mut tx, &owner, &f.gateway, 500, CAPTURE_DEADLINE).await,
        Err(SessionCandidateError::Inactive)
    ));
    tx.rollback().await.unwrap();
    let wrong_authority =
        PublicationReadAuthority::new(id(), std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
            .unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        lock_access_session_candidate(&mut tx, &wrong_authority, &f.gateway, 200, CAPTURE_DEADLINE)
            .await,
        Err(SessionCandidateError::AuthorityUnavailable)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn actor_policy_scope_locks_source_confirmations_and_publication_heads() {
    use astral_db::unified_candidate::{lock_actor_policy_scope, GovernanceBindingLockError};

    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    // A scheduled future removal still applies to the current actor policy.
    sqlx::query("UPDATE memory_card_rule_set_binding SET removed_at=UNIX_TIMESTAMP()+600,removed_by=? WHERE binding_id=?")
        .bind(f.confirmer.as_bytes().as_slice()).bind(f.binding.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    {
        let locked = lock_actor_policy_scope(&mut tx, &owner, f.identity, CAPTURE_DEADLINE)
            .await
            .unwrap();
        assert_eq!(locked.actor(), f.identity);
        assert_eq!(locked.rule_sets(), &[f.rule_set]);
    }
    let pool1 = pool.clone();
    let rule_set = f.rule_set;
    let rules = tokio::spawn(async move {
        sqlx::query("UPDATE memory_rule_set SET generation=generation+1 WHERE rule_set_id=?")
            .bind(rule_set.as_bytes().as_slice())
            .execute(&pool1)
            .await
    });
    let pool2 = pool.clone();
    let registry = tokio::spawn(async move {
        sqlx::query(
            "UPDATE unified_auth_registry_head SET generation=generation+1 WHERE singleton_id=1",
        )
        .execute(&pool2)
        .await
    });
    let pool3 = pool.clone();
    let binding = f.binding;
    let confirmation = tokio::spawn(async move {
        sqlx::query(
            "UPDATE memory_binding_confirmation SET scope_bytes='changed' WHERE binding_id=?",
        )
        .bind(binding.as_bytes().as_slice())
        .execute(&pool3)
        .await
    });
    let pool4 = pool.clone();
    let tenant = f.identity.tenant_id;
    let card = f.identity.user_card_id;
    let head = tokio::spawn(async move {
        sqlx::query_scalar::<_, u64>("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? FOR UPDATE")
            .bind(tenant.as_bytes().as_slice()).bind(card.as_bytes().as_slice()).fetch_one(&pool4).await
    });
    let waited = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let waiting: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND ((trx_query LIKE 'UPDATE unified_auth_%' OR trx_query LIKE 'UPDATE memory_%') OR trx_query LIKE 'SELECT source_generation FROM unified_auth_atomic_scope_head%')")
                .fetch_one(&pool).await.unwrap();
            if waiting >= 4 { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.is_ok();
    tx.rollback().await.unwrap();
    drop(connection);
    assert_eq!(rules.await.unwrap().unwrap().rows_affected(), 1);
    assert_eq!(registry.await.unwrap().unwrap().rows_affected(), 1);
    assert_eq!(confirmation.await.unwrap().unwrap().rows_affected(), 1);
    assert_eq!(head.await.unwrap().unwrap(), 1);
    assert!(
        waited,
        "source, confirmation and publication updates must wait on the same transaction"
    );

    let mut wrong = f.identity;
    wrong.user_id = id();
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        lock_actor_policy_scope(&mut tx, &owner, wrong, CAPTURE_DEADLINE).await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn candidate_database_read_enters_policy_engine_but_never_grants_without_proof() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let bound = prepare_unified_authorization_request(
        &f.gateway,
        &f.resource,
        "read",
        UnifiedTargetCandidate::TypeOnly,
    )
    .unwrap();
    let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
    let repo =
        UnifiedCandidatePolicyRepository::new(&pool, &owner, &bound, &f.anchors, 200, limits())
            .unwrap();
    let nonce = UnifiedCaptureNonce::from_bytes([1; 16]).unwrap();
    let actual = repo.capture(&request, nonce).await.unwrap();
    assert!(matches!(
        actual.coverage(),
        UnifiedEvidenceCoverage::Unknown
    ));
    assert!(matches!(
        PolicyEngine::new().evaluate(&request, &repo).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete
        }
    ));
    let audited =
        UnifiedPolicyAuditedRepository::new(&repo, &pool, &owner, CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        PolicyEngine::new().evaluate(&request, &audited).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete
        }
    ));
    let audit_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(request.audit_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audit_rows, 0);
    let other = prepare_unified_authorization_request(
        &f.gateway,
        &f.resource,
        "write",
        UnifiedTargetCandidate::TypeOnly,
    )
    .unwrap()
    .policy_request(id(), CAPTURE_DEADLINE)
    .unwrap();
    assert!(repo.capture(&other, nonce).await.is_err());
    assert!(audited.capture(&other, nonce).await.is_err());
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn database_rejects_invalid_removal_and_revocation_markers() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    for (statement, target) in [
        (
            "UPDATE memory_card_rule_set_binding SET removed_at=0,removed_by=? WHERE binding_id=?",
            f.binding,
        ),
        (
            "UPDATE memory_card_rule_set_binding SET removed_at=NULL,removed_by=? WHERE binding_id=?",
            f.binding,
        ),
        (
            "UPDATE memory_binding_confirmation SET revoked_at=0,revoked_by=? WHERE binding_id=?",
            f.binding,
        ),
        (
            "UPDATE memory_rule_set_change_confirmation SET revoked_at=0,revoked_by=? WHERE rule_set_id=?",
            f.rule_set,
        ),
    ] {
        let error = sqlx::query(statement)
            .bind(f.confirmer.as_bytes().as_slice())
            .bind(target.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            sqlx::Error::Database(ref error) if error
                .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                .is_some_and(|database| database.number() == 3819)
        ));
    }
    let mut tx = pool.begin().await.unwrap();
    for (statement, target) in [
        (
            "UPDATE memory_card_rule_set_binding SET removed_at=100,removed_by=? WHERE binding_id=?",
            f.binding,
        ),
        (
            "UPDATE memory_binding_confirmation SET revoked_at=100,revoked_by=? WHERE binding_id=?",
            f.binding,
        ),
        (
            "UPDATE memory_rule_set_change_confirmation SET revoked_at=100,revoked_by=? WHERE rule_set_id=?",
            f.rule_set,
        ),
    ] {
        assert_eq!(
            sqlx::query(statement)
                .bind(f.confirmer.as_bytes().as_slice())
                .bind(target.as_bytes().as_slice())
                .execute(&mut *tx)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    }
    tx.rollback().await.unwrap();

    sqlx::query(
        "UPDATE memory_card_rule_set_binding SET removed_at=300,removed_by=? WHERE binding_id=?",
    )
    .bind(f.confirmer.as_bytes().as_slice())
    .bind(f.binding.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        capture_unified_snapshot_candidate(
            &pool,
            &authority(),
            &f.gateway,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Conflict)
    ));
    sqlx::query("UPDATE memory_card_rule_set_binding SET removed_at=NULL,removed_by=NULL WHERE binding_id=?")
        .bind(f.binding.as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query(
        "UPDATE memory_binding_confirmation SET revoked_at=300,revoked_by=? WHERE binding_id=?",
    )
    .bind(f.confirmer.as_bytes().as_slice())
    .bind(f.binding.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        capture_unified_snapshot_candidate(
            &pool,
            &authority(),
            &f.gateway,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Incomplete)
    ));
    sqlx::query(
        "UPDATE memory_binding_confirmation SET revoked_at=NULL,revoked_by=NULL WHERE binding_id=?",
    )
    .bind(f.binding.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE memory_rule_set_change_confirmation SET revoked_at=300,revoked_by=? WHERE rule_set_id=?")
        .bind(f.confirmer.as_bytes().as_slice()).bind(f.rule_set.as_bytes().as_slice()).execute(&pool).await.unwrap();
    assert!(matches!(
        capture_unified_snapshot_candidate(
            &pool,
            &authority(),
            &f.gateway,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Incomplete)
    ));
    sqlx::query("UPDATE memory_rule_set_change_confirmation SET revoked_at=NULL,revoked_by=NULL WHERE rule_set_id=?")
        .bind(f.rule_set.as_bytes().as_slice()).execute(&pool).await.unwrap();
    for (statement, target) in [
        (
            "UPDATE memory_binding_confirmation SET confirmed_at_bytes=? WHERE binding_id=?",
            f.binding,
        ),
        (
            "UPDATE memory_rule_set_change_confirmation SET confirmed_at_bytes=? WHERE rule_set_id=?",
            f.rule_set,
        ),
    ] {
        for invalid in [b"201".as_slice(), b"01".as_slice()] {
            sqlx::query(statement)
                .bind(invalid)
                .bind(target.as_bytes().as_slice())
                .execute(&pool)
                .await
                .unwrap();
            assert!(matches!(
                capture_unified_snapshot_candidate(
                    &pool,
                    &authority(),
                    &f.gateway,
                    &f.anchors,
                    200,
                    limits()
                )
                .await,
                Err(UnifiedSnapshotError::Incomplete)
            ));
        }
        sqlx::query(statement)
            .bind(b"100".as_slice())
            .bind(target.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
    for (statement, reset, target) in [
        (
            "UPDATE memory_binding_confirmation SET revoked_at=99,revoked_by=? WHERE binding_id=?",
            "UPDATE memory_binding_confirmation SET revoked_at=NULL,revoked_by=NULL WHERE binding_id=?",
            f.binding,
        ),
        (
            "UPDATE memory_rule_set_change_confirmation SET revoked_at=99,revoked_by=? WHERE rule_set_id=?",
            "UPDATE memory_rule_set_change_confirmation SET revoked_at=NULL,revoked_by=NULL WHERE rule_set_id=?",
            f.rule_set,
        ),
    ] {
        sqlx::query(statement)
            .bind(f.confirmer.as_bytes().as_slice())
            .bind(target.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            capture_unified_snapshot_candidate(
                &pool,
                &authority(),
                &f.gateway,
                &f.anchors,
                200,
                limits()
            )
            .await,
            Err(UnifiedSnapshotError::Incomplete)
        ));
        sqlx::query(reset)
            .bind(target.as_bytes().as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn governance_impact_scan_includes_expired_unconfirmed_bindings() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let extra_user = id();
    let extra_card = id();
    let extra_binding = id();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(extra_user.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(extra_card.as_bytes().as_slice()).bind(extra_user.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,valid_from,valid_until,owner_scope,tenant_scope) VALUES (?,?,?,'BASE',1,100,'SELF','SELF')")
        .bind(extra_binding.as_bytes().as_slice()).bind(extra_card.as_bytes().as_slice()).bind(f.rule_set.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let captured =
        capture_unified_snapshot_candidate(&pool, &owner, &f.gateway, &f.anchors, 200, limits())
            .await
            .unwrap();
    let set = captured.source().rules.rule_sets.get(&f.rule_set).unwrap();
    let current = set.current_version.as_ref().unwrap();
    let before = ExpectedRuleSet {
        rule_set_id: f.rule_set,
        generation: set.generation.unwrap(),
        current_version: current.version.clone(),
        current_hash: current.hash.clone().try_into().unwrap(),
    };
    let content = br#"{"rules":[]}"#;
    let version_name = b"impact-v2";
    let timestamp = b"200";
    let canonical = canonical_rule_set_version_bytes(version_name, content, timestamp);
    let digest = rule_set_version_digest(version_name, content, timestamp);
    let version = IntegrityCheckedRuleSetVersion::verify(
        version_name,
        content,
        timestamp,
        &canonical,
        &digest,
    )
    .unwrap();
    let operation = id();
    let change = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: operation,
        message_id: id(),
        actor: CandidateIdentity {
            user_id: f.confirmer,
            identity_card_id: id(),
            user_card_id: id(),
            tenant_id: f.identity.tenant_id,
        },
        target_tenant_id: f.identity.tenant_id,
        expected_rule_set: Some(before),
        expected_binding_set: None,
        action: GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: f.rule_set,
            version,
            confirmation: RuleSetChangeConfirmationRecord {
                confirmation_id: id(),
                rule_set_id: f.rule_set,
                version: version_name.to_vec(),
                confirmer_user_id: f.confirmer,
                affected_scope: b"scope".to_vec(),
                operation_id: operation.as_bytes().to_vec(),
                confirmed_at: timestamp.to_vec(),
                revocation: None,
            },
        },
    })
    .unwrap();
    let batch = GovernanceBatch::prepare(id(), vec![change]).unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let versions = sets.versions().to_vec();
    let mut confirmations = sets
        .lock_binding_confirmations(&owner, &batch, 200, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let impacts = confirmations
        .lock_affected_bindings(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let affected = impacts.steps()[0].affected();
    assert_eq!(affected.len(), 2);
    assert!(affected.iter().any(|row| row.binding_id == f.binding));
    assert!(affected
        .iter()
        .any(|row| row.binding_id == extra_binding && row.beneficiary_user_id == extra_user));
    let rule_impacts = plan_governance_rule_impacts(&batch, impacts.steps(), &versions).unwrap();
    assert!(rule_impacts.matches_inputs(&batch, impacts.steps()));
    assert_eq!(rule_impacts.impacts().len(), 2);
    assert!(rule_impacts.impacts().iter().all(|row| {
        row.side() == RuleImpactSide::Before && row.rule().effect == RuleEffect::Allow
    }));
    assert!(rule_impacts.impacts().iter().any(|row| {
        row.binding().binding_id == extra_binding
            && row.binding().validity
                == Some(ValidityWindow {
                    from: Some(1),
                    until: Some(100),
                })
    }));
    drop(impacts);
    drop(confirmations);
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);

    sqlx::query(
        "UPDATE memory_card_rule_set_binding SET removed_at=300,removed_by=? WHERE binding_id=?",
    )
    .bind(f.confirmer.as_bytes().as_slice())
    .bind(extra_binding.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let mut confirmations = sets
        .lock_binding_confirmations(&owner, &batch, 200, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        confirmations
            .lock_affected_bindings(&owner, &batch, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(confirmations);
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);
    sqlx::query("UPDATE memory_card_rule_set_binding SET removed_at=NULL,removed_by=NULL WHERE binding_id=?")
        .bind(extra_binding.as_bytes().as_slice()).execute(&pool).await.unwrap();

    let foreign_tenant = id();
    let foreign_card = id();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(foreign_tenant.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(foreign_card.as_bytes().as_slice()).bind(extra_user.as_bytes().as_slice()).bind(foreign_tenant.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope) VALUES (?,?,?,'BASE','SELF','SELF')")
        .bind(id().as_bytes().as_slice()).bind(foreign_card.as_bytes().as_slice()).bind(f.rule_set.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let mut confirmations = sets
        .lock_binding_confirmations(&owner, &batch, 200, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        confirmations
            .lock_affected_bindings(&owner, &batch, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(confirmations);
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();

    // A card-only removal needs its own before-image, not every other
    // consumer of the shared rule set (including the foreign tenant above).
    let before_binding = captured.source().bindings[0].clone();
    let confirmations = captured
        .source()
        .rules
        .binding_confirmations
        .get(&before_binding.binding_id)
        .unwrap();
    let confirmation_digest =
        binding_confirmation_set_digest(before_binding.binding_id, f.rule_set, confirmations)
            .unwrap();
    let binding_set = captured.source().binding_set_candidate().unwrap();
    let remove = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(),
        message_id: id(),
        actor: batch.changes()[0].draft().actor,
        target_tenant_id: f.identity.tenant_id,
        expected_rule_set: batch.changes()[0].draft().expected_rule_set.clone(),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: f.identity.user_card_id,
            generation: binding_set.candidate.generation,
        }),
        action: GovernanceAction::UnbindRuleSet {
            beneficiary_user_id: f.identity.user_id,
            binding_before: before_binding,
            confirmation_set_digest: confirmation_digest,
            affected_scope: b"scope".to_vec(),
            removed_at: 200,
        },
    })
    .unwrap();
    let remove_batch = GovernanceBatch::prepare(id(), vec![remove]).unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &remove_batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &remove_batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let mut confirmations = sets
        .lock_binding_confirmations(&owner, &remove_batch, 200, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let impacts = confirmations
        .lock_affected_bindings(&owner, &remove_batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(impacts.steps()[0].affected().len(), 1);
    assert_eq!(impacts.steps()[0].affected()[0].binding_id, f.binding);
    drop(impacts);
    drop(confirmations);
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn delegation_scope_uses_captured_actor_bindings_without_proving_authority() {
    async fn add_actor_rule(pool: &MySqlPool, f: &Fixture, effect: &str, generation: u64) {
        let set_id = id();
        let binding_id = id();
        let version = b"v1";
        let timestamp = b"100";
        let content = format!(
            r#"{{"rules":[{{"ruleId":"scope","resource":"{}","action":"read","effect":"{}","ownerScope":"all","tenantScope":"self"}}]}}"#,
            f.resource, effect
        );
        let canonical = canonical_rule_set_version_bytes(version, content.as_bytes(), timestamp);
        let hash = rule_set_version_digest(version, content.as_bytes(), timestamp);
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(set_id.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice()).bind(version.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO memory_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
            .bind(set_id.as_bytes().as_slice()).bind(version.as_slice()).bind(content.as_bytes()).bind(timestamp.as_slice()).bind(canonical.as_slice()).bind(hash.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO memory_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope) VALUES (?,?,?,'BASE','ALL','SELF')")
            .bind(binding_id.as_bytes().as_slice()).bind(f.identity.user_card_id.as_bytes().as_slice()).bind(set_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO memory_binding_confirmation (confirmation_id,binding_id,rule_set_id,version_bytes,confirmer_user_id,scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?,?)")
            .bind(id().as_bytes().as_slice()).bind(binding_id.as_bytes().as_slice()).bind(set_id.as_bytes().as_slice()).bind(version.as_slice()).bind(f.confirmer.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(timestamp.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO memory_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
            .bind(id().as_bytes().as_slice()).bind(set_id.as_bytes().as_slice()).bind(version.as_slice()).bind(f.confirmer.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(timestamp.as_slice()).execute(&mut *tx).await.unwrap();
        let changed = sqlx::query("UPDATE memory_user_card SET binding_set_generation=binding_set_generation+1 WHERE user_card_id=? AND binding_set_generation=?")
            .bind(f.identity.user_card_id.as_bytes().as_slice()).bind(generation).execute(&mut *tx).await.unwrap();
        assert_eq!(changed.rows_affected(), 1);
        tx.commit().await.unwrap();
    }

    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let snapshot =
        capture_unified_snapshot_candidate(&pool, &owner, &f.gateway, &f.anchors, 200, limits())
            .await
            .unwrap();
    let set = snapshot.source().rules.rule_sets.get(&f.rule_set).unwrap();
    let current = set.current_version.as_ref().unwrap();
    let beneficiary = id();
    let target_card = id();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(beneficiary.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(target_card.as_bytes().as_slice()).bind(beneficiary.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let operation = id();
    let binding = BindingRecord {
        binding_id: id(),
        user_card_id: target_card,
        rule_set_id: f.rule_set,
        layer: BindingLayer::Base,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        removal: None,
    };
    let change = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: operation,
        message_id: id(),
        actor: f.identity,
        target_tenant_id: f.identity.tenant_id,
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: f.rule_set,
            generation: set.generation.unwrap(),
            current_version: current.version.clone(),
            current_hash: current.hash.clone().try_into().unwrap(),
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: target_card,
            generation: NonZeroU64::MIN,
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: beneficiary,
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(),
                binding_id: binding.binding_id,
                rule_set_id: f.rule_set,
                observed_version: current.version.clone(),
                confirmer_user_id: f.identity.user_id,
                scope: b"scope".to_vec(),
                operation_id: operation.as_bytes().to_vec(),
                confirmed_at: b"200".to_vec(),
                revocation: None,
            },
            binding,
        },
    })
    .unwrap();
    let batch = GovernanceBatch::prepare(id(), vec![change]).unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let versions = sets.versions().to_vec();
    let mut confirmations = sets
        .lock_binding_confirmations(&owner, &batch, 200, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let impacts = confirmations
        .lock_affected_bindings(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let steps = impacts.steps().to_vec();
    let plan = plan_governance_rule_impacts(&batch, &steps, &versions).unwrap();
    drop(impacts);
    drop(confirmations);
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);
    let request = GovernanceDelegationCaptureRequest {
        batch: &batch,
        steps: &steps,
        plan: &plan,
        target_relation: policy_engine::unified_rules::TenantRelation::Unknown,
        observed_at: 200,
    };
    let budget = CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap();
    let mut actor = capture_card_candidates(&pool, f.identity, 200, budget)
        .await
        .unwrap();
    let result = actor.assess_untrusted_governance_delegation(&request);
    assert_eq!(result.coverage, CaptureCoverage::Unknown);
    assert_eq!(result.outcome, DelegationCoverageCandidate::NotCovered);
    actor
        .rules
        .binding_confirmations
        .get_mut(&f.binding)
        .unwrap()[0]
        .confirmed_at = b"201".to_vec();
    assert_eq!(
        actor
            .assess_untrusted_governance_delegation(&request)
            .outcome,
        DelegationCoverageCandidate::Incomplete
    );
    actor
        .rules
        .binding_confirmations
        .get_mut(&f.binding)
        .unwrap()[0]
        .confirmed_at = b"100".to_vec();
    actor.requested.user_id = beneficiary;
    assert_eq!(
        actor
            .assess_untrusted_governance_delegation(&request)
            .outcome,
        DelegationCoverageCandidate::Incomplete
    );
    add_actor_rule(&pool, &f, "ALLOW", 1).await;
    let actor = capture_card_candidates(&pool, f.identity, 200, budget)
        .await
        .unwrap();
    let result = actor.assess_untrusted_governance_delegation(&request);
    assert_eq!(result.coverage, CaptureCoverage::Unknown);
    assert_eq!(result.outcome, DelegationCoverageCandidate::Covered);
    add_actor_rule(&pool, &f, "DENY", 2).await;
    let actor = capture_card_candidates(&pool, f.identity, 200, budget)
        .await
        .unwrap();
    let result = actor.assess_untrusted_governance_delegation(&request);
    assert_eq!(result.coverage, CaptureCoverage::Unknown);
    assert_eq!(result.outcome, DelegationCoverageCandidate::Denied);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn governance_rule_set_lock_checks_head_integrity_and_history() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let captured =
        capture_unified_snapshot_candidate(&pool, &owner, &f.gateway, &f.anchors, 200, limits())
            .await
            .unwrap();
    let set = captured.source().rules.rule_sets.get(&f.rule_set).unwrap();
    let current = set.current_version.as_ref().unwrap();
    let before = ExpectedRuleSet {
        rule_set_id: f.rule_set,
        generation: set.generation.unwrap(),
        current_version: current.version.clone(),
        current_hash: current.hash.clone().try_into().unwrap(),
    };
    let version_name = b"future-v2";
    let content = br#"{"rules":[]}"#;
    let timestamp = b"200";
    let canonical = canonical_rule_set_version_bytes(version_name, content, timestamp);
    let digest = rule_set_version_digest(version_name, content, timestamp);
    let version = IntegrityCheckedRuleSetVersion::verify(
        version_name,
        content,
        timestamp,
        &canonical,
        &digest,
    )
    .unwrap();
    let operation = id();
    let draft = GovernanceDraft {
        operation_id: operation,
        message_id: id(),
        actor: CandidateIdentity {
            user_id: f.confirmer,
            identity_card_id: id(),
            user_card_id: id(),
            tenant_id: f.identity.tenant_id,
        },
        target_tenant_id: f.identity.tenant_id,
        expected_rule_set: Some(before.clone()),
        expected_binding_set: None,
        action: GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: f.rule_set,
            version,
            confirmation: RuleSetChangeConfirmationRecord {
                confirmation_id: id(),
                rule_set_id: f.rule_set,
                version: version_name.to_vec(),
                confirmer_user_id: f.confirmer,
                affected_scope: b"scope".to_vec(),
                operation_id: operation.as_bytes().to_vec(),
                confirmed_at: timestamp.to_vec(),
                revocation: None,
            },
        },
    };
    let batch = GovernanceBatch::prepare(
        id(),
        vec![PreparedGovernanceChange::prepare(draft.clone()).unwrap()],
    )
    .unwrap();
    let other_batch = GovernanceBatch::prepare(id(), batch.changes().to_vec()).unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert!(cards.steps().is_empty());
    assert!(matches!(
        cards
            .lock_rule_sets(&owner, &other_batch, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    let sets = cards
        .lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(sets.steps()[0].before(), &before);
    assert_eq!(
        sets.steps()[0].after().generation.get(),
        before.generation.get() + 1
    );
    assert_eq!(
        sets.steps()[0].after().current_version.as_slice(),
        version_name
    );
    assert_eq!(sets.steps()[0].after().current_hash, digest);
    drop(sets);

    let mut competitor = pool.acquire().await.unwrap();
    competitor.close_on_drop();
    sqlx::query("SET SESSION innodb_lock_wait_timeout = 1")
        .execute(&mut *competitor)
        .await
        .unwrap();
    let mut competing_tx = competitor.begin().await.unwrap();
    let blocked = tokio::time::timeout(
        Duration::from_secs(10),
        sqlx::query("UPDATE memory_rule_set SET generation=2 WHERE rule_set_id=?")
            .bind(f.rule_set.as_bytes().as_slice())
            .execute(&mut *competing_tx),
    )
    .await
    .expect("the competing transaction must finish within its bounded wait")
    .unwrap_err();
    assert!(matches!(
        blocked,
        sqlx::Error::Database(ref error) if error
            .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
            .is_some_and(|database| database.number() == 1205)
    ));
    competing_tx.rollback().await.unwrap();
    drop(competitor);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);
    let mut future = draft.clone();
    let GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } = &mut future.action else {
        unreachable!()
    };
    confirmation.confirmed_at = b"201".to_vec();
    let future_batch = GovernanceBatch::prepare(
        id(),
        vec![PreparedGovernanceChange::prepare(future).unwrap()],
    )
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &future_batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &future_batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        sets.lock_binding_confirmations(&owner, &future_batch, 200, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);
    let generation: u64 =
        sqlx::query_scalar("SELECT generation FROM memory_rule_set WHERE rule_set_id=?")
            .bind(f.rule_set.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(generation, 1);

    let mut stale = draft.clone();
    stale.expected_rule_set.as_mut().unwrap().current_hash = [99; 32];
    let stale = GovernanceBatch::prepare(
        id(),
        vec![PreparedGovernanceChange::prepare(stale).unwrap()],
    )
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &stale, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert!(matches!(
        cards.lock_rule_sets(&owner, &stale, CAPTURE_DEADLINE).await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);

    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    sqlx::query(
        "UPDATE memory_rule_set_version SET hash_bytes=? WHERE rule_set_id=? AND version_bytes=?",
    )
    .bind([99u8; 32].as_slice())
    .bind(f.rule_set.as_bytes().as_slice())
    .bind(&before.current_version)
    .execute(&mut *tx)
    .await
    .unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert!(matches!(
        cards.lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE).await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);

    sqlx::query("INSERT INTO memory_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
        .bind(f.rule_set.as_bytes().as_slice()).bind(version_name.as_slice()).bind(content.as_slice())
        .bind(timestamp.as_slice()).bind(&canonical).bind(digest.as_slice()).execute(&pool).await.unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert!(matches!(
        cards.lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE).await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(cards);
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn combined_snapshot_requires_matching_session_and_every_published_scope() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let read =
        || capture_unified_snapshot_candidate(&pool, &owner, &f.gateway, &f.anchors, 200, limits());
    let captured = read().await.unwrap();
    assert_eq!(captured.coverage(), CaptureCoverage::Unknown);
    assert_eq!(captured.publications().len(), 2);
    assert_eq!(captured.source().user_card.as_ref().unwrap().validity, None);
    assert_eq!(captured.source().bindings[0].validity, None);
    let binding_set = captured.source().binding_set_candidate().unwrap();
    assert_eq!(binding_set.coverage, CaptureCoverage::Unknown);
    let before = captured.source().bindings[0].clone();
    let set = captured.source().rules.rule_sets.get(&f.rule_set).unwrap();
    let version = set.current_version.as_ref().unwrap();
    let expected_set = ExpectedRuleSet {
        rule_set_id: f.rule_set,
        generation: set.generation.unwrap(),
        current_version: version.version.clone(),
        current_hash: version.hash.clone().try_into().unwrap(),
    };
    let confirmations = captured
        .source()
        .rules
        .binding_confirmations
        .get(&before.binding_id)
        .unwrap();
    let confirmation_digest =
        binding_confirmation_set_digest(before.binding_id, f.rule_set, confirmations).unwrap();
    let original_confirmation_id = confirmations[0].confirmation_id;
    let original_confirmation_scope = confirmations[0].scope.clone();
    let actor = CandidateIdentity {
        user_id: f.confirmer,
        identity_card_id: id(),
        user_card_id: id(),
        tenant_id: f.identity.tenant_id,
    };
    let first_operation = id();
    let remove = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: first_operation,
        message_id: id(),
        actor,
        target_tenant_id: f.identity.tenant_id,
        expected_rule_set: Some(expected_set.clone()),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: f.identity.user_card_id,
            generation: binding_set.candidate.generation,
        }),
        action: GovernanceAction::UnbindRuleSet {
            beneficiary_user_id: f.identity.user_id,
            binding_before: before,
            confirmation_set_digest: confirmation_digest,
            affected_scope: b"test-scope".to_vec(),
            removed_at: 200,
        },
    })
    .unwrap();
    let second_operation = id();
    let overlay = BindingRecord {
        binding_id: id(),
        user_card_id: f.identity.user_card_id,
        rule_set_id: f.rule_set,
        layer: BindingLayer::Overlay,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        removal: None,
    };
    let add = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: second_operation,
        message_id: id(),
        actor,
        target_tenant_id: f.identity.tenant_id,
        expected_rule_set: Some(expected_set),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: f.identity.user_card_id,
            generation: NonZeroU64::new(binding_set.candidate.generation.get() + 1).unwrap(),
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: f.identity.user_id,
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(),
                binding_id: overlay.binding_id,
                rule_set_id: f.rule_set,
                observed_version: version.version.clone(),
                confirmer_user_id: f.confirmer,
                scope: b"test-scope".to_vec(),
                operation_id: second_operation.as_bytes().to_vec(),
                confirmed_at: b"200".to_vec(),
                revocation: None,
            },
            binding: overlay,
        },
    })
    .unwrap();
    let batch = GovernanceBatch::prepare(id(), vec![remove, add]).unwrap();
    let steps = plan_binding_sequence(&batch, &[binding_set.candidate]).unwrap();
    assert_eq!(
        steps[1].overlay(),
        OverlayClassificationCandidate::OverlayOnly
    );
    assert_eq!(steps[0].after_digest(), steps[1].before_digest());
    let future_tombstone = id();
    sqlx::query("INSERT INTO memory_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope,removed_at,removed_by) VALUES (?,?,?,'BASE','SELF','SELF',300,?)")
        .bind(future_tombstone.as_bytes().as_slice()).bind(f.identity.user_card_id.as_bytes().as_slice())
        .bind(f.rule_set.as_bytes().as_slice()).bind(f.confirmer.as_bytes().as_slice()).execute(&pool).await.unwrap();
    let budget = CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap();
    assert!(matches!(
        capture_card_candidates(&pool, f.identity, 200, budget).await,
        Err(CaptureError::InvalidField)
    ));
    let later = capture_card_candidates(&pool, f.identity, 300, budget)
        .await
        .unwrap();
    assert_eq!(later.binding_set_candidate().unwrap().observed_at, 300);
    assert!(matches!(
        later.projection_candidate(200),
        Err(CandidateDependencyBuildError::Invalid)
    ));
    let earlier_request = CandidateRequest {
        user_id: f.identity.user_id,
        card_tenant_id: f.identity.tenant_id,
        resource: &f.resource,
        action: "read",
        observed_at: 200,
        target: CandidateTarget::TypeOnly,
    };
    assert_eq!(
        later
            .analyze_untrusted_sources(&earlier_request)
            .analysis
            .outcome,
        CandidateOutcome::Incomplete
    );
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    assert!(matches!(
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE).await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    tx.rollback().await.unwrap();
    drop(connection);
    assert_eq!(
        sqlx::query(
            "DELETE FROM memory_card_rule_set_binding WHERE binding_id=? AND removed_at=300"
        )
        .bind(future_tombstone.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap()
        .rows_affected(),
        1
    );
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut locked =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    assert_eq!(locked.steps(), steps.as_slice());
    let mut locked_sets = locked
        .lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(locked_sets.steps().len(), 2);
    assert_eq!(
        locked_sets.steps()[0].after(),
        locked_sets.steps()[1].before()
    );
    assert!(matches!(
        locked_sets
            .lock_binding_confirmations(&owner, &batch, 201, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    let mut locked_confirmations = locked_sets
        .lock_binding_confirmations(&owner, &batch, 200, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(locked_confirmations.steps().len(), 2);
    assert_eq!(
        locked_confirmations.steps()[0].before_digest(),
        &confirmation_digest
    );
    let impacts = locked_confirmations
        .lock_affected_bindings(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(impacts.steps().len(), 2);
    assert_eq!(impacts.steps()[0].affected()[0].binding_id, f.binding);
    assert_eq!(
        impacts.steps()[1].affected()[0].user_card_id,
        f.identity.user_card_id
    );
    drop(impacts);
    drop(locked_confirmations);
    drop(locked_sets);
    let mut competitor = pool.acquire().await.unwrap();
    competitor.close_on_drop();
    sqlx::query("SET SESSION innodb_lock_wait_timeout = 1")
        .execute(&mut *competitor)
        .await
        .unwrap();
    let mut competing_tx = competitor.begin().await.unwrap();
    let blocked = tokio::time::timeout(
        Duration::from_secs(10),
        sqlx::query("UPDATE memory_user_card SET binding_set_generation=2 WHERE user_card_id=?")
            .bind(f.identity.user_card_id.as_bytes().as_slice())
            .execute(&mut *competing_tx),
    )
    .await
    .expect("the competing transaction must finish within its bounded wait")
    .unwrap_err();
    assert!(matches!(
        blocked,
        sqlx::Error::Database(ref error) if error
            .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
            .is_some_and(|database| database.number() == 1205)
    ));
    competing_tx.rollback().await.unwrap();
    let mut competing_tx = competitor.begin().await.unwrap();
    let blocked = tokio::time::timeout(
        Duration::from_secs(10),
        sqlx::query("UPDATE memory_binding_confirmation SET scope_bytes=? WHERE binding_id=?")
            .bind(b"changed".as_slice())
            .bind(f.binding.as_bytes().as_slice())
            .execute(&mut *competing_tx),
    )
    .await
    .expect("the competing confirmation update must finish within its bounded wait")
    .unwrap_err();
    assert!(matches!(
        blocked,
        sqlx::Error::Database(ref error) if error
            .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
            .is_some_and(|database| database.number() == 1205)
    ));
    competing_tx.rollback().await.unwrap();
    drop(competitor);
    drop(locked);
    tx.rollback().await.unwrap();
    drop(connection);
    let actual_generation: u64 = sqlx::query_scalar(
        "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
    )
    .bind(f.identity.user_card_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(actual_generation, 1);

    sqlx::query("UPDATE memory_binding_confirmation SET scope_bytes=? WHERE binding_id=?")
        .bind(b"changed".as_slice())
        .bind(f.binding.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        sets.lock_binding_confirmations(&owner, &batch, 200, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);
    sqlx::query("UPDATE memory_binding_confirmation SET scope_bytes=? WHERE binding_id=?")
        .bind(&original_confirmation_scope)
        .bind(f.binding.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();

    let mut duplicate = batch.changes()[1].draft().clone();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut duplicate.action else {
        unreachable!()
    };
    confirmation.confirmation_id = original_confirmation_id;
    let duplicate_batch = GovernanceBatch::prepare(
        id(),
        vec![
            batch.changes()[0].clone(),
            PreparedGovernanceChange::prepare(duplicate).unwrap(),
        ],
    )
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards = lock_governance_binding_candidates(
        &mut tx,
        &owner,
        &duplicate_batch,
        200,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &duplicate_batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        sets.lock_binding_confirmations(&owner, &duplicate_batch, 200, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);

    let mut future_removal = batch.changes()[0].draft().clone();
    let GovernanceAction::UnbindRuleSet { removed_at, .. } = &mut future_removal.action else {
        unreachable!()
    };
    *removed_at = 201;
    let future_batch = GovernanceBatch::prepare(
        id(),
        vec![
            PreparedGovernanceChange::prepare(future_removal).unwrap(),
            batch.changes()[1].clone(),
        ],
    )
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &future_batch, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &future_batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        sets.lock_binding_confirmations(&owner, &future_batch, 200, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);

    let mut future_confirmation = batch.changes()[1].draft().clone();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut future_confirmation.action else {
        unreachable!()
    };
    confirmation.confirmed_at = b"201".to_vec();
    let future_confirmation_batch = GovernanceBatch::prepare(
        id(),
        vec![
            batch.changes()[0].clone(),
            PreparedGovernanceChange::prepare(future_confirmation).unwrap(),
        ],
    )
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards = lock_governance_binding_candidates(
        &mut tx,
        &owner,
        &future_confirmation_batch,
        200,
        CAPTURE_DEADLINE,
    )
    .await
    .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &future_confirmation_batch, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        sets.lock_binding_confirmations(&owner, &future_confirmation_batch, 200, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);

    let mut remove_new = batch.changes()[1].draft().clone();
    let GovernanceAction::BindRuleSet {
        beneficiary_user_id,
        binding,
        confirmation,
    } = &remove_new.action
    else {
        unreachable!()
    };
    let added_binding = binding.clone();
    let added_beneficiary = *beneficiary_user_id;
    let added_digest = binding_confirmation_set_digest(
        binding.binding_id,
        binding.rule_set_id,
        std::slice::from_ref(confirmation),
    )
    .unwrap();
    remove_new.operation_id = id();
    remove_new.message_id = id();
    remove_new.expected_binding_set.as_mut().unwrap().generation = NonZeroU64::new(3).unwrap();
    remove_new.action = GovernanceAction::UnbindRuleSet {
        beneficiary_user_id: added_beneficiary,
        binding_before: added_binding,
        confirmation_set_digest: added_digest,
        affected_scope: b"test-scope".to_vec(),
        removed_at: 200,
    };
    let chained = GovernanceBatch::prepare(
        id(),
        vec![
            batch.changes()[0].clone(),
            batch.changes()[1].clone(),
            PreparedGovernanceChange::prepare(remove_new).unwrap(),
        ],
    )
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards =
        lock_governance_binding_candidates(&mut tx, &owner, &chained, 200, CAPTURE_DEADLINE)
            .await
            .unwrap();
    let mut sets = cards
        .lock_rule_sets(&owner, &chained, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let confirmations = sets
        .lock_binding_confirmations(&owner, &chained, 200, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(confirmations.steps().len(), 3);
    assert_eq!(
        confirmations.steps()[1].after_digest(),
        confirmations.steps()[2].before_digest()
    );
    drop(confirmations);
    drop(sets);
    drop(cards);
    tx.rollback().await.unwrap();
    drop(connection);

    let mut stale = batch.changes()[0].draft().clone();
    stale.expected_binding_set.as_mut().unwrap().generation = NonZeroU64::new(2).unwrap();
    let stale = GovernanceBatch::prepare(
        id(),
        vec![PreparedGovernanceChange::prepare(stale).unwrap()],
    )
    .unwrap();
    let mut stale_connection = pool.acquire().await.unwrap();
    stale_connection.close_on_drop();
    let mut stale_tx = stale_connection.begin().await.unwrap();
    assert!(matches!(
        lock_governance_binding_candidates(&mut stale_tx, &owner, &stale, 200, CAPTURE_DEADLINE)
            .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    stale_tx.rollback().await.unwrap();
    drop(stale_connection);

    let historical_id = match &batch.changes()[1].draft().action {
        GovernanceAction::BindRuleSet { binding, .. } => binding.binding_id,
        _ => unreachable!(),
    };
    sqlx::query("INSERT INTO memory_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope,removed_at,removed_by) VALUES (?,?,?,'BASE','SELF','SELF',150,?)")
        .bind(historical_id.as_bytes().as_slice())
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .bind(f.rule_set.as_bytes().as_slice())
        .bind(f.confirmer.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut historical_connection = pool.acquire().await.unwrap();
    historical_connection.close_on_drop();
    let mut historical_tx = historical_connection.begin().await.unwrap();
    assert!(matches!(
        lock_governance_binding_candidates(
            &mut historical_tx,
            &owner,
            &batch,
            200,
            CAPTURE_DEADLINE
        )
        .await,
        Err(GovernanceBindingLockError::Conflict)
    ));
    historical_tx.rollback().await.unwrap();
    drop(historical_connection);

    let wrong_authority =
        PublicationReadAuthority::new(id(), std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
            .unwrap();
    let mut wrong_connection = pool.acquire().await.unwrap();
    wrong_connection.close_on_drop();
    let mut wrong_tx = wrong_connection.begin().await.unwrap();
    assert!(matches!(
        lock_governance_binding_candidates(
            &mut wrong_tx,
            &wrong_authority,
            &batch,
            200,
            CAPTURE_DEADLINE
        )
        .await,
        Err(GovernanceBindingLockError::Unknown)
    ));
    wrong_tx.rollback().await.unwrap();
    drop(wrong_connection);
    assert!(matches!(
        capture_unified_snapshot_candidate(
            &pool,
            &wrong_authority,
            &f.gateway,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Unknown)
    ));
    let request = CandidateRequest {
        user_id: f.identity.user_id,
        card_tenant_id: f.identity.tenant_id,
        resource: &f.resource,
        action: "read",
        observed_at: 200,
        target: CandidateTarget::TypeOnly,
    };
    assert_eq!(
        captured
            .source()
            .analyze_untrusted_sources(&request)
            .analysis
            .outcome,
        CandidateOutcome::PossibleAllow
    );
    let bound = prepare_unified_authorization_request(
        &f.gateway,
        &f.resource,
        "read",
        UnifiedTargetCandidate::TypeOnly,
    )
    .unwrap();
    let initial = captured.evaluate_bound_candidate(&bound, 200).unwrap();
    assert_eq!(initial.coverage(), CaptureCoverage::Unknown);
    assert_eq!(initial.analysis().outcome, CandidateOutcome::PossibleAllow);
    assert!(matches!(
        captured.evaluate_bound_candidate(&bound, 199),
        Err(BoundCandidateError::InvalidTime)
    ));
    assert!(matches!(
        captured.evaluate_bound_candidate(&bound, 201),
        Err(BoundCandidateError::InvalidTime)
    ));
    let reused = captured.evaluate_bound_candidate(&bound, 200).unwrap();
    assert_eq!(
        compare_bound_candidate_evaluations(&initial, &reused),
        CandidateFreshness::InvalidBoundary
    );
    let later_snapshot =
        capture_unified_snapshot_candidate(&pool, &owner, &f.gateway, &f.anchors, 201, limits())
            .await
            .unwrap();
    let later = later_snapshot
        .evaluate_bound_candidate(&bound, 201)
        .unwrap();
    assert_eq!(
        compare_bound_candidate_evaluations(&initial, &later),
        CandidateFreshness::Unchanged
    );
    let different_action = prepare_unified_authorization_request(
        &f.gateway,
        &f.resource,
        "write",
        UnifiedTargetCandidate::TypeOnly,
    )
    .unwrap();
    let altered = later_snapshot
        .evaluate_bound_candidate(&different_action, 201)
        .unwrap();
    assert_eq!(
        compare_bound_candidate_evaluations(&initial, &altered),
        CandidateFreshness::Changed
    );
    let mut wrong_token = f.gateway.context().clone();
    wrong_token.session_epoch = NonZeroU64::new(10).unwrap();
    let wrong_token = prepare_unified_authorization_request(
        &verify(wrong_token),
        &f.resource,
        "read",
        UnifiedTargetCandidate::TypeOnly,
    )
    .unwrap();
    assert!(matches!(
        captured.evaluate_bound_candidate(&wrong_token, 200),
        Err(BoundCandidateError::RequestMismatch)
    ));
    assert!(matches!(
        capture_unified_snapshot_candidate(
            &pool,
            &owner,
            &f.gateway,
            &f.anchors[..1],
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Incomplete)
    ));
    let duplicated = vec![f.anchors[0].clone(), f.anchors[0].clone()];
    assert!(matches!(
        capture_unified_snapshot_candidate(&pool, &owner, &f.gateway, &duplicated, 200, limits())
            .await,
        Err(UnifiedSnapshotError::Conflict)
    ));
    assert!(matches!(
        capture_unified_snapshot_candidate(
            &pool,
            &owner,
            &f.gateway,
            &f.anchors,
            200,
            UnifiedSnapshotLimits {
                max_revisions: 1,
                ..limits()
            }
        )
        .await,
        Err(UnifiedSnapshotError::BudgetExceeded)
    ));
    let mut changed = f.gateway.context().clone();
    changed.identity.user_card_id = id();
    let changed = verify(changed);
    assert!(matches!(
        capture_unified_snapshot_candidate(&pool, &owner, &changed, &f.anchors, 200, limits())
            .await,
        Err(UnifiedSnapshotError::Incomplete)
    ));
    sqlx::query("UPDATE memory_rule_set SET generation=2 WHERE rule_set_id=?")
        .bind(f.rule_set.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(read().await, Err(UnifiedSnapshotError::Conflict)));
    sqlx::query("UPDATE memory_rule_set SET generation=1 WHERE rule_set_id=?")
        .bind(f.rule_set.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE memory_binding_confirmation SET revoked_at=200,revoked_by=? WHERE binding_id=?",
    )
    .bind(f.confirmer.as_bytes().as_slice())
    .bind(f.binding.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(read().await, Err(UnifiedSnapshotError::Conflict)));
    sqlx::query(
        "UPDATE memory_binding_confirmation SET revoked_at=NULL,revoked_by=NULL WHERE binding_id=?",
    )
    .bind(f.binding.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE token_id=?")
        .bind(f.token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        read().await,
        Err(UnifiedSnapshotError::Incomplete)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn session_source_and_publications_share_one_snapshot() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let mut blocker = pool.acquire().await.unwrap();
    blocker.close_on_drop();
    sqlx::raw_sql("LOCK TABLES unified_auth_publication_bootstrap WRITE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let reader_pool = pool.clone();
    let gateway = f.gateway.clone();
    let anchors = f.anchors.clone();
    let reader = tokio::spawn(async move {
        capture_unified_snapshot_candidate(
            &reader_pool,
            &authority(),
            &gateway,
            &anchors,
            200,
            limits(),
        )
        .await
    });
    let observed_wait = wait_for_publication_reader(&pool, Duration::from_secs(15))
        .await
        .is_ok();
    if observed_wait {
        let mut changed = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE token_id=?")
            .bind(f.token_id.as_bytes().as_slice())
            .execute(&mut *changed)
            .await
            .unwrap();
        sqlx::query("UPDATE memory_rule_set SET generation=2 WHERE rule_set_id=?")
            .bind(f.rule_set.as_bytes().as_slice())
            .execute(&mut *changed)
            .await
            .unwrap();
        changed.commit().await.unwrap();
    }
    sqlx::raw_sql("UNLOCK TABLES")
        .execute(&mut *blocker)
        .await
        .unwrap();
    drop(blocker);
    assert!(
        observed_wait,
        "reader did not reach publication bootstrap while locked"
    );
    let captured = reader.await.unwrap().unwrap();
    assert_eq!(captured.publications().len(), 2);
    assert_eq!(captured.coverage(), CaptureCoverage::Unknown);
    assert!(matches!(
        capture_unified_snapshot_candidate(
            &pool,
            &authority(),
            &f.gateway,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Incomplete)
    ));
    sqlx::query("UPDATE unified_auth_access_token SET token_state='ACTIVE' WHERE token_id=?")
        .bind(f.token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        capture_unified_snapshot_candidate(
            &pool,
            &authority(),
            &f.gateway,
            &f.anchors,
            200,
            limits()
        )
        .await,
        Err(UnifiedSnapshotError::Conflict)
    ));
}
