//! Real MySQL/RabbitMQ checks for unfinished unified authorization components.
//!
//! These tests require an explicitly identified, disposable database on
//! loopback; they do not accept a missing dependency as a skip. Migration and
//! real-process tests execute DDL and require a fresh isolated schema for each
//! selected test; other tests may require a different migrated state.
//! Bootstrap-only HTTP decisions use synthetic approvals and test keys; passing
//! them does not establish governance admission, complete publication or rollout.

use std::{env, net::IpAddr, num::NonZeroU64, str::FromStr, time::Duration};

use astral_common::{
    config::JwtTokenProfile,
    unified_gateway::{UnifiedRefreshClaims, UnifiedRefreshVerifier, UNIFIED_REFRESH_TYP},
};
use astral_db::{
    unified_candidate::{capture_card_candidates, CaptureBudget, CaptureCoverage},
    unified_deny_audit::{
        persist_deny_audit, reconcile_deny_audit, DenyAuditError, DenyAuditInput, DenyAuditIntent,
        DenyReason,
    },
    unified_governance_ledger::{capture_batch_ledger, BatchLedgerError},
    unified_session_candidate::{
        capture_refresh_candidate, capture_session_candidate, lock_session_switch_candidate,
        SessionCandidateError,
    },
};
use astral_identity::auth::unified::{
    prepare_session_rotation, UnifiedAccessIssuer, UnifiedRefreshIssuer,
};
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, governance_batch_digest, rule_set_version_digest,
    AuthorizationId, BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity,
    ExpectedBindingSet, ExpectedRuleSet, GovernanceAction, GovernanceDraft, GovernanceEvent,
    GovernanceEventKind, OwnerScope, PreparedGovernanceChange, TenantScope,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use lapin::{
    options::{
        BasicAckOptions, BasicGetOptions, BasicPublishOptions, ConfirmSelectOptions,
        QueueDeclareOptions,
    },
    types::FieldTable,
    uri::AMQPUri,
    BasicProperties, Connection, ConnectionProperties,
};
use policy_engine::unified_rules::{
    CandidateOutcome, CandidateRequest, CandidateSessionBinding, CandidateTarget,
    CandidateTokenSession,
};
use sha2::{Digest, Sha256};
use sqlx::Connection as _;
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions},
    MySqlPool, Row,
};
use uuid::Uuid;

// The remote SSH tunnel adds latency to each bounded multi-query transaction.
const DEADLINE: Duration = Duration::from_secs(25);
const CAPTURE_DEADLINE: Duration = Duration::from_secs(25);
const MIGRATION_SQL: &str =
    include_str!("../../../astral-db/unified-migrations/20261207000001_unified_authorization.sql");

// Structurally valid fixture material is not evidence of policy admission.
fn synthetic_governance_change(
    actor: CandidateIdentity,
    user_card_id: AuthorizationId,
    generation: u64,
) -> PreparedGovernanceChange {
    let operation_id = id();
    let rule_set_id = id();
    let binding_id = id();
    let beneficiary = loop {
        let candidate = id();
        if candidate != actor.user_id {
            break candidate;
        }
    };
    PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id,
        message_id: id(),
        actor,
        target_tenant_id: actor.tenant_id,
        expected_rule_set: ExpectedRuleSet {
            rule_set_id,
            generation: NonZeroU64::MIN,
            current_version: b"v1".to_vec(),
            current_hash: [1; 32],
        },
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id,
            generation: NonZeroU64::new(generation).unwrap(),
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: beneficiary,
            binding: BindingRecord {
                binding_id,
                user_card_id,
                rule_set_id,
                layer: BindingLayer::Base,
                validity: None,
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfTenant,
                removal: None,
            },
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(),
                binding_id,
                rule_set_id,
                observed_version: b"v1".to_vec(),
                confirmer_user_id: actor.user_id,
                scope: b"isolated-test".to_vec(),
                operation_id: operation_id.as_bytes().to_vec(),
                confirmed_at: b"100".to_vec(),
                revocation: None,
            },
        },
    })
    .unwrap()
}

#[path = "../../../astral-db/src/unified_governance_write/commit_fault_proxy.rs"]
mod commit_fault_proxy;
#[path = "unified_authorization_integration/governance_fence_membership.rs"]
mod governance_fence_membership;
#[path = "unified_authorization_integration/governance_fence_rabbit.rs"]
mod governance_fence_rabbit;
#[path = "unified_authorization_integration/governance_reconcile.rs"]
mod governance_reconcile;
#[path = "unified_authorization_integration/policy_deny_audit.rs"]
mod policy_deny_audit;
#[path = "unified_authorization_integration/rollback_witness.rs"]
mod rollback_witness;
#[path = "unified_authorization_integration/session_barrier.rs"]
mod session_barrier;
#[path = "unified_authorization_integration/session_rotation.rs"]
mod session_rotation;
#[path = "unified_authorization_integration/snapshot.rs"]
mod snapshot;
#[path = "unified_authorization_integration/unified_initialization.rs"]
mod unified_initialization;
#[path = "unified_authorization_integration/unified_login.rs"]
mod unified_login;

fn id() -> AuthorizationId {
    AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes())
}

async fn insert_credential(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    user: AuthorizationId,
) -> AuthorizationId {
    let credential = id();
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(credential.as_bytes().as_slice())
        .bind(user.as_bytes().as_slice())
        .bind(credential.as_bytes().as_slice())
        .bind(b"isolated-fixture".as_slice())
        .execute(&mut **tx).await.unwrap();
    credential
}

#[cfg(unix)]
fn require_remote_host() {
    use std::net::IpAddr;
    let expected: IpAddr = std::env::var("CASE3A_REMOTE_HOST")
        .expect("set CASE3A_REMOTE_HOST on the SSH destination")
        .parse()
        .unwrap();
    assert!(!expected.is_loopback() && !expected.is_unspecified());
    let connection = std::env::var("SSH_CONNECTION").expect("remote SSH session required");
    let actual: IpAddr = connection
        .split_whitespace()
        .nth(2)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(actual, expected, "wrong SSH destination");
    assert_eq!(std::env::consts::OS, "linux");
}

async fn fresh_test_pool() -> MySqlPool {
    let run = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    assert!(!run.is_empty() && run.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'));
    assert_eq!(
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
        format!("astral_rehearsal_{run}")
    );
    let ddl = include_bytes!("../../../astral-db/fresh-schema/unified_authorization.sql");
    assert_eq!(
        hex::encode(Sha256::digest(ddl)),
        env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap()
    );
    isolated_pool().await
}

async fn isolated_pool() -> MySqlPool {
    assert_eq!(env::var("RUST_INTEGRATION_REQUIRED").as_deref(), Ok("1"));
    let database =
        env::var("ASTRAL_UNIFIED_TEST_DATABASE").expect("isolated database name required");
    let server_uuid = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").expect("server UUID required");
    let url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").expect("isolated database URL required");
    isolated_pool_for(&database, &server_uuid, &url).await
}

async fn isolated_pool_for(database: &str, server_uuid: &str, url: &str) -> MySqlPool {
    assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(url).expect("database URL must parse");
    let host = options.get_host();
    assert!(host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
    assert!(options.get_socket().is_none());
    assert_eq!(options.get_database(), Some(database));
    let pool = MySqlPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(DEADLINE)
        .connect_with(options)
        .await
        .expect("isolated MySQL must be available");
    let row = sqlx::query(
        "SELECT CAST(@@server_uuid AS CHAR) AS server_uuid, DATABASE() AS database_name",
    )
    .fetch_one(&pool)
    .await
    .expect("isolated database identity must be readable");
    let observed_uuid: String = row.try_get("server_uuid").unwrap();
    let observed_database: String = row.try_get("database_name").unwrap();
    assert_eq!(observed_uuid, server_uuid);
    assert_eq!(observed_database, database);
    pool
}

fn actor() -> CandidateIdentity {
    CandidateIdentity {
        user_id: id(),
        identity_card_id: id(),
        user_card_id: id(),
        tenant_id: id(),
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn migration_target_preflight_rejects_wrong_database_and_server() {
    let pool = isolated_pool().await;
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let uuid = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let statement = MIGRATION_SQL
        .split_once("SELECT IF(COALESCE(DATABASE() IS NOT NULL")
        .unwrap()
        .1
        .split_once("AS target_preflight;")
        .unwrap()
        .0;
    let statement =
        format!("SELECT IF(COALESCE(DATABASE() IS NOT NULL{statement}AS target_preflight");
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("SET @unified_expected_database = ?, @unified_expected_server_uuid = ?")
        .bind("astral_rehearsal_nonmatching")
        .bind(&uuid)
        .execute(&mut *connection)
        .await
        .unwrap();
    assert!(sqlx::query(&statement)
        .fetch_one(&mut *connection)
        .await
        .is_err());
    sqlx::query("SET @unified_expected_database = ?, @unified_expected_server_uuid = ?")
        .bind(&database)
        .bind("nonmatching-server")
        .execute(&mut *connection)
        .await
        .unwrap();
    assert!(sqlx::query(&statement)
        .fetch_one(&mut *connection)
        .await
        .is_err());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND LEFT(table_name,13)='unified_auth_'").fetch_one(&mut *connection).await.unwrap();
    assert_eq!(count, 36);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn migration_refuses_an_existing_namespace_without_changing_marker() {
    let pool = isolated_pool().await;
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let uuid = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let run_id = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let sha = env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap();
    let body = MIGRATION_SQL
        .split_once("DELIMITER $$\n")
        .unwrap()
        .1
        .split_once("\nEND$$")
        .unwrap()
        .0;
    let create_procedure = format!("{body}\nEND");
    let mut connection = pool.acquire().await.unwrap();
    sqlx::query("SET @unified_expected_database=?, @unified_expected_server_uuid=?, @unified_run_id=?, @unified_artifact_sha256=?, @unified_approval_ref='isolated-test-authorized', @unified_backup_ref='ephemeral-empty-database', @unified_recovery_ref='discard-test-container'")
        .bind(database).bind(uuid).bind(&run_id).bind(sha).execute(&mut *connection).await.unwrap();
    sqlx::raw_sql(&create_procedure)
        .execute(&mut *connection)
        .await
        .unwrap();
    let attempted = sqlx::raw_sql("CALL unified_auth_migrate_20261207000001()")
        .execute(&mut *connection)
        .await;
    let cleanup = sqlx::raw_sql("DROP PROCEDURE unified_auth_migrate_20261207000001")
        .execute(&mut *connection)
        .await;
    cleanup.unwrap();
    let failure = attempted.expect_err("existing namespace must fail closed");
    let database_error = failure
        .as_database_error()
        .expect("expected MySQL rejection");
    assert_eq!(database_error.code().as_deref(), Some("45000"));
    assert!(database_error
        .message()
        .contains("unified namespace exists"));
    let state: Vec<u8> =
        sqlx::query_scalar("SELECT run_state FROM unified_auth_schema_run WHERE run_id=?")
            .bind(run_id.as_bytes())
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(state, b"APPLIED");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND LEFT(table_name,13)='unified_auth_'").fetch_one(&mut *connection).await.unwrap();
    assert_eq!(count, 36);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn schema_constraints_enforce_single_identity_and_overlay() {
    let pool = isolated_pool().await;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() \
         AND LEFT(table_name, 13) = 'unified_auth_'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 36);
    let user = id();
    let tenant = id();
    let card = id();
    let first = id();
    let second = id();
    let mut tx = pool.begin().await.unwrap();
    assert!(
        sqlx::query("INSERT INTO unified_auth_user (user_id) VALUES (?)")
            .bind(id().as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'REVOKED')")
            .bind(id().as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .is_err()
    );
    assert!(sqlx::query(
        "INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,'REVOKED')"
    )
    .bind(id().as_bytes().as_slice())
    .execute(&mut *tx)
    .await
    .is_err());
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(user.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(tenant.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state,valid_from,valid_until) VALUES (?,?,1,'ACTIVE',20,10)")
        .bind(id().as_bytes().as_slice()).bind(user.as_bytes().as_slice()).execute(&mut *tx).await.is_err());
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(id().as_bytes().as_slice()).bind(user.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    let duplicate_identity = sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(id().as_bytes().as_slice()).bind(user.as_bytes().as_slice()).execute(&mut *tx).await.unwrap_err();
    assert!(duplicate_identity
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation()));
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(card.as_bytes().as_slice()).bind(user.as_bytes().as_slice()).bind(tenant.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    for rule_set in [first, second] {
        sqlx::query("INSERT INTO unified_auth_rule_set (rule_set_id,owner_tenant_id,current_version,rule_set_state,generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(rule_set.as_bytes().as_slice()).bind(tenant.as_bytes().as_slice()).bind(b"v1".as_slice()).execute(&mut *tx).await.unwrap();
    }
    let insert_binding = |binding: AuthorizationId,
                          rule_set: AuthorizationId,
                          layer: &'static str| {
        sqlx::query("INSERT INTO unified_auth_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope) VALUES (?,?,?,?,'self','self')")
            .bind(binding.into_bytes().to_vec()).bind(card.into_bytes().to_vec()).bind(rule_set.into_bytes().to_vec()).bind(layer)
    };
    insert_binding(id(), first, "OVERLAY")
        .execute(&mut *tx)
        .await
        .unwrap();
    let duplicate_overlay = insert_binding(id(), second, "OVERLAY")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(duplicate_overlay
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation()));
    let duplicate_pair = insert_binding(id(), first, "BASE")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(duplicate_pair
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation()));
    insert_binding(id(), second, "BASE")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn candidate_capture_preserves_dual_card_and_tenant_boundary() {
    let pool = isolated_pool().await;
    let identity = actor();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(identity.user_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(identity.tenant_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let budget = CaptureBudget::new(64, CAPTURE_DEADLINE).unwrap();
    let capture = capture_card_candidates(&pool, identity, 200, budget)
        .await
        .unwrap();
    assert_eq!(
        capture.user_card.unwrap().user_card_id,
        identity.user_card_id
    );
    assert_eq!(capture.identity_card.unwrap().user_id, identity.user_id);
    assert_eq!(capture.coverage, CaptureCoverage::Unknown);
    let foreign = CandidateIdentity {
        tenant_id: id(),
        ..identity
    };
    let foreign_capture = capture_card_candidates(&pool, foreign, 200, budget)
        .await
        .unwrap();
    assert!(foreign_capture.user_card.is_none());
    assert!(foreign_capture.tenant.is_none());
    assert!(foreign_capture.bindings.is_empty());
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn candidate_reads_registry_binding_and_shared_ruleset_from_mysql() {
    let pool = isolated_pool().await;
    let identity = actor();
    let rule_set = id();
    let binding = id();
    let allow_set = id();
    let allow_binding = id();
    let confirmer = id();
    let resource = format!("r{}", Uuid::new_v4().simple());
    let version = b"v1";
    let timestamp = b"100";
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_registry_head (singleton_id,generation) VALUES (1,1) ON DUPLICATE KEY UPDATE generation=generation").execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant_tree_head (singleton_id,generation) VALUES (1,1) ON DUPLICATE KEY UPDATE generation=generation").execute(&mut *tx).await.unwrap();
    sqlx::query(
        "INSERT INTO unified_auth_resource (resource_type,registration_state) VALUES (?,'ACTIVE')",
    )
    .bind(&resource)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(confirmer.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO unified_auth_resource_action (resource_type,action_code) VALUES (?,'read')",
    )
    .bind(&resource)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(identity.user_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(identity.tenant_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')").bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)").bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    for (set, binding, effect) in [
        (rule_set, binding, "DENY"),
        (allow_set, allow_binding, "ALLOW"),
    ] {
        let content = format!(r#"{{"rules":[{{"ruleId":"one","resource":"{resource}","action":"read","effect":"{effect}"}}]}}"#).into_bytes();
        let hash_input = canonical_rule_set_version_bytes(version, &content, timestamp);
        let hash = rule_set_version_digest(version, &content, timestamp);
        sqlx::query("INSERT INTO unified_auth_rule_set (rule_set_id,owner_tenant_id,current_version,rule_set_state,generation) VALUES (?,?,?,'ACTIVE',1)").bind(set.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).bind(version.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)").bind(set.as_bytes().as_slice()).bind(version.as_slice()).bind(&content).bind(timestamp.as_slice()).bind(&hash_input).bind(hash.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_card_rule_set_binding (binding_id,user_card_id,rule_set_id,binding_layer,owner_scope,tenant_scope) VALUES (?,?,?,'BASE','self','self')").bind(binding.as_bytes().as_slice()).bind(identity.user_card_id.as_bytes().as_slice()).bind(set.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_binding_confirmation (confirmation_id,binding_id,rule_set_id,observed_version,confirmer_user_id,scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?,?)")
            .bind(id().as_bytes().as_slice()).bind(binding.as_bytes().as_slice()).bind(set.as_bytes().as_slice()).bind(version.as_slice()).bind(confirmer.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(timestamp.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
            .bind(id().as_bytes().as_slice()).bind(set.as_bytes().as_slice()).bind(version.as_slice()).bind(confirmer.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(timestamp.as_slice()).execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();
    let capture = capture_card_candidates(
        &pool,
        identity,
        201,
        CaptureBudget::new(64, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(capture.bindings.len(), 2);
    assert!(capture.bindings.iter().any(|row| row.binding_id == binding));
    assert!(capture.rules.rule_sets[&rule_set].current_version.is_some());
    assert!(capture.registry.is_some());
    assert_eq!(capture.coverage, CaptureCoverage::Unknown);
    let request = CandidateRequest {
        user_id: identity.user_id,
        card_tenant_id: identity.tenant_id,
        resource: &resource,
        action: "read",
        observed_at: 201,
        target: CandidateTarget::TypeOnly,
    };
    let result = capture.analyze_untrusted_sources(&request);
    assert_eq!(result.analysis.outcome, CandidateOutcome::MatchingDeny);
    assert_eq!(result.coverage, CaptureCoverage::Unknown);
    let before = capture.projection_candidate(request.observed_at).unwrap();
    sqlx::query("UPDATE unified_auth_binding_confirmation SET revoked_at=200,revoked_by=? WHERE binding_id=?")
        .bind(confirmer.as_bytes().as_slice()).bind(binding.as_bytes().as_slice()).execute(&pool).await.unwrap();
    let withdrawn = capture_card_candidates(
        &pool,
        identity,
        201,
        CaptureBudget::new(64, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let result = withdrawn.analyze_untrusted_sources(&request);
    assert_eq!(result.analysis.outcome, CandidateOutcome::PossibleAllow);
    assert_eq!(result.coverage, CaptureCoverage::Unknown);
    let after = withdrawn.projection_candidate(request.observed_at).unwrap();
    assert_eq!(before.binding_set_generation, after.binding_set_generation);
    assert_ne!(before.relation_hash, after.relation_hash);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn session_capture_observes_token_revocation_without_granting_coverage() {
    let pool = isolated_pool().await;
    let identity = actor();
    let session = id();
    let family = id();
    let token_id = id();
    let token_digest: [u8; 32] = Sha256::digest(Uuid::new_v4().as_bytes()).into();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(identity.user_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(identity.tenant_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')").bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)").bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',400)").bind(family.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    let credential = insert_credential(&mut tx, identity.user_id).await;
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,8,9,'ACTIVE',450)").bind(session.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(credential.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',500)").bind(token_id.as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(token_digest.as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let token = CandidateTokenSession {
        binding: CandidateSessionBinding {
            session_id: session,
            token_id,
            family_id: family,
            generation: NonZeroU64::new(8).unwrap(),
            epoch: NonZeroU64::new(9).unwrap(),
        },
        token_expires_at: 500,
        token_digest,
    };
    let capture = capture_session_candidate(&pool, identity, token, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(
        capture
            .dependency_candidate(10)
            .unwrap()
            .dependency
            .valid_until,
        400
    );
    assert_eq!(capture.coverage, CaptureCoverage::Unknown);
    sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE token_id=?")
        .bind(token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let revoked = capture_session_candidate(&pool, identity, token, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        revoked.dependency_candidate(10),
        Err(SessionCandidateError::Inactive)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn refresh_capture_validates_the_stored_credential_and_revocation() {
    let pool = isolated_pool().await;
    let identity = actor();
    let session = id();
    let family = id();
    let refresh_token_id = id();
    let target = CandidateIdentity {
        user_card_id: id(),
        ..identity
    };
    let disabled_target = CandidateIdentity {
        user_card_id: id(),
        ..identity
    };
    let now = jsonwebtoken::get_current_timestamp();
    let expires = now + 900;
    let secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: secret.clone(),
        kid: "unified-refresh-test".into(),
        issuer: "identity".into(),
        audience: "astral-session".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let claims = UnifiedRefreshClaims {
        claims_version: 1,
        issuer: profile.issuer.clone(),
        audience: profile.audience.clone(),
        user_id: identity.user_id,
        token_id: refresh_token_id,
        session_id: session,
        family_id: family,
        session_version: NonZeroU64::new(8).unwrap(),
        session_epoch: NonZeroU64::new(9).unwrap(),
        token_use: "REFRESH".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now,
        nbf: now,
        exp: expires,
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(UNIFIED_REFRESH_TYP.into());
    header.kid = Some(profile.kid.clone());
    let signed = encode(
        &header,
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap();
    let verified = UnifiedRefreshVerifier::new(&profile)
        .unwrap()
        .verify(&signed)
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(identity.user_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(identity.tenant_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')").bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)").bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)").bind(target.user_card_id.as_bytes().as_slice()).bind(target.user_id.as_bytes().as_slice()).bind(target.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'DISABLED',1)").bind(disabled_target.user_card_id.as_bytes().as_slice()).bind(disabled_target.user_id.as_bytes().as_slice()).bind(disabled_target.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',?)").bind(family.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind((now + 1800) as i64).execute(&mut *tx).await.unwrap();
    let credential = insert_credential(&mut tx, identity.user_id).await;
    sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,1,8,9,'ACTIVE',?)").bind(session.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.identity_card_id.as_bytes().as_slice()).bind(identity.user_card_id.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(credential.as_bytes().as_slice()).bind((now + 1200) as i64).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_refresh_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',?)").bind(refresh_token_id.as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(verified.token_digest().as_slice()).bind(expires as i64).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let capture = capture_refresh_candidate(&pool, &verified, CAPTURE_DEADLINE)
        .await
        .unwrap();
    let candidate = capture.candidate(now as i64).unwrap();
    assert_eq!(candidate.identity, identity);
    assert_eq!(candidate.refresh_token_id, refresh_token_id);
    assert_eq!(candidate.coverage, CaptureCoverage::Unknown);
    sqlx::query(
        "UPDATE unified_auth_credential SET credential_state='DISABLED' WHERE credential_id=?",
    )
    .bind(credential.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let inactive = capture_refresh_candidate(&pool, &verified, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        inactive.candidate(now as i64),
        Err(SessionCandidateError::Missing)
    ));
    sqlx::query(
        "UPDATE unified_auth_credential SET credential_state='ACTIVE' WHERE credential_id=?",
    )
    .bind(credential.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let target_snapshot = capture_card_candidates(
        &pool,
        target,
        now as i64,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let switch = candidate
        .prepare_switch_candidate(&target_snapshot, id(), id(), id(), now as i64)
        .unwrap();
    assert_eq!(switch.target_card_validity, None);
    let access_profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "unified-access-test".into(),
        issuer: "identity".into(),
        audience: "astral-api".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let prepared = prepare_session_rotation(
        switch,
        &UnifiedAccessIssuer::new(&access_profile).unwrap(),
        &UnifiedRefreshIssuer::new(&profile).unwrap(),
    )
    .unwrap();
    let mut invalid_budget_connection = pool.acquire().await.unwrap();
    invalid_budget_connection.close_on_drop();
    let mut invalid_budget_tx = invalid_budget_connection.begin().await.unwrap();
    assert!(matches!(
        lock_session_switch_candidate(
            &mut invalid_budget_tx,
            &verified,
            target,
            now as i64,
            Duration::ZERO,
        )
        .await,
        Err(SessionCandidateError::InvalidBudget)
    ));
    invalid_budget_tx.rollback().await.unwrap();
    drop(invalid_budget_connection);
    let mut invalid_target_connection = pool.acquire().await.unwrap();
    invalid_target_connection.close_on_drop();
    let mut invalid_target_tx = invalid_target_connection.begin().await.unwrap();
    assert!(matches!(
        lock_session_switch_candidate(
            &mut invalid_target_tx,
            &verified,
            disabled_target,
            now as i64,
            CAPTURE_DEADLINE
        )
        .await,
        Err(SessionCandidateError::Invalid)
    ));
    invalid_target_tx.rollback().await.unwrap();
    drop(invalid_target_connection);
    let mut locked = pool.begin().await.unwrap();
    let (updater, card_updater, waited_for_lock) = {
        let locked_candidate = lock_session_switch_candidate(
            &mut locked,
            &verified,
            target,
            now as i64,
            CAPTURE_DEADLINE,
        )
        .await
        .unwrap();
        assert_eq!(
            prepared
                .check_locked_candidates(
                    &locked_candidate,
                    jsonwebtoken::get_current_timestamp() as i64
                )
                .unwrap(),
            CaptureCoverage::Unknown
        );
        assert_eq!(
            locked_candidate.source().source_facts_hash,
            candidate.source_facts_hash
        );
        assert_eq!(locked_candidate.source().coverage, CaptureCoverage::Unknown);
        let updater_pool = pool.clone();
        let updater = tokio::spawn(async move {
            tokio::time::timeout(
                CAPTURE_DEADLINE,
                sqlx::query(
                    "UPDATE unified_auth_refresh_token SET token_state='REVOKED' WHERE token_id=?",
                )
                .bind(refresh_token_id.into_bytes().to_vec())
                .execute(&updater_pool),
            )
            .await
        });
        let card_updater_pool = pool.clone();
        let card_updater = tokio::spawn(async move {
            tokio::time::timeout(
                CAPTURE_DEADLINE,
                sqlx::query(
                    "UPDATE unified_auth_user_card SET card_state='DISABLED' WHERE user_card_id=?",
                )
                .bind(target.user_card_id.into_bytes().to_vec())
                .execute(&card_updater_pool),
            )
            .await
        });
        let waited_for_lock = tokio::time::timeout(Duration::from_secs(18), async {
            loop {
                let waiters: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM information_schema.innodb_trx \
                 WHERE trx_state = 'LOCK WAIT' AND \
                 (trx_query LIKE 'UPDATE unified_auth_refresh_token%' OR \
                  trx_query LIKE 'UPDATE unified_auth_user_card%')",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                if waiters == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .is_ok();
        (updater, card_updater, waited_for_lock)
    };
    locked.rollback().await.unwrap();
    assert!(
        waited_for_lock,
        "refresh and target-card mutations did not both wait on their locked rows"
    );
    assert_eq!(updater.await.unwrap().unwrap().unwrap().rows_affected(), 1);
    assert_eq!(
        card_updater
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .rows_affected(),
        1
    );
    let revoked = capture_refresh_candidate(&pool, &verified, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        revoked.candidate(now as i64),
        Err(SessionCandidateError::Inactive)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
async fn rabbit_delivery_and_ack_do_not_create_a_governance_commit() {
    let pool = isolated_pool().await;
    let rabbit_url =
        env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").expect("isolated RabbitMQ URL required");
    let uri: AMQPUri = rabbit_url.parse().expect("RabbitMQ URL must parse");
    assert!(
        uri.authority.host == "localhost"
            || uri
                .authority
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    let event = GovernanceEvent {
        schema_version: 1,
        operation_id: id(),
        message_id: id(),
        tenant_id: id(),
        kind: GovernanceEventKind::CardBindingChanged,
        aggregate_id: id(),
        previous_generation: NonZeroU64::new(1).unwrap(),
        next_generation: NonZeroU64::new(2).unwrap(),
        change_digest: [17; 32],
    };
    let wire = event.encode_json().unwrap();
    tokio::time::timeout(DEADLINE, async {
        let connection = Connection::connect(&rabbit_url, ConnectionProperties::default())
            .await
            .unwrap();
        let channel = connection.create_channel().await.unwrap();
        channel
            .confirm_select(ConfirmSelectOptions::default())
            .await
            .unwrap();
        let queue = channel
            .queue_declare(
                "".into(),
                QueueDeclareOptions {
                    exclusive: true,
                    auto_delete: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .unwrap();
        for _ in 0..2 {
            let confirmed = channel
                .basic_publish(
                    "".into(),
                    queue.name().clone(),
                    BasicPublishOptions::default(),
                    &wire,
                    BasicProperties::default().with_message_id(event.message_id.to_string().into()),
                )
                .await
                .unwrap()
                .await
                .unwrap();
            assert!(confirmed.is_ack());
        }
        for _ in 0..2 {
            let delivery = channel
                .basic_get(queue.name().clone(), BasicGetOptions::default())
                .await
                .unwrap()
                .expect("published message missing");
            assert_eq!(GovernanceEvent::decode_json(&delivery.data).unwrap(), event);
            delivery.ack(BasicAckOptions::default()).await.unwrap();
        }
        assert!(channel
            .basic_get(queue.name().clone(), BasicGetOptions::default())
            .await
            .unwrap()
            .is_none());
        connection.close(200, "done".into()).await.unwrap();
    })
    .await
    .expect("RabbitMQ test timed out");
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_operation WHERE operation_id=?")
            .bind(event.operation_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        count, 0,
        "broker acknowledgements must not create a database operation"
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn deny_audit_concurrent_idempotency_and_conflict() {
    let pool = isolated_pool().await;
    let input = DenyAuditInput {
        audit_id: id(),
        actor: actor(),
        session_id: id(),
        resource: "invoice".into(),
        action: "read".into(),
        reason: DenyReason::MatchingDeny,
        target_digest: [7; 32],
        dependencies_digest: [8; 32],
        decided_at: 100,
    };
    let intent = DenyAuditIntent::prepare(input.clone()).unwrap();
    assert!(matches!(
        reconcile_deny_audit(&pool, &intent, DEADLINE).await,
        Err(DenyAuditError::Unknown)
    ));
    let (first, second) = tokio::join!(
        persist_deny_audit(&pool, &intent, DEADLINE),
        persist_deny_audit(&pool, &intent, DEADLINE)
    );
    let first = first.unwrap();
    let second = second.unwrap();
    assert_eq!(first.audit_id(), input.audit_id);
    assert_eq!(first.payload_digest(), second.payload_digest());
    let observed = reconcile_deny_audit(&pool, &intent, DEADLINE)
        .await
        .unwrap();
    assert_eq!(observed.audit_id(), first.audit_id());
    assert_eq!(observed.payload_digest(), first.payload_digest());
    let conflicting = DenyAuditIntent::prepare(DenyAuditInput {
        action: "write".into(),
        ..input.clone()
    })
    .unwrap();
    assert!(matches!(
        persist_deny_audit(&pool, &conflicting, DEADLINE).await,
        Err(DenyAuditError::Conflict)
    ));
    assert!(matches!(
        reconcile_deny_audit(&pool, &conflicting, DEADLINE).await,
        Err(DenyAuditError::Conflict)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id = ?")
            .bind(input.audit_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
    pool.close().await;
    assert!(matches!(
        reconcile_deny_audit(&pool, &intent, DEADLINE).await,
        Err(DenyAuditError::Unknown)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn blocked_deny_audit_returns_unknown_without_a_second_record() {
    let pool = isolated_pool().await;
    let input = DenyAuditInput {
        audit_id: id(),
        actor: actor(),
        session_id: id(),
        resource: "invoice".into(),
        action: "read".into(),
        reason: DenyReason::NoMatchingAllow,
        target_digest: [3; 32],
        dependencies_digest: [4; 32],
        decided_at: 100,
    };
    let intent = DenyAuditIntent::prepare(input.clone()).unwrap();
    persist_deny_audit(&pool, &intent, DEADLINE).await.unwrap();
    let mut owner = pool.begin().await.unwrap();
    sqlx::query("SELECT audit_id FROM unified_auth_deny_audit WHERE audit_id=? FOR UPDATE")
        .bind(input.audit_id.as_bytes().as_slice())
        .fetch_one(&mut *owner)
        .await
        .unwrap();
    let limited_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let writer_pool = limited_pool.clone();
    let writer_intent = intent.clone();
    let writer = tokio::spawn(async move {
        persist_deny_audit(&writer_pool, &writer_intent, Duration::from_secs(20)).await
    });
    let waited_for_lock = tokio::time::timeout(Duration::from_secs(18), async {
        loop {
            let waiters: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.innodb_trx \
                 WHERE trx_state = 'LOCK WAIT' \
                 AND trx_query LIKE 'INSERT INTO unified_auth_deny_audit%'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiters > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok();
    let retained_permit = limited_pool.size() == 1 && limited_pool.num_idle() == 0;
    let competing = reconcile_deny_audit(&limited_pool, &intent, Duration::from_millis(250)).await;
    assert!(matches!(competing, Err(DenyAuditError::Unknown)));
    let result = writer.await.unwrap();
    assert!(matches!(result, Err(DenyAuditError::Unknown)));
    let result = reconcile_deny_audit(&pool, &intent, Duration::from_millis(250)).await;
    assert!(matches!(result, Err(DenyAuditError::Unknown)));
    owner.rollback().await.unwrap();
    assert!(
        waited_for_lock,
        "no MySQL audit insert was observed waiting on the row lock"
    );
    assert!(
        retained_permit,
        "blocked audit writer released the only pool permit"
    );
    let started = std::time::Instant::now();
    let observed = reconcile_deny_audit(&pool, &intent, DEADLINE)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "reconcile after unlocking failed after {:?}: {error:?}",
                started.elapsed()
            )
        });
    assert_eq!(observed.audit_id(), input.audit_id);
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=?")
            .bind(input.audit_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn ledger_capture_rejects_missing_audit_from_atomic_batch() {
    let pool = isolated_pool().await;
    let actor = actor();
    let batch_id = id();
    let aggregate = id();
    let changes: Vec<_> = (1..=2)
        .map(|generation| synthetic_governance_change(actor, aggregate, generation))
        .collect();
    let events: Vec<_> = changes
        .iter()
        .map(|change| change.event().clone())
        .collect();
    let digest = governance_batch_digest(batch_id, actor, actor.tenant_id, &events).unwrap();
    let admission = [11u8; 32];
    let scope = [12u8; 32];
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_governance_batch (batch_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,operation_count,batch_digest,admission_digest,scope_digest,committed_at) VALUES (?,?,?,?,?,?,2,?,?,?,100)")
        .bind(batch_id.as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice()).bind(actor.user_card_id.as_bytes().as_slice())
        .bind(actor.tenant_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice()).bind(digest.as_slice()).bind(admission.as_slice()).bind(scope.as_slice()).execute(&mut *tx).await.unwrap();
    for (ordinal, (event, change)) in events.iter().zip(&changes).enumerate() {
        sqlx::query("INSERT INTO unified_auth_operation (operation_id,message_id,batch_id,batch_ordinal,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,event_schema_version,event_kind,aggregate_id,previous_generation,next_generation,change_digest,committed_at) VALUES (?,?,?,?,?,?,?,?,?,1,'CARD_BINDING_CHANGED',?,?,?,?,100)")
            .bind(event.operation_id.as_bytes().as_slice()).bind(event.message_id.as_bytes().as_slice()).bind(batch_id.as_bytes().as_slice()).bind(ordinal as u16)
            .bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice()).bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice())
            .bind(actor.tenant_id.as_bytes().as_slice()).bind(aggregate.as_bytes().as_slice()).bind(event.previous_generation.get()).bind(event.next_generation.get()).bind(event.change_digest.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_governance_audit (operation_id,admission_digest,scope_digest,change_bytes) VALUES (?,?,?,?)")
            .bind(event.operation_id.as_bytes().as_slice()).bind(admission.as_slice()).bind(scope.as_slice())
            .bind(change.canonical_change_bytes()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_mutation_outbox (message_id,operation_id,delivery_state,lease_generation,attempt_count,available_at) VALUES (?,?,'PENDING',0,0,100)")
            .bind(event.message_id.as_bytes().as_slice()).bind(event.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();
    let capture = capture_batch_ledger(&pool, batch_id, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(capture.items.len(), 2);
    assert_eq!(capture.items[0].event, events[0]);
    // Forge a change from a different actor card, then one with confirmation
    // after the batch time. Both have matching change and batch digests.
    let mut forged_draft = changes[0].draft().clone();
    forged_draft.actor.user_card_id = id();
    assert_ne!(forged_draft.actor.user_card_id, actor.user_card_id);
    let forged = PreparedGovernanceChange::prepare(forged_draft).unwrap();
    let mut future_draft = changes[0].draft().clone();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut future_draft.action else {
        unreachable!()
    };
    confirmation.confirmed_at = b"101".to_vec();
    let future = PreparedGovernanceChange::prepare(future_draft).unwrap();
    for invalid in [forged, future] {
        let mut forged_events = events.clone();
        forged_events[0] = invalid.event().clone();
        let forged_batch_digest =
            governance_batch_digest(batch_id, actor, actor.tenant_id, &forged_events).unwrap();
        let mut tamper = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_operation SET change_digest=? WHERE operation_id=?")
            .bind(invalid.event().change_digest.as_slice())
            .bind(events[0].operation_id.as_bytes().as_slice())
            .execute(&mut *tamper)
            .await
            .unwrap();
        sqlx::query("UPDATE unified_auth_governance_audit SET change_bytes=? WHERE operation_id=?")
            .bind(invalid.canonical_change_bytes())
            .bind(events[0].operation_id.as_bytes().as_slice())
            .execute(&mut *tamper)
            .await
            .unwrap();
        sqlx::query("UPDATE unified_auth_governance_batch SET batch_digest=? WHERE batch_id=?")
            .bind(forged_batch_digest.as_slice())
            .bind(batch_id.as_bytes().as_slice())
            .execute(&mut *tamper)
            .await
            .unwrap();
        tamper.commit().await.unwrap();
        assert!(matches!(
            capture_batch_ledger(&pool, batch_id, CAPTURE_DEADLINE).await,
            Err(BatchLedgerError::Conflict)
        ));
        let mut restore = pool.begin().await.unwrap();
        sqlx::query("UPDATE unified_auth_operation SET change_digest=? WHERE operation_id=?")
            .bind(events[0].change_digest.as_slice())
            .bind(events[0].operation_id.as_bytes().as_slice())
            .execute(&mut *restore)
            .await
            .unwrap();
        sqlx::query("UPDATE unified_auth_governance_audit SET change_bytes=? WHERE operation_id=?")
            .bind(changes[0].canonical_change_bytes())
            .bind(events[0].operation_id.as_bytes().as_slice())
            .execute(&mut *restore)
            .await
            .unwrap();
        sqlx::query("UPDATE unified_auth_governance_batch SET batch_digest=? WHERE batch_id=?")
            .bind(digest.as_slice())
            .bind(batch_id.as_bytes().as_slice())
            .execute(&mut *restore)
            .await
            .unwrap();
        restore.commit().await.unwrap();
    }
    sqlx::query("DELETE FROM unified_auth_governance_audit WHERE operation_id = ?")
        .bind(events[1].operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let incomplete = capture_batch_ledger(&pool, batch_id, CAPTURE_DEADLINE).await;
    assert!(
        matches!(incomplete, Err(BatchLedgerError::Incomplete)),
        "unexpected ledger result: {incomplete:?}"
    );
}
