//! Isolated transaction tests for the inaccessible write primitive.

use std::{env, net::IpAddr, num::NonZeroU64, str::FromStr, time::Duration};

use astral_common::unified_gateway::BoundUnifiedGovernanceRequest;
use astral_types::unified_authorization::{
    binding_confirmation_set_digest, rule_set_version_digest, BindingConfirmationRecord,
    CandidateIdentity, ExpectedBindingSet, ExpectedRuleSet, GovernanceDraft,
    IntegrityCheckedRuleSetVersion, PreparedGovernanceChange, RuleSetChangeConfirmationRecord,
};
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions},
    Connection, MySqlPool, Row,
};
use uuid::Uuid;

use crate::{
    unified_candidate::lock_governance_binding_candidates,
    unified_governance_reconcile::{reconcile_governance_ledger, GovernanceLedgerExpectation},
    UnifiedDatabaseAuthority,
};

use super::*;

use crate::commit_fault_proxy;
#[path = "request_fixture.rs"]
mod request_fixture;

const DEADLINE: Duration = Duration::from_secs(25);

fn id() -> AuthorizationId {
    AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes())
}

async fn isolated_pool() -> (MySqlPool, UnifiedDatabaseAuthority) {
    assert_eq!(env::var("RUST_INTEGRATION_REQUIRED").as_deref(), Ok("1"));
    let database = env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
    let run_id = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
    let server_uuid = env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let schema_sha = env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap();
    assert_eq!(database, format!("astral_rehearsal_{run_id}"));
    assert!(database.len() <= 64 && schema_sha.len() == 64);
    let url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(&url).unwrap();
    assert!(
        options.get_host() == "localhost"
            || options
                .get_host()
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    assert!(options.get_socket().is_none());
    assert_eq!(options.get_database(), Some(database.as_str()));
    let pool = MySqlPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(DEADLINE)
        .connect_with(options)
        .await
        .unwrap();
    crate::fresh_schema::verify(&pool, &server_uuid, &run_id).await;
    let authority = UnifiedDatabaseAuthority::new(server_uuid.parse().unwrap(), database).unwrap();
    (pool, authority)
}

struct Fixture {
    actor: CandidateIdentity,
    beneficiary: AuthorizationId,
    card: AuthorizationId,
    rule_set: AuthorizationId,
    current_hash: [u8; 32],
}

async fn fixture(pool: &MySqlPool) -> Fixture {
    let actor = CandidateIdentity {
        user_id: id(),
        identity_card_id: id(),
        user_card_id: id(),
        tenant_id: id(),
    };
    let beneficiary = id();
    let beneficiary_identity = id();
    let card = id();
    let rule_set = id();
    let content = br#"{"rules":[]}"#;
    let version = b"v1";
    let timestamp = b"100";
    let canonical = canonical_rule_set_version_bytes(version, content, timestamp);
    let current_hash = rule_set_version_digest(version, content, timestamp);
    let mut tx = pool.begin().await.unwrap();
    for user in [actor.user_id, beneficiary] {
        sqlx::query("INSERT INTO memory_user (user_id,user_state) VALUES (?,'ACTIVE')")
            .bind(user.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO memory_tenant (tenant_id,tenant_state) VALUES (?,'ACTIVE')")
        .bind(actor.tenant_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    for (identity, user) in [
        (actor.identity_card_id, actor.user_id),
        (beneficiary_identity, beneficiary),
    ] {
        sqlx::query("INSERT INTO memory_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
            .bind(identity.as_bytes().as_slice()).bind(user.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    }
    for (card_id, user) in [(actor.user_card_id, actor.user_id), (card, beneficiary)] {
        sqlx::query("INSERT INTO memory_user_card (user_card_id,user_id,tenant_id,status,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
            .bind(card_id.as_bytes().as_slice()).bind(user.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    }
    sqlx::query("INSERT INTO memory_rule_set (rule_set_id,owner_tenant_id,current_version_bytes,status,generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(rule_set.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice()).bind(version.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
        .bind(rule_set.as_bytes().as_slice()).bind(version.as_slice()).bind(content.as_slice()).bind(timestamp.as_slice()).bind(canonical.as_slice()).bind(current_hash.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO memory_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
        .bind(id().as_bytes().as_slice()).bind(rule_set.as_bytes().as_slice()).bind(version.as_slice()).bind(actor.user_id.as_bytes().as_slice()).bind(b"scope".as_slice()).bind(id().as_bytes().as_slice()).bind(timestamp.as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    Fixture {
        actor,
        beneficiary,
        card,
        rule_set,
        current_hash,
    }
}

fn prepare_batch(
    f: &Fixture,
) -> (
    GovernanceBatch,
    Vec<Option<AuthorizationId>>,
    AuthorizationId,
) {
    prepare_batch_as(f, f.actor)
}

fn prepare_batch_as(
    f: &Fixture,
    actor: CandidateIdentity,
) -> (
    GovernanceBatch,
    Vec<Option<AuthorizationId>>,
    AuthorizationId,
) {
    let operation = id();
    let binding = BindingRecord {
        binding_id: id(),
        user_card_id: f.card,
        rule_set_id: f.rule_set,
        layer: BindingLayer::Base,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        removal: None,
    };
    let confirmation = BindingConfirmationRecord {
        confirmation_id: id(),
        binding_id: binding.binding_id,
        rule_set_id: f.rule_set,
        observed_version: b"v1".to_vec(),
        confirmer_user_id: actor.user_id,
        scope: b"scope".to_vec(),
        operation_id: operation.as_bytes().to_vec(),
        confirmed_at: b"200".to_vec(),
        revocation: None,
    };
    let expected = ExpectedRuleSet {
        rule_set_id: f.rule_set,
        generation: NonZeroU64::MIN,
        current_version: b"v1".to_vec(),
        current_hash: f.current_hash,
    };
    let bind = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: operation,
        message_id: id(),
        actor,
        target_tenant_id: f.actor.tenant_id,
        expected_rule_set: Some(expected.clone()),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: f.card,
            generation: NonZeroU64::MIN,
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: f.beneficiary,
            binding: binding.clone(),
            confirmation: confirmation.clone(),
        },
    })
    .unwrap();
    let digest = binding_confirmation_set_digest(
        binding.binding_id,
        f.rule_set,
        std::slice::from_ref(&confirmation),
    )
    .unwrap();
    let unbind = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(),
        message_id: id(),
        actor,
        target_tenant_id: f.actor.tenant_id,
        expected_rule_set: Some(expected.clone()),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: f.card,
            generation: NonZeroU64::new(2).unwrap(),
        }),
        action: GovernanceAction::UnbindRuleSet {
            beneficiary_user_id: f.beneficiary,
            binding_before: binding.clone(),
            confirmation_set_digest: digest,
            affected_scope: b"scope".to_vec(),
            removed_at: 200,
        },
    })
    .unwrap();
    let content = br#"{"rules":[]}"#;
    let canonical = canonical_rule_set_version_bytes(b"v2", content, b"200");
    let hash = rule_set_version_digest(b"v2", content, b"200");
    let version =
        IntegrityCheckedRuleSetVersion::verify(b"v2", content, b"200", &canonical, &hash).unwrap();
    let publish_op = id();
    let publish_confirmation = RuleSetChangeConfirmationRecord {
        confirmation_id: id(),
        rule_set_id: f.rule_set,
        version: b"v2".to_vec(),
        confirmer_user_id: actor.user_id,
        affected_scope: b"scope".to_vec(),
        operation_id: publish_op.as_bytes().to_vec(),
        confirmed_at: b"200".to_vec(),
        revocation: None,
    };
    let replace = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: publish_op,
        message_id: id(),
        actor,
        target_tenant_id: f.actor.tenant_id,
        expected_rule_set: Some(expected),
        expected_binding_set: None,
        action: GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: f.rule_set,
            version,
            confirmation: publish_confirmation.clone(),
        },
    })
    .unwrap();
    let ids = vec![
        Some(confirmation.confirmation_id),
        None,
        Some(publish_confirmation.confirmation_id),
    ];
    (
        GovernanceBatch::prepare(id(), vec![bind, unbind, replace]).unwrap(),
        ids,
        binding.binding_id,
    )
}

#[derive(Clone, Copy)]
enum WriteScenario {
    Success,
    ChangedGeneration,
    DisabledCard,
    ActiveConsumer,
    MismatchedTime,
}

fn owned_transaction<'a>(
    pool: &'a MySqlPool,
    authority: &'a UnifiedDatabaseAuthority,
    request: &'a BoundUnifiedGovernanceRequest,
    confirmations: &'a [Option<AuthorizationId>],
    timeout: Duration,
) -> AuthorizedGovernanceTransaction<'a> {
    // Private test-only construction supplies dummy digests, not admission.
    AuthorizedGovernanceTransaction {
        pool,
        authority,
        request,
        admission_digest: [16; 32],
        scope_digest: [17; 32],
        confirmation_ids: confirmations,
        observed_at: 200,
        timeout,
    }
}

async fn apply_fixture(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    f: &Fixture,
    batch: &GovernanceBatch,
    confirmations: &[Option<AuthorizationId>],
    scenario: WriteScenario,
) {
    let mut connection = pool.acquire().await.unwrap();
    connection.close_on_drop();
    let mut tx = connection.begin().await.unwrap();
    let mut cards = lock_governance_binding_candidates(&mut tx, authority, batch, 200, DEADLINE)
        .await
        .unwrap();
    let mut sets = cards
        .lock_rule_sets(authority, batch, DEADLINE)
        .await
        .unwrap();
    let mut confirmations_guard = sets
        .lock_binding_confirmations(authority, batch, 200, DEADLINE)
        .await
        .unwrap();
    let mut impacts = confirmations_guard
        .lock_affected_bindings(authority, batch, DEADLINE)
        .await
        .unwrap();
    if matches!(scenario, WriteScenario::ChangedGeneration) {
        sqlx::query("UPDATE memory_rule_set SET generation=2 WHERE rule_set_id=?")
            .bind(f.rule_set.as_bytes().as_slice())
            .execute(&mut **impacts.transaction())
            .await
            .unwrap();
    }
    // This private test construction is deliberately impossible for a service:
    // it supplies no real PolicyEngine admission or authoritative proof.
    let write = AuthorizedGovernanceWrite {
        action_at: 200,
        guard: impacts,
        batch,
        admission_digest: [16; 32],
        scope_digest: [17; 32],
        confirmation_ids: confirmations,
        observed_at: 200,
        recorded_at: if matches!(scenario, WriteScenario::MismatchedTime) {
            201
        } else {
            200
        },
        signed_admission: None,
    };
    let result = write.apply().await;
    if !matches!(scenario, WriteScenario::Success) {
        assert!(matches!(result, Err(GovernanceWriteError::Conflict)));
    } else {
        let pending = result.unwrap();
        assert_eq!(pending.batch_id(), batch.batch_id());
        assert_eq!(pending.batch_digest(), batch.digest());
        assert_eq!(pending.recorded_at(), 200);
        let visible: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?",
        )
        .bind(batch.batch_id().as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(visible, 0);
    }
    drop(confirmations_guard);
    drop(sets);
    drop(cards);
    if !matches!(scenario, WriteScenario::Success) {
        tx.rollback().await.unwrap();
    } else {
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn source_audit_and_outbox_commit_or_roll_back_together() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, binding) = prepare_batch(&f);
    apply_fixture(
        &pool,
        &authority,
        &f,
        &batch,
        &confirmations,
        WriteScenario::Success,
    )
    .await;
    let row = sqlx::query(
        "SELECT removed_at,removed_by FROM memory_card_rule_set_binding WHERE binding_id=?",
    )
    .bind(binding.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row.try_get::<Option<i64>, _>("removed_at").unwrap(),
        Some(200)
    );
    assert_eq!(
        row.try_get::<Option<Vec<u8>>, _>("removed_by")
            .unwrap()
            .unwrap(),
        f.actor.user_id.as_bytes()
    );
    let card_generation: u64 = sqlx::query_scalar(
        "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
    )
    .bind(f.card.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(card_generation, 3);
    let row = sqlx::query(
        "SELECT current_version_bytes,generation FROM memory_rule_set WHERE rule_set_id=?",
    )
    .bind(f.rule_set.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row.try_get::<Vec<u8>, _>("current_version_bytes").unwrap(),
        b"v2"
    );
    assert_eq!(row.try_get::<u64, _>("generation").unwrap(), 2);
    let expected = GovernanceLedgerExpectation::without_commit_time(
        &batch,
        [16; 32],
        [17; 32],
        &confirmations,
    )
    .unwrap();
    let receipt = reconcile_governance_ledger(&pool, &authority, &expected, DEADLINE)
        .await
        .unwrap();
    assert_eq!(receipt.operation_count(), 3);
    assert_eq!(receipt.committed_at(), 200);
    for change in batch.changes() {
        let stored: Vec<u8> = sqlx::query_scalar(
            "SELECT change_bytes FROM unified_auth_governance_audit WHERE operation_id=?",
        )
        .bind(change.event().operation_id.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored, change.canonical_change_bytes());
    }

    let failed = fixture(&pool).await;
    let (failed_batch, failed_confirmations, failed_binding) = prepare_batch(&failed);
    apply_fixture(
        &pool,
        &authority,
        &failed,
        &failed_batch,
        &failed_confirmations,
        WriteScenario::ChangedGeneration,
    )
    .await;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_card_rule_set_binding WHERE binding_id=?")
            .bind(failed_binding.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(failed_batch.batch_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    let generation: u64 = sqlx::query_scalar(
        "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
    )
    .bind(failed.card.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(generation, 1);
    let row = sqlx::query(
        "SELECT current_version_bytes,generation FROM memory_rule_set WHERE rule_set_id=?",
    )
    .bind(failed.rule_set.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row.try_get::<Vec<u8>, _>("current_version_bytes").unwrap(),
        b"v1"
    );
    assert_eq!(row.try_get::<u64, _>("generation").unwrap(), 1);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM memory_rule_set_version WHERE rule_set_id=? AND version_bytes=?",
    )
    .bind(failed.rule_set.as_bytes().as_slice())
    .bind(b"v2".as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 0);

    let different_time = fixture(&pool).await;
    let (time_batch, time_confirmations, time_binding) = prepare_batch(&different_time);
    apply_fixture(
        &pool,
        &authority,
        &different_time,
        &time_batch,
        &time_confirmations,
        WriteScenario::MismatchedTime,
    )
    .await;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_card_rule_set_binding WHERE binding_id=?")
            .bind(time_binding.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(time_batch.batch_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn disabled_card_allows_unbind_but_not_a_new_binding() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (full, confirmations, binding_id) = prepare_batch(&f);
    let bind_batch = GovernanceBatch::prepare(id(), vec![full.changes()[0].clone()]).unwrap();
    apply_fixture(
        &pool,
        &authority,
        &f,
        &bind_batch,
        &confirmations[..1],
        WriteScenario::Success,
    )
    .await;
    let changed = sqlx::query("UPDATE memory_user_card SET status='DISABLED',binding_set_generation=3 WHERE user_card_id=? AND binding_set_generation=2")
        .bind(f.card.as_bytes().as_slice()).execute(&pool).await.unwrap();
    assert_eq!(changed.rows_affected(), 1);

    let mut remove = full.changes()[1].draft().clone();
    remove.expected_binding_set.as_mut().unwrap().generation = NonZeroU64::new(3).unwrap();
    let remove_batch = GovernanceBatch::prepare(
        id(),
        vec![PreparedGovernanceChange::prepare(remove).unwrap()],
    )
    .unwrap();
    apply_fixture(
        &pool,
        &authority,
        &f,
        &remove_batch,
        &[None],
        WriteScenario::Success,
    )
    .await;
    let removed_at: Option<i64> = sqlx::query_scalar(
        "SELECT removed_at FROM memory_card_rule_set_binding WHERE binding_id=?",
    )
    .bind(binding_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(removed_at, Some(200));
    let generation: u64 = sqlx::query_scalar(
        "SELECT binding_set_generation FROM memory_user_card WHERE user_card_id=?",
    )
    .bind(f.card.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(generation, 4);

    let mut add = full.changes()[0].draft().clone();
    add.operation_id = id();
    add.message_id = id();
    add.expected_binding_set.as_mut().unwrap().generation = NonZeroU64::new(4).unwrap();
    let GovernanceAction::BindRuleSet {
        binding,
        confirmation,
        ..
    } = &mut add.action
    else {
        unreachable!()
    };
    binding.binding_id = id();
    confirmation.confirmation_id = id();
    confirmation.binding_id = binding.binding_id;
    confirmation.operation_id = add.operation_id.as_bytes().to_vec();
    let rejected_binding = binding.binding_id;
    let rejected_confirmation = confirmation.confirmation_id;
    let add_batch =
        GovernanceBatch::prepare(id(), vec![PreparedGovernanceChange::prepare(add).unwrap()])
            .unwrap();
    apply_fixture(
        &pool,
        &authority,
        &f,
        &add_batch,
        &[Some(rejected_confirmation)],
        WriteScenario::DisabledCard,
    )
    .await;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_card_rule_set_binding WHERE binding_id=?")
            .bind(rejected_binding.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(add_batch.batch_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn owned_transaction_commits_and_rechecks_the_exact_ledger() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, binding_id) = prepare_batch(&f);
    let request = request_fixture::signed_request(&pool, &batch).await;
    let receipt = owned_transaction(&pool, &authority, &request, &confirmations, DEADLINE)
        .commit()
        .await
        .unwrap();
    let expected =
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &confirmations, 200).unwrap();
    assert!(receipt.matches(&authority, &expected));
    assert_eq!(receipt.operation_count(), 3);
    let removed_at: Option<i64> = sqlx::query_scalar(
        "SELECT removed_at FROM memory_card_rule_set_binding WHERE binding_id=?",
    )
    .bind(binding_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(removed_at, Some(200));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn owned_transaction_rejects_revoked_signed_session_before_writing() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, binding_id) = prepare_batch(&f);
    let request = request_fixture::signed_request(&pool, &batch).await;
    sqlx::query("UPDATE unified_auth_access_token SET token_state='REVOKED' WHERE token_id=?")
        .bind(request.gateway().context().token_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let result = owned_transaction(&pool, &authority, &request, &confirmations, DEADLINE)
        .commit()
        .await;
    assert!(matches!(result, Err(GovernanceCommitError::Conflict)));
    let batches: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    let bindings: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_card_rule_set_binding WHERE binding_id=?")
            .bind(binding_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((batches, bindings), (0, 0));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn owned_transaction_rejects_disabled_or_expired_actor_card() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, binding_id) = prepare_batch(&f);
    let request = request_fixture::signed_request(&pool, &batch).await;
    sqlx::query("UPDATE memory_user_card SET status='DISABLED' WHERE user_card_id=?")
        .bind(f.actor.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        owned_transaction(&pool, &authority, &request, &confirmations, DEADLINE)
            .commit()
            .await,
        Err(GovernanceCommitError::Conflict)
    ));
    sqlx::query(
        "UPDATE memory_user_card SET status='ACTIVE', valid_until=200 WHERE user_card_id=?",
    )
    .bind(f.actor.user_card_id.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        owned_transaction(&pool, &authority, &request, &confirmations, DEADLINE)
            .commit()
            .await,
        Err(GovernanceCommitError::Conflict)
    ));
    let batches: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    let bindings: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_card_rule_set_binding WHERE binding_id=?")
            .bind(binding_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((batches, bindings), (0, 0));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn owned_transaction_holds_actor_card_until_governance_commit() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, _) = prepare_batch(&f);
    let request = request_fixture::signed_request(&pool, &batch).await;
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT user_card_id FROM memory_user_card WHERE user_card_id=? FOR UPDATE")
        .bind(f.card.as_bytes().as_slice())
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    let owner = owned_transaction(&pool, &authority, &request, &confirmations, DEADLINE);
    let concurrent = async {
        let target_wait = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'SELECT LEFT(user_id,17)%memory_user_card%FOR UPDATE'",
                ).fetch_one(&pool).await.unwrap();
                if count > 0 { break; }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await.is_ok();
        if !target_wait {
            blocker.rollback().await.unwrap();
            return (false, false, 0);
        }
        let disable =
            sqlx::query("UPDATE memory_user_card SET status='DISABLED' WHERE user_card_id=?")
                .bind(f.actor.user_card_id.as_bytes().as_slice())
                .execute(&pool);
        let observe = async {
            let actor_wait = tokio::time::timeout(Duration::from_secs(6), async {
                loop {
                    let count: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'UPDATE memory_user_card SET status=%'",
                    ).fetch_one(&pool).await.unwrap();
                    if count > 0 { break; }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }).await.is_ok();
            blocker.rollback().await.unwrap();
            actor_wait
        };
        let (updated, actor_wait) = tokio::join!(disable, observe);
        (true, actor_wait, updated.unwrap().rows_affected())
    };
    let (result, (target_wait, actor_wait, updated)) = tokio::join!(owner.commit(), concurrent);
    assert!(
        target_wait && actor_wait,
        "did not observe target and actor lock waits"
    );
    assert_eq!(updated, 1);
    let expected =
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &confirmations, 200).unwrap();
    assert!(result.unwrap().matches(&authority, &expected));
    let state: Vec<u8> =
        sqlx::query_scalar("SELECT status FROM memory_user_card WHERE user_card_id=?")
            .bind(f.actor.user_card_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, b"DISABLED");
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn governance_locks_cross_tenant_pairs_in_a_common_order() {
    let (pool, authority) = isolated_pool().await;
    let first = fixture(&pool).await;
    let second = fixture(&pool).await;
    let (first_batch, first_confirmations, _) = prepare_batch_as(&first, second.actor);
    let (second_batch, second_confirmations, _) = prepare_batch_as(&second, first.actor);
    let first_request = request_fixture::signed_request(&pool, &first_batch).await;
    let second_request = request_fixture::signed_request(&pool, &second_batch).await;
    let first_owner = owned_transaction(
        &pool,
        &authority,
        &first_request,
        &first_confirmations,
        DEADLINE,
    );
    let second_owner = owned_transaction(
        &pool,
        &authority,
        &second_request,
        &second_confirmations,
        DEADLINE,
    );
    let (first_result, second_result) = tokio::join!(first_owner.commit(), second_owner.commit());
    let first_expected = GovernanceLedgerExpectation::new(
        &first_batch,
        [16; 32],
        [17; 32],
        &first_confirmations,
        200,
    )
    .unwrap();
    let second_expected = GovernanceLedgerExpectation::new(
        &second_batch,
        [16; 32],
        [17; 32],
        &second_confirmations,
        200,
    )
    .unwrap();
    assert!(first_result.unwrap().matches(&authority, &first_expected));
    assert!(second_result.unwrap().matches(&authority, &second_expected));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn owned_transaction_holds_signed_session_until_governance_commit() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, _) = prepare_batch(&f);
    let request = request_fixture::signed_request(&pool, &batch).await;
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT tenant_id FROM memory_tenant WHERE tenant_id=? FOR UPDATE")
        .bind(batch.target_tenant_id().as_bytes().as_slice())
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    let owner = owned_transaction(&pool, &authority, &request, &confirmations, DEADLINE);
    let family = request.gateway().context().family_id;
    let concurrent = async {
        let tenant_wait = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'SELECT LEFT(tenant_id,17)%memory_tenant%FOR UPDATE'",
                )
                .fetch_one(&pool).await.unwrap();
                if count > 0 { break; }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await.is_ok();
        if !tenant_wait {
            blocker.rollback().await.unwrap();
            return (false, false, 0);
        }
        let revoke = sqlx::query(
            "UPDATE unified_auth_session_family SET family_state='REVOKED' WHERE family_id=?",
        )
        .bind(family.as_bytes().as_slice())
        .execute(&pool);
        let observe = async {
            let family_wait = tokio::time::timeout(Duration::from_secs(6), async {
                loop {
                    let count: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'UPDATE unified_auth_session_family SET family_state=%'",
                    )
                    .fetch_one(&pool).await.unwrap();
                    if count > 0 { break; }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }).await.is_ok();
            blocker.rollback().await.unwrap();
            family_wait
        };
        let (updated, family_wait) = tokio::join!(revoke, observe);
        (true, family_wait, updated.unwrap().rows_affected())
    };
    let (result, (tenant_wait, family_wait, updated)) = tokio::join!(owner.commit(), concurrent);
    assert!(
        tenant_wait && family_wait,
        "did not observe both lock waits"
    );
    assert_eq!(updated, 1);
    let receipt = result.unwrap();
    let expected =
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &confirmations, 200).unwrap();
    assert!(receipt.matches(&authority, &expected));
    let state: Vec<u8> = sqlx::query_scalar(
        "SELECT family_state FROM unified_auth_session_family WHERE family_id=?",
    )
    .bind(family.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, b"REVOKED");
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn owned_transaction_rolls_back_a_late_database_failure() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, binding_id) = prepare_batch(&f);
    let request = request_fixture::signed_request(&pool, &batch).await;
    // The trigger belongs only to this disposable schema and fails after the
    // earlier binding, unbinding, version and audit rows have been staged.
    sqlx::raw_sql("CREATE TRIGGER ual_test_fail_third_operation BEFORE INSERT ON unified_auth_operation FOR EACH ROW BEGIN IF NEW.batch_ordinal = 2 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'isolated test failure'; END IF; END")
        .execute(&pool).await.unwrap();
    let result = owned_transaction(&pool, &authority, &request, &confirmations, DEADLINE)
        .commit()
        .await;
    sqlx::raw_sql("DROP TRIGGER ual_test_fail_third_operation")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(result, Err(GovernanceCommitError::Unknown)));
    let batches: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    let bindings: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_card_rule_set_binding WHERE binding_id=?")
            .bind(binding_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    let version: Vec<u8> =
        sqlx::query_scalar("SELECT current_version_bytes FROM memory_rule_set WHERE rule_set_id=?")
            .bind(f.rule_set.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((batches, bindings), (0, 0));
    assert_eq!(version, b"v1");
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn owned_transaction_timeout_cannot_commit_after_lock_release() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, binding_id) = prepare_batch(&f);
    let request = request_fixture::signed_request(&pool, &batch).await;
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT tenant_id FROM memory_tenant WHERE tenant_id=? FOR UPDATE")
        .bind(batch.target_tenant_id().as_bytes().as_slice())
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    let owner = owned_transaction(
        &pool,
        &authority,
        &request,
        &confirmations,
        Duration::from_secs(8),
    );
    let observed = async {
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'SELECT LEFT(tenant_id,17)%memory_tenant%FOR UPDATE'",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                if waiting > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .is_ok()
    };
    let (result, observed_wait) = tokio::join!(owner.commit(), observed);
    blocker.rollback().await.unwrap();
    assert!(
        observed_wait,
        "transaction did not reach the tenant row lock"
    );
    assert!(matches!(result, Err(GovernanceCommitError::Unknown)));
    // Give a cancelled server-side statement time to finish after the lock is
    // released; its discarded connection must never later commit the batch.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let batches: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch.batch_id().as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    let bindings: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_card_rule_set_binding WHERE binding_id=?")
            .bind(binding_id.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((batches, bindings), (0, 0));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn lost_commit_response_remains_unknown_and_reconciles_original_batch() {
    use sqlx::mysql::MySqlSslMode;

    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (batch, confirmations, binding_id) = prepare_batch(&f);
    let request = request_fixture::signed_request(&pool, &batch).await;
    let url = env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    let options = MySqlConnectOptions::from_str(&url).unwrap();
    let upstream: std::net::SocketAddr =
        format!("127.0.0.1:{}", options.get_port()).parse().unwrap();
    let (address, proxy) = commit_fault_proxy::start(upstream, false).await.unwrap();
    let proxy_options = options
        .host("127.0.0.1")
        .port(address.port())
        .ssl_mode(MySqlSslMode::Disabled);
    let proxy_pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(DEADLINE)
        .connect_with(proxy_options)
        .await
        .unwrap();
    let result = owned_transaction(&proxy_pool, &authority, &request, &confirmations, DEADLINE)
        .commit()
        .await;
    let observed_ok = tokio::time::timeout(DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        observed_ok,
        "proxy did not drop a successful COMMIT response"
    );
    assert!(matches!(result, Err(GovernanceCommitError::Unknown)));
    let expectation = GovernanceLedgerExpectation::without_commit_time(
        &batch,
        [16; 32],
        [17; 32],
        &confirmations,
    )
    .unwrap();
    let receipt = reconcile_governance_ledger(&pool, &authority, &expectation, DEADLINE)
        .await
        .unwrap();
    assert!(receipt.matches(&authority, &expectation));
    assert_eq!(receipt.operation_count(), 3);
    let removed_at: Option<i64> = sqlx::query_scalar(
        "SELECT removed_at FROM memory_card_rule_set_binding WHERE binding_id=?",
    )
    .bind(binding_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(removed_at, Some(200));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn governance_confirmation_card_and_retirement_share_the_source_ledger() {
    let (pool, authority) = isolated_pool().await;
    let f = fixture(&pool).await;
    let (full, ids, _) = prepare_batch(&f);
    let bind = full.changes()[0].clone();
    let mut draft = bind.draft().clone();
    let GovernanceAction::BindRuleSet {
        binding,
        mut confirmation,
        ..
    } = draft.action.clone()
    else {
        unreachable!()
    };
    let head = draft.expected_rule_set.clone().unwrap();
    let batch = GovernanceBatch::prepare(id(), vec![bind]).unwrap();
    apply_fixture(
        &pool,
        &authority,
        &f,
        &batch,
        &ids[..1],
        WriteScenario::Success,
    )
    .await;
    let mut history = vec![confirmation.clone()];
    let digest = |rows: &[BindingConfirmationRecord]| {
        binding_confirmation_set_digest(binding.binding_id, f.rule_set, rows).unwrap()
    };
    draft.operation_id = id();
    draft.message_id = id();
    draft.expected_binding_set.as_mut().unwrap().generation = NonZeroU64::new(2).unwrap();
    draft.action = GovernanceAction::RevokeConfirmation {
        beneficiary_user_id: f.beneficiary,
        binding_before: binding.clone(),
        confirmation_id: confirmation.confirmation_id,
        confirmation_set_digest: digest(&history),
        revoked_at: 200,
    };
    let revoke = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    history[0].revocation = Some(astral_types::unified_authorization::Removal {
        removed_by: f.actor.user_id,
        removed_at: 200,
    });
    draft.operation_id = id();
    draft.message_id = id();
    draft.expected_binding_set.as_mut().unwrap().generation = NonZeroU64::new(3).unwrap();
    confirmation.confirmation_id = id();
    confirmation.operation_id = draft.operation_id.as_bytes().to_vec();
    confirmation.confirmed_at = b"200".to_vec();
    draft.action = GovernanceAction::ConfirmBinding {
        beneficiary_user_id: f.beneficiary,
        binding: binding.clone(),
        confirmation: confirmation.clone(),
        confirmation_set_digest: digest(&history),
    };
    let confirm = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    let batch = GovernanceBatch::prepare(id(), vec![revoke, confirm]).unwrap();
    let confirmations = [None, Some(confirmation.confirmation_id)];
    apply_fixture(
        &pool,
        &authority,
        &f,
        &batch,
        &confirmations,
        WriteScenario::Success,
    )
    .await;
    let expected =
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &confirmations, 200).unwrap();
    reconcile_governance_ledger(&pool, &authority, &expected, DEADLINE)
        .await
        .unwrap();
    let mut retirement = draft.clone();
    retirement.expected_binding_set = None;
    retirement.operation_id = id();
    retirement.message_id = id();
    retirement.action = GovernanceAction::RetireRuleSet;
    let retire = GovernanceBatch::prepare(
        id(),
        vec![PreparedGovernanceChange::prepare(retirement).unwrap()],
    )
    .unwrap();
    apply_fixture(
        &pool,
        &authority,
        &f,
        &retire,
        &[None],
        WriteScenario::ActiveConsumer,
    )
    .await;
    draft.expected_rule_set = None;
    for (generation, enable) in [(4, false), (5, true), (6, false)] {
        draft.operation_id = id();
        draft.message_id = id();
        draft.expected_binding_set.as_mut().unwrap().generation =
            NonZeroU64::new(generation).unwrap();
        draft.action = GovernanceAction::SetUserCardState {
            user_card_id: f.card,
            beneficiary_user_id: f.beneficiary,
            enable,
            rule_sets: vec![head.clone()],
        };
        let card = GovernanceBatch::prepare(
            id(),
            vec![PreparedGovernanceChange::prepare(draft.clone()).unwrap()],
        )
        .unwrap();
        apply_fixture(
            &pool,
            &authority,
            &f,
            &card,
            &[None],
            WriteScenario::Success,
        )
        .await;
    }
    apply_fixture(
        &pool,
        &authority,
        &f,
        &retire,
        &[None],
        WriteScenario::Success,
    )
    .await;
    let retained:i64=sqlx::query_scalar("SELECT COUNT(*) FROM memory_card_rule_set_binding b JOIN memory_rule_set r ON r.rule_set_id=b.rule_set_id WHERE b.binding_id=? AND b.removed_at IS NULL AND r.generation=2 AND r.status='RETIRED'").bind(binding.binding_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(retained, 1);
}
