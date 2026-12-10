//! Real MySQL publication commits over isolated, synthetic governance records.

use astral_db::{
    unified_publication::{
        bootstrap_unified_publication, commit_unified_publication,
        inspect_unified_bootstrap_source, prepare_unified_publication,
        read_committed_publication_chain, reconcile_unified_bootstrap,
        reconcile_unified_publication, reconcile_unified_publication_event, PublicationReadBudget,
        PublicationWriteBudget, PublicationWriteError,
    },
    unified_publication_lease::{
        claim_publication_lease, release_publication_lease, PublicationLeaseGrant,
        PublicationLeaseRequest,
    },
};
use astral_types::unified_authorization::{GovernanceEventKind, PublicationScope};
use sqlx::{MySql, Transaction};

use super::*;

use super::super::commit_fault_proxy;

fn write_budget() -> PublicationWriteBudget {
    PublicationWriteBudget::new(read_budget(), 8, CAPTURE_DEADLINE).unwrap()
}

fn read_budget() -> PublicationReadBudget {
    PublicationReadBudget::new(8, 8, 8, 16, CAPTURE_DEADLINE).unwrap()
}

async fn lease(pool: &MySqlPool, scope: PublicationScope) -> PublicationLeaseGrant {
    let request = PublicationLeaseRequest::new(
        scope,
        std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
        b"isolated-publisher".to_vec(),
        id(),
        Duration::from_secs(60),
    )
    .unwrap();
    claim_publication_lease(pool, &request, CAPTURE_DEADLINE)
        .await
        .unwrap()
}

/// The digest values in this fixture are synthetic; the publisher must not
/// interpret them as evidence of a real PolicyEngine admission.
async fn stage_ledger(tx: &mut Transaction<'_, MySql>, batch: &GovernanceBatch) {
    let actor = batch.actor();
    let admission = [71u8; 32];
    let scope_digest = [72u8; 32];
    sqlx::query("INSERT INTO unified_auth_governance_batch (batch_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,operation_count,batch_digest,admission_digest,scope_digest,committed_at) VALUES (?,?,?,?,?,?,?,?,?,?,200)")
        .bind(batch.batch_id().as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice())
        .bind(actor.identity_card_id.as_bytes().as_slice()).bind(actor.user_card_id.as_bytes().as_slice())
        .bind(actor.tenant_id.as_bytes().as_slice()).bind(batch.target_tenant_id().as_bytes().as_slice())
        .bind(batch.changes().len() as u16).bind(batch.digest().as_slice())
        .bind(admission.as_slice()).bind(scope_digest.as_slice()).execute(&mut **tx).await.unwrap();
    for (ordinal, change) in batch.changes().iter().enumerate() {
        let event = change.event();
        let kind = match event.kind {
            GovernanceEventKind::CardBindingChanged => "CARD_BINDING_CHANGED",
            GovernanceEventKind::RuleSetVersionChanged => "RULE_SET_VERSION_CHANGED",
        };
        let confirmation = match &change.draft().action {
            GovernanceAction::BindRuleSet { confirmation, .. } => {
                Some(confirmation.confirmation_id)
            }
            GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => {
                Some(confirmation.confirmation_id)
            }
            GovernanceAction::UnbindRuleSet { .. } => None,
        };
        sqlx::query("INSERT INTO unified_auth_operation (operation_id,message_id,batch_id,batch_ordinal,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,event_schema_version,event_kind,aggregate_id,previous_generation,next_generation,change_digest,committed_at) VALUES (?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,200)")
            .bind(event.operation_id.as_bytes().as_slice()).bind(event.message_id.as_bytes().as_slice())
            .bind(batch.batch_id().as_bytes().as_slice()).bind(ordinal as u16)
            .bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice())
            .bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice())
            .bind(event.tenant_id.as_bytes().as_slice()).bind(kind).bind(event.aggregate_id.as_bytes().as_slice())
            .bind(event.previous_generation.get()).bind(event.next_generation.get())
            .bind(event.change_digest.as_slice()).execute(&mut **tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_governance_audit (operation_id,admission_digest,scope_digest,change_bytes,confirmation_id) VALUES (?,?,?,?,?)")
            .bind(event.operation_id.as_bytes().as_slice()).bind(admission.as_slice()).bind(scope_digest.as_slice())
            .bind(change.canonical_change_bytes()).bind(confirmation.as_ref().map(|id| id.as_bytes().as_slice()))
            .execute(&mut **tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_mutation_outbox (message_id,operation_id,delivery_state,lease_generation,attempt_count,available_at) VALUES (?,?,'PENDING',0,0,200)")
            .bind(event.message_id.as_bytes().as_slice()).bind(event.operation_id.as_bytes().as_slice())
            .execute(&mut **tx).await.unwrap();
    }
}

async fn stage_unbind(pool: &MySqlPool, f: &Fixture) -> GovernanceBatch {
    let capture = capture_card_candidates(
        pool,
        f.identity,
        200,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let binding = capture.bindings[0].clone();
    let confirmations = capture.rules.binding_confirmations.get(&f.binding).unwrap();
    let confirmation_digest =
        binding_confirmation_set_digest(f.binding, f.rule_set, confirmations).unwrap();
    let current = capture.rules.rule_sets[&f.rule_set]
        .current_version
        .as_ref()
        .unwrap();
    let change = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(),
        message_id: id(),
        actor: f.identity,
        target_tenant_id: f.identity.tenant_id,
        expected_rule_set: ExpectedRuleSet {
            rule_set_id: f.rule_set,
            generation: NonZeroU64::MIN,
            current_version: current.version.clone(),
            current_hash: current.hash.clone().try_into().unwrap(),
        },
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: f.identity.user_card_id,
            generation: NonZeroU64::MIN,
        }),
        action: GovernanceAction::UnbindRuleSet {
            beneficiary_user_id: f.identity.user_id,
            binding_before: binding,
            confirmation_set_digest: confirmation_digest,
            affected_scope: b"test-scope".to_vec(),
            removed_at: 200,
        },
    })
    .unwrap();
    let batch = GovernanceBatch::prepare(id(), vec![change]).unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE unified_auth_card_rule_set_binding SET removed_at=200,removed_by=? WHERE binding_id=?")
        .bind(f.identity.user_id.as_bytes().as_slice()).bind(f.binding.as_bytes().as_slice())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE unified_auth_user_card SET binding_set_generation=2 WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    stage_ledger(&mut tx, &batch).await;
    tx.commit().await.unwrap();
    batch
}

async fn stage_deny_version(pool: &MySqlPool, f: &Fixture) -> GovernanceBatch {
    let capture = capture_card_candidates(
        pool,
        f.identity,
        200,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let current = capture.rules.rule_sets[&f.rule_set]
        .current_version
        .as_ref()
        .unwrap();
    let version = b"v2";
    let timestamp = b"200";
    let content = format!(
        r#"{{"rules":[{{"ruleId":"one","resource":"{}","action":"read","effect":"DENY"}}]}}"#,
        f.resource
    )
    .into_bytes();
    let input = canonical_rule_set_version_bytes(version, &content, timestamp);
    let hash = rule_set_version_digest(version, &content, timestamp);
    let checked =
        IntegrityCheckedRuleSetVersion::verify(version, &content, timestamp, &input, &hash)
            .unwrap();
    let operation = id();
    let confirmation = RuleSetChangeConfirmationRecord {
        confirmation_id: id(),
        rule_set_id: f.rule_set,
        version: version.to_vec(),
        confirmer_user_id: f.identity.user_id,
        affected_scope: b"test-scope".to_vec(),
        operation_id: operation.as_bytes().to_vec(),
        confirmed_at: timestamp.to_vec(),
        revocation: None,
    };
    let change = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: operation,
        message_id: id(),
        actor: f.identity,
        target_tenant_id: f.identity.tenant_id,
        expected_rule_set: ExpectedRuleSet {
            rule_set_id: f.rule_set,
            generation: NonZeroU64::MIN,
            current_version: current.version.clone(),
            current_hash: current.hash.clone().try_into().unwrap(),
        },
        expected_binding_set: None,
        action: GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: f.rule_set,
            version: checked,
            confirmation: confirmation.clone(),
        },
    })
    .unwrap();
    let batch = GovernanceBatch::prepare(id(), vec![change]).unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
        .bind(f.rule_set.as_bytes().as_slice()).bind(version.as_slice()).bind(content.as_slice())
        .bind(timestamp.as_slice()).bind(input.as_slice()).bind(hash.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_rule_set_change_confirmation (confirmation_id,rule_set_id,version_bytes,confirmer_user_id,affected_scope_bytes,operation_id,confirmed_at_bytes) VALUES (?,?,?,?,?,?,?)")
        .bind(confirmation.confirmation_id.as_bytes().as_slice()).bind(f.rule_set.as_bytes().as_slice())
        .bind(version.as_slice()).bind(f.identity.user_id.as_bytes().as_slice()).bind(confirmation.affected_scope.as_slice())
        .bind(operation.as_bytes().as_slice()).bind(timestamp.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query(
        "UPDATE unified_auth_rule_set SET current_version=?,generation=2 WHERE rule_set_id=?",
    )
    .bind(version.as_slice())
    .bind(f.rule_set.as_bytes().as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    stage_ledger(&mut tx, &batch).await;
    tx.commit().await.unwrap();
    batch
}

async fn new_unbound_ruleset(pool: &MySqlPool, f: &Fixture) -> PublicationScope {
    let rule_set = id();
    let version = b"v1";
    let timestamp = b"100";
    let content = format!(
        r#"{{"rules":[{{"ruleId":"one","resource":"{}","action":"read","effect":"ALLOW"}}]}}"#,
        f.resource
    )
    .into_bytes();
    let input = canonical_rule_set_version_bytes(version, &content, timestamp);
    let hash = rule_set_version_digest(version, &content, timestamp);
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_rule_set (rule_set_id,owner_tenant_id,current_version,rule_set_state,generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(rule_set.as_bytes().as_slice()).bind(f.identity.tenant_id.as_bytes().as_slice())
        .bind(version.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_rule_set_version (rule_set_id,version_bytes,content_bytes,timestamp_bytes,hash_input_bytes,hash_bytes) VALUES (?,?,?,?,?,?)")
        .bind(rule_set.as_bytes().as_slice()).bind(version.as_slice()).bind(content.as_slice())
        .bind(timestamp.as_slice()).bind(input.as_slice()).bind(hash.as_slice()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    PublicationScope {
        tenant_id: f.identity.tenant_id,
        aggregate_id: rule_set,
        kind: PublicationScopeKind::SharedRuleSet,
    }
}

fn approved_fixture_anchor(scope: PublicationScope, hash: [u8; 32]) -> PublicationBootstrapAnchor {
    // A synthetic approval marker is only valid inside this isolated fixture.
    PublicationBootstrapAnchor::prepare(scope, id(), hash, [82; 32], b"test-approval".to_vec(), 200)
        .unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn unbound_ruleset_bootstrap_is_atomic_and_fences_competing_initializers() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let scope = new_unbound_ruleset(&pool, &f).await;
    let source = inspect_unified_bootstrap_source(&pool, &owner, scope, write_budget())
        .await
        .unwrap();
    assert_eq!(source.scope(), scope);
    assert_eq!(source.generation(), NonZeroU64::MIN);
    let wrong = approved_fixture_anchor(scope, [99; 32]);
    assert!(matches!(
        bootstrap_unified_publication(&pool, &owner, &wrong, write_budget()).await,
        Err(PublicationWriteError::Conflict)
    ));
    let anchor = approved_fixture_anchor(scope, *source.artifact_hash());
    let (first, second) = tokio::join!(
        bootstrap_unified_publication(&pool, &owner, &anchor, write_budget()),
        bootstrap_unified_publication(&pool, &owner, &anchor, write_budget())
    );
    let receipt = match (first, second) {
        (Ok(receipt), Err(PublicationWriteError::Stale))
        | (Err(PublicationWriteError::Stale), Ok(receipt)) => receipt,
        _ => panic!("exactly one initializer must commit and the other must observe its head"),
    };
    assert_eq!(receipt.boundary(), &anchor.boundary());
    assert_eq!(
        reconcile_unified_bootstrap(&pool, &owner, &anchor, write_budget())
            .await
            .unwrap()
            .boundary(),
        &anchor.boundary()
    );
    let chain = read_committed_publication_chain(&pool, &owner, &anchor, read_budget())
        .await
        .unwrap();
    assert_eq!(chain.head(), &anchor.boundary());
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn new_card_bootstrap_rechecks_approved_source_before_commit() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let card = id();
    sqlx::query("INSERT INTO unified_auth_user_card (user_card_id,user_id,tenant_id,card_state,binding_set_generation) VALUES (?,?,?,'ACTIVE',1)")
        .bind(card.as_bytes().as_slice()).bind(f.identity.user_id.as_bytes().as_slice())
        .bind(f.identity.tenant_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
    let scope = PublicationScope {
        tenant_id: f.identity.tenant_id,
        aggregate_id: card,
        kind: PublicationScopeKind::CardBindings,
    };
    let source = inspect_unified_bootstrap_source(&pool, &owner, scope, write_budget())
        .await
        .unwrap();
    let anchor = approved_fixture_anchor(scope, *source.artifact_hash());
    sqlx::query("UPDATE unified_auth_user_card SET valid_until=9999999999 WHERE user_card_id=?")
        .bind(card.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        bootstrap_unified_publication(&pool, &owner, &anchor, write_budget()).await,
        Err(PublicationWriteError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_user_card SET valid_until=NULL WHERE user_card_id=?")
        .bind(card.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let receipt = bootstrap_unified_publication(&pool, &owner, &anchor, write_budget())
        .await
        .unwrap();
    assert_eq!(receipt.boundary(), &anchor.boundary());
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn lost_bootstrap_commit_response_reconciles_original_anchor() {
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};

    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let scope = new_unbound_ruleset(&pool, &f).await;
    let source = inspect_unified_bootstrap_source(&pool, &owner, scope, write_budget())
        .await
        .unwrap();
    let anchor = approved_fixture_anchor(scope, *source.artifact_hash());
    let options = (*pool.connect_options()).clone();
    let upstream = format!("127.0.0.1:{}", options.get_port()).parse().unwrap();
    let (address, proxy) = commit_fault_proxy::start(upstream, false).await.unwrap();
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
    let result = bootstrap_unified_publication(&proxy_pool, &owner, &anchor, write_budget()).await;
    let observed_ok = tokio::time::timeout(CAPTURE_DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        observed_ok,
        "proxy did not observe a successful COMMIT response"
    );
    assert!(matches!(result, Err(PublicationWriteError::Unknown)));
    let receipt = reconcile_unified_bootstrap(&pool, &owner, &anchor, write_budget())
        .await
        .unwrap();
    assert_eq!(receipt.boundary(), &anchor.boundary());
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn published_unbind_is_atomic_and_reconciles_exactly() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    for anchor in &f.anchors {
        assert!(matches!(
            prepare_unified_publication(&pool, &owner, anchor, write_budget()).await,
            Err(PublicationWriteError::NoChanges)
        ));
    }
    let batch = stage_unbind(&pool, &f).await;
    let anchor = &f.anchors[0];
    let prepared = prepare_unified_publication(&pool, &owner, anchor, write_budget())
        .await
        .unwrap();
    assert_eq!(prepared.plan().event_count, 1);
    assert_eq!(
        prepared.plan().last_message_id,
        batch.changes()[0].event().message_id
    );
    let grant = lease(&pool, anchor.scope()).await;
    let receipt = commit_unified_publication(&pool, &grant, &prepared, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(receipt.boundary(), &prepared.plan().next);
    assert!(matches!(
        commit_unified_publication(&pool, &grant, &prepared, CAPTURE_DEADLINE).await,
        Err(PublicationWriteError::Stale)
    ));
    assert_eq!(
        reconcile_unified_publication(&pool, &prepared, CAPTURE_DEADLINE)
            .await
            .unwrap()
            .boundary(),
        receipt.boundary()
    );
    let chain = read_committed_publication_chain(&pool, &owner, anchor, read_budget())
        .await
        .unwrap();
    assert_eq!(chain.head(), receipt.boundary());
    let event = batch.changes()[0].event();
    assert_eq!(
        reconcile_unified_publication_event(&pool, &owner, anchor, event, write_budget())
            .await
            .unwrap()
            .boundary(),
        receipt.boundary()
    );
    let mut forged = event.clone();
    forged.change_digest[0] ^= 1;
    assert!(matches!(
        reconcile_unified_publication_event(&pool, &owner, anchor, &forged, write_budget()).await,
        Err(PublicationWriteError::Conflict)
    ));
    forged.message_id = id();
    assert!(matches!(
        reconcile_unified_publication_event(&pool, &owner, anchor, &forged, write_budget()).await,
        Err(PublicationWriteError::Unknown)
    ));
    let snapshot = capture_unified_snapshot_candidate(
        &pool,
        &owner,
        &f.gateway,
        std::slice::from_ref(anchor),
        200,
        limits(),
    )
    .await
    .unwrap();
    let request = CandidateRequest {
        user_id: f.identity.user_id,
        card_tenant_id: f.identity.tenant_id,
        resource: &f.resource,
        action: "read",
        observed_at: 200,
        target: CandidateTarget::TypeOnly,
    };
    assert_eq!(
        snapshot
            .source()
            .analyze_untrusted_sources(&request)
            .analysis
            .outcome,
        CandidateOutcome::NoMatch
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn source_drift_quarantine_and_released_lease_prevent_publication() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let batch = stage_unbind(&pool, &f).await;
    let anchor = &f.anchors[0];
    let prepared = prepare_unified_publication(&pool, &owner, anchor, write_budget())
        .await
        .unwrap();
    let grant = lease(&pool, anchor.scope()).await;
    sqlx::query("UPDATE unified_auth_user_card SET valid_until=9999999999 WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        commit_unified_publication(&pool, &grant, &prepared, CAPTURE_DEADLINE).await,
        Err(PublicationWriteError::Stale)
    ));
    sqlx::query("UPDATE unified_auth_user_card SET valid_until=NULL WHERE user_card_id=?")
        .bind(f.identity.user_card_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let message = batch.changes()[0].event().message_id;
    sqlx::query(
        "UPDATE unified_auth_mutation_outbox SET delivery_state='QUARANTINED' WHERE message_id=?",
    )
    .bind(message.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        commit_unified_publication(&pool, &grant, &prepared, CAPTURE_DEADLINE).await,
        Err(PublicationWriteError::Stale)
    ));
    sqlx::query(
        "UPDATE unified_auth_mutation_outbox SET delivery_state='PENDING' WHERE message_id=?",
    )
    .bind(message.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    release_publication_lease(&pool, &grant, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        commit_unified_publication(&pool, &grant, &prepared, CAPTURE_DEADLINE).await,
        Err(PublicationWriteError::Stale)
    ));
    let chain = read_committed_publication_chain(&pool, &owner, anchor, read_budget())
        .await
        .unwrap();
    assert_eq!(chain.head(), &anchor.boundary());
    assert!(matches!(
        reconcile_unified_publication(&pool, &prepared, CAPTURE_DEADLINE).await,
        Err(PublicationWriteError::Unknown)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn incomplete_governance_ledger_is_not_published() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let batch = stage_unbind(&pool, &f).await;
    sqlx::query("DELETE FROM unified_auth_governance_audit WHERE operation_id=?")
        .bind(
            batch.changes()[0]
                .event()
                .operation_id
                .as_bytes()
                .as_slice(),
        )
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        prepare_unified_publication(&pool, &owner, &f.anchors[0], write_budget()).await,
        Err(PublicationWriteError::Incomplete)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn shared_ruleset_deny_is_published_and_reaches_the_candidate_reader() {
    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    stage_deny_version(&pool, &f).await;
    let anchor = &f.anchors[1];
    let prepared = prepare_unified_publication(&pool, &owner, anchor, write_budget())
        .await
        .unwrap();
    let grant = lease(&pool, anchor.scope()).await;
    let receipt = commit_unified_publication(&pool, &grant, &prepared, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(receipt.boundary(), &prepared.plan().next);
    // The combined budget covers both scopes: one card bootstrap and two
    // rule-set revisions require three total publication records.
    let mut snapshot_limits = limits();
    snapshot_limits.max_revisions = 3;
    let snapshot = capture_unified_snapshot_candidate(
        &pool,
        &owner,
        &f.gateway,
        &f.anchors,
        200,
        snapshot_limits,
    )
    .await
    .unwrap();
    let request = CandidateRequest {
        user_id: f.identity.user_id,
        card_tenant_id: f.identity.tenant_id,
        resource: &f.resource,
        action: "read",
        observed_at: 200,
        target: CandidateTarget::TypeOnly,
    };
    assert_eq!(
        snapshot
            .source()
            .analyze_untrusted_sources(&request)
            .analysis
            .outcome,
        CandidateOutcome::MatchingDeny
    );
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn pooled_mysql_timestamp_override_cannot_backdate_publication_or_lease() {
    use sqlx::mysql::MySqlPoolOptions;

    let checked_pool = isolated_pool().await;
    let f = fixture(&checked_pool).await;
    let owner = authority();
    let url = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
    let single = MySqlPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let mut connection = single.acquire().await.unwrap();
    sqlx::query("SET timestamp=1")
        .execute(&mut *connection)
        .await
        .unwrap();
    drop(connection);
    let mut connection = single.acquire().await.unwrap();
    let contaminated: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(contaminated, 1);
    drop(connection);
    assert!(matches!(
        prepare_unified_publication(&single, &owner, &f.anchors[0], write_budget()).await,
        Err(PublicationWriteError::NoChanges)
    ));

    let mut connection = single.acquire().await.unwrap();
    sqlx::query("SET timestamp=1")
        .execute(&mut *connection)
        .await
        .unwrap();
    drop(connection);
    let grant = lease(&single, f.anchors[0].scope()).await;
    assert!(grant.expires_at() > 1_000_000_000);
    release_publication_lease(&single, &grant, CAPTURE_DEADLINE)
        .await
        .unwrap();

    let mut connection = single.acquire().await.unwrap();
    sqlx::query("CREATE TEMPORARY TABLE publisher_clock_probe (value INT) ENGINE=InnoDB")
        .execute(&mut *connection)
        .await
        .unwrap();
    let mut tx = connection.begin().await.unwrap();
    sqlx::query("INSERT INTO publisher_clock_probe (value) VALUES (1)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SET timestamp=DEFAULT")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM publisher_clock_probe")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn lost_publication_commit_response_reconciles_without_replay() {
    commit_fault_reconciles(false).await;
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn lost_post_commit_publication_read_reconciles_without_replay() {
    commit_fault_reconciles(true).await;
}

async fn commit_fault_reconciles(forward_commit_response: bool) {
    use sqlx::mysql::{MySqlPoolOptions, MySqlSslMode};

    let pool = isolated_pool().await;
    let f = fixture(&pool).await;
    let owner = authority();
    let batch = stage_unbind(&pool, &f).await;
    let anchor = &f.anchors[0];
    let prepared = prepare_unified_publication(&pool, &owner, anchor, write_budget())
        .await
        .unwrap();
    let grant = lease(&pool, anchor.scope()).await;
    let options = (*pool.connect_options()).clone();
    let upstream = format!("127.0.0.1:{}", options.get_port()).parse().unwrap();
    let (address, proxy) = commit_fault_proxy::start(upstream, forward_commit_response)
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
    let result = commit_unified_publication(&proxy_pool, &grant, &prepared, CAPTURE_DEADLINE).await;
    let observed_ok = tokio::time::timeout(CAPTURE_DEADLINE, proxy)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        observed_ok,
        "proxy did not observe a successful COMMIT response"
    );
    assert!(matches!(result, Err(PublicationWriteError::Unknown)));
    let receipt = reconcile_unified_publication(&pool, &prepared, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(receipt.boundary(), &prepared.plan().next);
    let expected = prepared.plan().next.clone();
    let event = batch.changes()[0].event().clone();
    drop(prepared);
    let restarted =
        reconcile_unified_publication_event(&pool, &owner, anchor, &event, write_budget())
            .await
            .unwrap();
    assert_eq!(restarted.boundary(), &expected);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_publication_record \
         WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND publication_revision=2",
    )
    .bind(f.identity.tenant_id.as_bytes().as_slice())
    .bind(f.identity.user_card_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}
