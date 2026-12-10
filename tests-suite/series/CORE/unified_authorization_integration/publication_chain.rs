//! Disposable MySQL tests of bounded, pinned publication-history reads.

use std::time::Duration;

use astral_db::unified_publication::{
    read_committed_publication_chain, PublicationReadAuthority, PublicationReadBudget,
    PublicationReadError,
};
use astral_types::unified_authorization::{
    governance_batch_digest, plan_publication, CandidateIdentity, GovernanceEvent,
    PublicationBootstrapAnchor, PublicationBoundary, PublicationScope, PublicationScopeKind,
    MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES,
};
use sqlx::MySqlPool;

use super::{actor, id, isolated_pool, synthetic_governance_change};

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

fn budget(revisions: usize, events: usize, batches: usize, items: usize) -> PublicationReadBudget {
    PublicationReadBudget::new(revisions, events, batches, items, Duration::from_secs(30)).unwrap()
}

fn anchor(actor: CandidateIdentity) -> PublicationBootstrapAnchor {
    PublicationBootstrapAnchor::prepare(
        PublicationScope {
            tenant_id: actor.tenant_id,
            aggregate_id: id(),
            kind: PublicationScopeKind::CardBindings,
        },
        id(),
        [21; 32],
        [22; 32],
        b"isolated-test-only".to_vec(),
        100,
    )
    .unwrap()
}

async fn bootstrap(pool: &MySqlPool, anchor: &PublicationBootstrapAnchor) {
    let scope = anchor.scope();
    let boundary = anchor.boundary();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_publication_bootstrap \
        (bootstrap_id,tenant_id,event_kind,aggregate_id,initial_source_generation,artifact_hash,approval_digest,evidence_reference,created_at) \
        VALUES (?,?,'CARD_BINDING_CHANGED',?,1,?,?,?,?)")
        .bind(anchor.bootstrap_id().as_bytes().as_slice()).bind(scope.tenant_id.as_bytes().as_slice())
        .bind(scope.aggregate_id.as_bytes().as_slice()).bind(boundary.artifact_hash.as_slice())
        .bind(anchor.approval_digest().as_slice()).bind(anchor.evidence_reference()).bind(anchor.created_at())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_publication_record \
        (tenant_id,event_kind,aggregate_id,publication_revision,previous_source_generation,source_generation,event_count,previous_commitment_hash,artifact_hash,events_hash,commitment_hash,bootstrap_id,committed_at) \
        VALUES (?,'CARD_BINDING_CHANGED',?,1,0,1,0,?,?,?,?,?,?)")
        .bind(scope.tenant_id.as_bytes().as_slice()).bind(scope.aggregate_id.as_bytes().as_slice())
        .bind([0u8;32].as_slice()).bind(boundary.artifact_hash.as_slice()).bind([0u8;32].as_slice())
        .bind(boundary.commitment_hash.as_slice()).bind(anchor.bootstrap_id().as_bytes().as_slice()).bind(anchor.created_at())
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO unified_auth_publication_head \
        (tenant_id,event_kind,aggregate_id,publication_revision,source_generation,artifact_hash,commitment_hash) \
        VALUES (?,'CARD_BINDING_CHANGED',?,1,1,?,?)")
        .bind(scope.tenant_id.as_bytes().as_slice()).bind(scope.aggregate_id.as_bytes().as_slice())
        .bind(boundary.artifact_hash.as_slice()).bind(boundary.commitment_hash.as_slice())
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

async fn append(
    pool: &MySqlPool,
    actor: CandidateIdentity,
    previous: &PublicationBoundary,
    count: u64,
) -> (PublicationBoundary, Vec<GovernanceEvent>) {
    let batch = id();
    let changes: Vec<_> = (0..count)
        .map(|offset| {
            synthetic_governance_change(
                actor,
                previous.scope.aggregate_id,
                previous.source_generation.get() + offset,
            )
        })
        .collect();
    let events: Vec<_> = changes
        .iter()
        .map(|change| change.event().clone())
        .collect();
    let digest = governance_batch_digest(batch, actor, actor.tenant_id, &events).unwrap();
    let admission = [31u8; 32];
    let scope_digest = [32u8; 32];
    let plan = plan_publication(
        previous,
        events.last().unwrap().next_generation,
        [count as u8 + 40; 32],
        &events,
    )
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_governance_batch (batch_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,operation_count,batch_digest,admission_digest,scope_digest,committed_at) VALUES (?,?,?,?,?,?,?,?,?,?,100)")
        .bind(batch.as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice()).bind(actor.user_card_id.as_bytes().as_slice())
        .bind(actor.tenant_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice()).bind(count as u16).bind(digest.as_slice()).bind(admission.as_slice()).bind(scope_digest.as_slice()).execute(&mut *tx).await.unwrap();
    for (ordinal, (event, change)) in events.iter().zip(&changes).enumerate() {
        sqlx::query("INSERT INTO unified_auth_operation (operation_id,message_id,batch_id,batch_ordinal,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,event_schema_version,event_kind,aggregate_id,previous_generation,next_generation,change_digest,committed_at) VALUES (?,?,?,?,?,?,?,?,?,1,'CARD_BINDING_CHANGED',?,?,?,?,100)")
            .bind(event.operation_id.as_bytes().as_slice()).bind(event.message_id.as_bytes().as_slice()).bind(batch.as_bytes().as_slice()).bind(ordinal as u16)
            .bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice()).bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice())
            .bind(actor.tenant_id.as_bytes().as_slice()).bind(event.aggregate_id.as_bytes().as_slice()).bind(event.previous_generation.get()).bind(event.next_generation.get()).bind(event.change_digest.as_slice()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_governance_audit (operation_id,admission_digest,scope_digest,change_bytes) VALUES (?,?,?,?)")
            .bind(event.operation_id.as_bytes().as_slice()).bind(admission.as_slice()).bind(scope_digest.as_slice())
            .bind(change.canonical_change_bytes()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_mutation_outbox (message_id,operation_id,delivery_state,lease_generation,attempt_count,available_at) VALUES (?,?,'PENDING',0,0,100)")
            .bind(event.message_id.as_bytes().as_slice()).bind(event.operation_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    }
    sqlx::query("INSERT INTO unified_auth_publication_record \
        (tenant_id,event_kind,aggregate_id,publication_revision,previous_source_generation,source_generation,event_count,previous_commitment_hash,artifact_hash,events_hash,commitment_hash,last_operation_id,last_message_id,committed_at) \
        VALUES (?,'CARD_BINDING_CHANGED',?,?,?,?,?,?,?,?,?,?,?,100)")
        .bind(actor.tenant_id.as_bytes().as_slice()).bind(previous.scope.aggregate_id.as_bytes().as_slice())
        .bind(plan.next.publication_revision.get()).bind(previous.source_generation.get()).bind(plan.next.source_generation.get()).bind(count as u16)
        .bind(previous.commitment_hash.as_slice()).bind(plan.next.artifact_hash.as_slice()).bind(plan.events_hash.as_slice()).bind(plan.next.commitment_hash.as_slice())
        .bind(plan.last_operation_id.as_bytes().as_slice()).bind(plan.last_message_id.as_bytes().as_slice()).execute(&mut *tx).await.unwrap();
    for (ordinal, event) in events.iter().enumerate() {
        sqlx::query("INSERT INTO unified_auth_publication_event (tenant_id,event_kind,aggregate_id,publication_revision,event_ordinal,operation_id,message_id,previous_generation,next_generation,change_digest) VALUES (?,'CARD_BINDING_CHANGED',?,?,?,?,?,?,?,?)")
            .bind(event.tenant_id.as_bytes().as_slice()).bind(event.aggregate_id.as_bytes().as_slice()).bind(plan.next.publication_revision.get()).bind(ordinal as u16)
            .bind(event.operation_id.as_bytes().as_slice()).bind(event.message_id.as_bytes().as_slice()).bind(event.previous_generation.get()).bind(event.next_generation.get()).bind(event.change_digest.as_slice()).execute(&mut *tx).await.unwrap();
    }
    let changed = sqlx::query("UPDATE unified_auth_publication_head SET publication_revision=?, source_generation=?, artifact_hash=?, commitment_hash=? \
        WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND publication_revision=? AND commitment_hash=?")
        .bind(plan.next.publication_revision.get()).bind(plan.next.source_generation.get()).bind(plan.next.artifact_hash.as_slice()).bind(plan.next.commitment_hash.as_slice())
        .bind(actor.tenant_id.as_bytes().as_slice()).bind(previous.scope.aggregate_id.as_bytes().as_slice()).bind(previous.publication_revision.get()).bind(previous.commitment_hash.as_slice())
        .execute(&mut *tx).await.unwrap();
    assert_eq!(changed.rows_affected(), 1);
    tx.commit().await.unwrap();
    (plan.next, events)
}

async fn fixture(
    pool: &MySqlPool,
) -> (
    PublicationBootstrapAnchor,
    PublicationBoundary,
    Vec<GovernanceEvent>,
) {
    let actor = actor();
    let anchor = anchor(actor);
    bootstrap(pool, &anchor).await;
    let (first, mut events) = append(pool, actor, &anchor.boundary(), 2).await;
    let (last, later) = append(pool, actor, &first, 1).await;
    events.extend(later);
    (anchor, last, events)
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn complete_history_is_bound_to_the_approved_anchor_and_writer() {
    let pool = isolated_pool().await;
    let (anchor, head, _) = fixture(&pool).await;
    let chain = read_committed_publication_chain(&pool, &authority(), &anchor, budget(3, 3, 2, 3))
        .await
        .unwrap();
    assert_eq!(chain.head(), &head);
    assert_eq!(
        (
            chain.revision_count(),
            chain.event_count(),
            chain.batch_count()
        ),
        (3, 3, 2)
    );
    let wrong_anchor = PublicationBootstrapAnchor::prepare(
        anchor.scope(),
        anchor.bootstrap_id(),
        anchor.boundary().artifact_hash,
        *anchor.approval_digest(),
        b"different-approval".to_vec(),
        anchor.created_at(),
    )
    .unwrap();
    assert!(matches!(
        read_committed_publication_chain(&pool, &authority(), &wrong_anchor, budget(3, 3, 2, 3))
            .await,
        Err(PublicationReadError::Conflict)
    ));
    let wrong_writer =
        PublicationReadAuthority::new(id(), std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
            .unwrap();
    assert!(matches!(
        read_committed_publication_chain(&pool, &wrong_writer, &anchor, budget(3, 3, 2, 3)).await,
        Err(PublicationReadError::Unknown)
    ));
    let server_id = std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
        .unwrap()
        .parse()
        .unwrap();
    let wrong_database =
        PublicationReadAuthority::new(server_id, "another_database".into()).unwrap();
    assert!(matches!(
        read_committed_publication_chain(&pool, &wrong_database, &anchor, budget(3, 3, 2, 3)).await,
        Err(PublicationReadError::Unknown)
    ));
    let missing = PublicationBootstrapAnchor::prepare(
        PublicationScope {
            aggregate_id: id(),
            ..anchor.scope()
        },
        id(),
        [1; 32],
        [2; 32],
        vec![3],
        100,
    )
    .unwrap();
    assert!(matches!(
        read_committed_publication_chain(&pool, &authority(), &missing, budget(3, 3, 2, 3)).await,
        Err(PublicationReadError::Missing)
    ));
    pool.close().await;
    assert!(matches!(
        read_committed_publication_chain(&pool, &authority(), &anchor, budget(3, 3, 2, 3)).await,
        Err(PublicationReadError::Unknown)
    ));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn incomplete_audit_events_and_changed_commitment_are_rejected() {
    let pool = isolated_pool().await;
    let (anchor, head, events) = fixture(&pool).await;
    let expected_authority = authority();
    let check = || {
        read_committed_publication_chain(&pool, &expected_authority, &anchor, budget(3, 3, 2, 3))
    };
    let original_change: Vec<u8> = sqlx::query_scalar(
        "SELECT change_bytes FROM unified_auth_governance_audit WHERE operation_id=?",
    )
    .bind(events[0].operation_id.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let small_budget = budget(3, 3, 2, 3).with_max_audit_change_bytes(1).unwrap();
    assert!(matches!(
        read_committed_publication_chain(&pool, &expected_authority, &anchor, small_budget).await,
        Err(PublicationReadError::BudgetExceeded)
    ));
    sqlx::query("UPDATE unified_auth_governance_audit SET change_bytes=? WHERE operation_id=?")
        .bind(b"tampered-change".as_slice())
        .bind(events[0].operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    // Budget preflight must win before the mismatching body is hashed.
    assert!(matches!(
        read_committed_publication_chain(&pool, &expected_authority, &anchor, small_budget).await,
        Err(PublicationReadError::BudgetExceeded)
    ));
    assert!(matches!(check().await, Err(PublicationReadError::Conflict)));
    sqlx::query("UPDATE unified_auth_governance_audit SET change_bytes=? WHERE operation_id=?")
        .bind(original_change.as_slice())
        .bind(events[0].operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let mut size_tx = pool.begin().await.unwrap();
    assert_eq!(
        sqlx::query("UPDATE unified_auth_governance_audit SET change_bytes=? WHERE operation_id=?")
            .bind(vec![1u8; MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES])
            .bind(events[0].operation_id.as_bytes().as_slice())
            .execute(&mut *size_tx)
            .await
            .unwrap()
            .rows_affected(),
        1
    );
    assert!(sqlx::query(
        "UPDATE unified_auth_governance_audit SET change_bytes=? WHERE operation_id=?"
    )
    .bind(vec![1u8; MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES + 1])
    .bind(events[0].operation_id.as_bytes().as_slice())
    .execute(&mut *size_tx)
    .await
    .is_err());
    size_tx.rollback().await.unwrap();
    sqlx::query("UPDATE unified_auth_operation SET committed_at=101 WHERE operation_id=?")
        .bind(events[0].operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(check().await, Err(PublicationReadError::Conflict)));
    sqlx::query("UPDATE unified_auth_operation SET committed_at=100 WHERE operation_id=?")
        .bind(events[0].operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM unified_auth_governance_audit WHERE operation_id=?")
        .bind(events[0].operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        check().await,
        Err(PublicationReadError::Incomplete)
    ));
    sqlx::query("INSERT INTO unified_auth_governance_audit (operation_id,admission_digest,scope_digest,change_bytes) VALUES (?,?,?,?)")
        .bind(events[0].operation_id.as_bytes().as_slice()).bind([31u8;32].as_slice()).bind([32u8;32].as_slice())
        .bind(original_change.as_slice()).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM unified_auth_mutation_outbox WHERE message_id=?")
        .bind(events[0].message_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        check().await,
        Err(PublicationReadError::Incomplete)
    ));
    sqlx::query("INSERT INTO unified_auth_mutation_outbox (message_id,operation_id,delivery_state,lease_generation,attempt_count,available_at) VALUES (?,?,'PENDING',0,0,100)")
        .bind(events[0].message_id.as_bytes().as_slice()).bind(events[0].operation_id.as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM unified_auth_publication_event WHERE message_id=?")
        .bind(events[0].message_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        check().await,
        Err(PublicationReadError::Incomplete)
    ));
    sqlx::query("INSERT INTO unified_auth_publication_event (tenant_id,event_kind,aggregate_id,publication_revision,event_ordinal,operation_id,message_id,previous_generation,next_generation,change_digest) VALUES (?,'CARD_BINDING_CHANGED',?,2,0,?,?,?,?,?)")
        .bind(events[0].tenant_id.as_bytes().as_slice()).bind(events[0].aggregate_id.as_bytes().as_slice())
        .bind(events[0].operation_id.as_bytes().as_slice()).bind(events[0].message_id.as_bytes().as_slice()).bind(events[0].previous_generation.get())
        .bind(events[0].next_generation.get()).bind(events[0].change_digest.as_slice()).execute(&pool).await.unwrap();
    sqlx::query("UPDATE unified_auth_publication_record SET events_hash=? WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND publication_revision=?")
        .bind([99u8;32].as_slice()).bind(anchor.scope().tenant_id.as_bytes().as_slice()).bind(anchor.scope().aggregate_id.as_bytes().as_slice())
        .bind(head.publication_revision.get()).execute(&pool).await.unwrap();
    assert!(matches!(check().await, Err(PublicationReadError::Conflict)));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn exhausted_history_and_batch_budgets_do_not_truncate() {
    let pool = isolated_pool().await;
    let (anchor, _, _) = fixture(&pool).await;
    for limits in [
        budget(2, 3, 2, 3),
        budget(3, 2, 2, 3),
        budget(3, 3, 1, 3),
        budget(3, 3, 2, 2),
    ] {
        assert!(matches!(
            read_committed_publication_chain(&pool, &authority(), &anchor, limits).await,
            Err(PublicationReadError::BudgetExceeded)
        ));
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn bootstrap_rejects_hidden_records_and_root_events() {
    let pool = isolated_pool().await;
    let actor = actor();
    let anchor = anchor(actor);
    bootstrap(&pool, &anchor).await;
    let expected_authority = authority();
    let check = || {
        read_committed_publication_chain(&pool, &expected_authority, &anchor, budget(2, 2, 1, 2))
    };
    let root = check().await.unwrap();
    assert_eq!(root.head(), &anchor.boundary());
    assert_eq!(
        (
            root.revision_count(),
            root.event_count(),
            root.batch_count()
        ),
        (1, 0, 0)
    );
    let (_, events) = append(&pool, actor, &anchor.boundary(), 1).await;
    let boundary = anchor.boundary();
    sqlx::query("UPDATE unified_auth_publication_head SET publication_revision=1,source_generation=1,artifact_hash=?,commitment_hash=? \
        WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=?")
        .bind(boundary.artifact_hash.as_slice()).bind(boundary.commitment_hash.as_slice())
        .bind(actor.tenant_id.as_bytes().as_slice()).bind(anchor.scope().aggregate_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    assert!(matches!(
        check().await,
        Err(PublicationReadError::Incomplete)
    ));
    sqlx::query(
        "UPDATE unified_auth_publication_event SET publication_revision=1 WHERE message_id=?",
    )
    .bind(events[0].message_id.as_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM unified_auth_publication_record WHERE tenant_id=? AND event_kind='CARD_BINDING_CHANGED' AND aggregate_id=? AND publication_revision=2")
        .bind(actor.tenant_id.as_bytes().as_slice()).bind(anchor.scope().aggregate_id.as_bytes().as_slice())
        .execute(&pool).await.unwrap();
    assert!(matches!(check().await, Err(PublicationReadError::Conflict)));
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn ledger_and_head_are_checked_in_one_database_snapshot() {
    let pool = isolated_pool().await;
    let actor = actor();
    let anchor = anchor(actor);
    bootstrap(&pool, &anchor).await;
    let (head, events) = append(&pool, actor, &anchor.boundary(), 1).await;
    let mut blocker = pool.acquire().await.unwrap();
    blocker.close_on_drop();
    sqlx::raw_sql("LOCK TABLES unified_auth_governance_audit WRITE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let reader_pool = pool.clone();
    let reader_anchor = anchor.clone();
    let reader = tokio::spawn(async move {
        read_committed_publication_chain(
            &reader_pool,
            &authority(),
            &reader_anchor,
            budget(2, 1, 1, 1),
        )
        .await
    });
    let observed_wait = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.PROCESSLIST \
                WHERE LOCATE('SELECT CAST(OCTET_LENGTH(a.change_bytes)', INFO) = 1 \
                  AND STATE LIKE 'Waiting%'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if count > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok();
    if observed_wait {
        sqlx::query("DELETE FROM unified_auth_governance_audit WHERE operation_id=?")
            .bind(events[0].operation_id.as_bytes().as_slice())
            .execute(&mut *blocker)
            .await
            .unwrap();
    }
    sqlx::raw_sql("UNLOCK TABLES")
        .execute(&mut *blocker)
        .await
        .unwrap();
    drop(blocker);
    assert!(
        observed_wait,
        "reader did not reach the audit table while locked"
    );
    let captured = reader.await.unwrap().unwrap();
    assert_eq!(captured.head(), &head);
    assert!(matches!(
        read_committed_publication_chain(&pool, &authority(), &anchor, budget(2, 1, 1, 1)).await,
        Err(PublicationReadError::Incomplete)
    ));
}
