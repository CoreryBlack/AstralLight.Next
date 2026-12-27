//! Exact ledger reconciliation against a disposable MySQL writer.

use std::{num::NonZeroU64, time::Duration};

use astral_db::{
    unified_governance_reconcile::{
        reconcile_governance_ledger, GovernanceLedgerExpectation, GovernanceReconcileError,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{
    AuthorizationId, BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity,
    ExpectedBindingSet, ExpectedRuleSet, GovernanceAction, GovernanceBatch, GovernanceDraft,
    OwnerScope, PreparedGovernanceChange, TenantScope,
};
use sqlx::{MySql, Transaction};

use super::{actor, id, isolated_pool, CAPTURE_DEADLINE};

fn authority() -> UnifiedDatabaseAuthority {
    UnifiedDatabaseAuthority::new(
        std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID")
            .unwrap()
            .parse()
            .unwrap(),
        std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
    )
    .unwrap()
}

fn batch(actor: CandidateIdentity) -> (GovernanceBatch, Vec<Option<AuthorizationId>>) {
    let card = id();
    let rule_set = id();
    let mut changes = Vec::new();
    let mut confirmations = Vec::new();
    for generation in 1..=2 {
        let operation = id();
        let binding = id();
        let confirmation = id();
        confirmations.push(Some(confirmation));
        let draft = GovernanceDraft {
            operation_id: operation,
            message_id: id(),
            actor,
            target_tenant_id: actor.tenant_id,
            expected_rule_set: Some(ExpectedRuleSet {
                rule_set_id: rule_set,
                generation: NonZeroU64::MIN,
                current_version: b"v1".to_vec(),
                current_hash: [9; 32],
            }),
            expected_binding_set: Some(ExpectedBindingSet {
                user_card_id: card,
                generation: NonZeroU64::new(generation).unwrap(),
            }),
            action: GovernanceAction::BindRuleSet {
                beneficiary_user_id: id(),
                binding: BindingRecord {
                    binding_id: binding,
                    user_card_id: card,
                    rule_set_id: rule_set,
                    layer: BindingLayer::Base,
                    validity: None,
                    owner_scope: OwnerScope::SelfUser,
                    tenant_scope: TenantScope::SelfTenant,
                    removal: None,
                },
                confirmation: BindingConfirmationRecord {
                    confirmation_id: confirmation,
                    binding_id: binding,
                    rule_set_id: rule_set,
                    observed_version: b"v1".to_vec(),
                    confirmer_user_id: actor.user_id,
                    scope: b"self".to_vec(),
                    operation_id: operation.as_bytes().to_vec(),
                    confirmed_at: b"1".to_vec(),
                    revocation: None,
                },
            },
        };
        changes.push(PreparedGovernanceChange::prepare(draft).unwrap());
    }
    (
        GovernanceBatch::prepare(id(), changes).unwrap(),
        confirmations,
    )
}

async fn insert_ledger(
    tx: &mut Transaction<'_, MySql>,
    batch: &GovernanceBatch,
    confirmations: &[Option<AuthorizationId>],
) {
    // Deliberately writes only ledger rows in this disposable fixture. It does
    // not model an approved source mutation or prove source/ledger atomicity.
    let actor = batch.actor();
    sqlx::query("INSERT INTO unified_auth_governance_batch (batch_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,operation_count,batch_digest,admission_digest,scope_digest,action_at,committed_at) VALUES (?,?,?,?,?,?,?,?,?,?,100,100)")
        .bind(batch.batch_id().as_bytes().as_slice()).bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice()).bind(actor.user_card_id.as_bytes().as_slice())
        .bind(actor.tenant_id.as_bytes().as_slice()).bind(batch.target_tenant_id().as_bytes().as_slice()).bind(batch.changes().len() as u16)
        .bind(batch.digest().as_slice()).bind([16u8;32].as_slice()).bind([17u8;32].as_slice()).execute(&mut **tx).await.unwrap();
    for (ordinal, change) in batch.changes().iter().enumerate() {
        let event = change.event();
        sqlx::query("INSERT INTO unified_auth_operation (operation_id,message_id,batch_id,batch_ordinal,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,event_schema_version,event_kind,aggregate_id,previous_generation,next_generation,change_digest,committed_at) VALUES (?,?,?,?,?,?,?,?,?,1,'CARD_BINDING_CHANGED',?,?,?,?,100)")
            .bind(event.operation_id.as_bytes().as_slice()).bind(event.message_id.as_bytes().as_slice()).bind(batch.batch_id().as_bytes().as_slice()).bind(ordinal as u16)
            .bind(actor.user_id.as_bytes().as_slice()).bind(actor.identity_card_id.as_bytes().as_slice()).bind(actor.user_card_id.as_bytes().as_slice()).bind(actor.tenant_id.as_bytes().as_slice())
            .bind(batch.target_tenant_id().as_bytes().as_slice()).bind(event.aggregate_id.as_bytes().as_slice()).bind(event.previous_generation.get()).bind(event.next_generation.get()).bind(event.change_digest.as_slice()).execute(&mut **tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_governance_audit (operation_id,admission_digest,scope_digest,change_bytes,confirmation_id) VALUES (?,?,?,?,?)")
            .bind(event.operation_id.as_bytes().as_slice()).bind([16u8;32].as_slice()).bind([17u8;32].as_slice())
            .bind(change.canonical_change_bytes())
            .bind(confirmations[ordinal].as_ref().map(|id| id.as_bytes().as_slice())).execute(&mut **tx).await.unwrap();
        sqlx::query("INSERT INTO unified_auth_mutation_outbox (message_id,operation_id,delivery_state,lease_generation,attempt_count,available_at) VALUES (?,?,'PENDING',0,0,100)")
            .bind(event.message_id.as_bytes().as_slice()).bind(event.operation_id.as_bytes().as_slice()).execute(&mut **tx).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn unknown_inflight_and_exact_committed_batch_are_distinguished() {
    let pool = isolated_pool().await;
    let (batch, confirmations) = batch(actor());
    let expected =
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &confirmations, 100).unwrap();
    let owner = authority();
    let reconcile = || reconcile_governance_ledger(&pool, &owner, &expected, CAPTURE_DEADLINE);
    assert!(matches!(
        reconcile().await,
        Err(GovernanceReconcileError::Unknown)
    ));
    let mut writer = pool.begin().await.unwrap();
    insert_ledger(&mut writer, &batch, &confirmations).await;
    assert!(matches!(
        reconcile().await,
        Err(GovernanceReconcileError::Unknown)
    ));
    writer.commit().await.unwrap();
    let receipt = reconcile().await.unwrap();
    assert_eq!(receipt.batch_id(), batch.batch_id());
    assert_eq!(receipt.batch_digest(), batch.digest());
    assert_eq!(receipt.operation_count(), 2);
    assert_eq!(receipt.committed_at(), 100);
    assert!(receipt.matches(&owner, &expected));
    let without_time = GovernanceLedgerExpectation::without_commit_time(
        &batch,
        [16; 32],
        [17; 32],
        &confirmations,
    )
    .unwrap();
    let recovered = reconcile_governance_ledger(&pool, &owner, &without_time, CAPTURE_DEADLINE)
        .await
        .unwrap();
    assert_eq!(recovered.committed_at(), 100);
    assert!(recovered.matches(&owner, &without_time));
    let wrong_admission =
        GovernanceLedgerExpectation::new(&batch, [18; 32], [17; 32], &confirmations, 100).unwrap();
    assert!(!receipt.matches(&owner, &wrong_admission));
    assert!(matches!(
        reconcile_governance_ledger(&pool, &owner, &wrong_admission, CAPTURE_DEADLINE).await,
        Err(GovernanceReconcileError::Conflict)
    ));
    let wrong_authority =
        UnifiedDatabaseAuthority::new(id(), std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
            .unwrap();
    assert!(!receipt.matches(&wrong_authority, &expected));
    assert!(matches!(
        reconcile_governance_ledger(&pool, &wrong_authority, &expected, CAPTURE_DEADLINE).await,
        Err(GovernanceReconcileError::Unknown)
    ));
    assert!(matches!(
        reconcile_governance_ledger(&pool, &owner, &expected, Duration::ZERO).await,
        Err(GovernanceReconcileError::InvalidRequest)
    ));
    let mut changed_drafts: Vec<_> = batch
        .changes()
        .iter()
        .map(|change| change.draft().clone())
        .collect();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut changed_drafts[0].action else {
        unreachable!()
    };
    confirmation.scope = b"other-scope".to_vec();
    let altered_batch = GovernanceBatch::prepare(
        batch.batch_id(),
        changed_drafts
            .into_iter()
            .map(|draft| PreparedGovernanceChange::prepare(draft).unwrap())
            .collect(),
    )
    .unwrap();
    let altered =
        GovernanceLedgerExpectation::new(&altered_batch, [16; 32], [17; 32], &confirmations, 100)
            .unwrap();
    assert!(!receipt.matches(&owner, &altered));
    assert!(matches!(
        reconcile_governance_ledger(&pool, &owner, &altered, CAPTURE_DEADLINE).await,
        Err(GovernanceReconcileError::Conflict)
    ));
    let first = batch.changes()[0].event();
    sqlx::query("UPDATE unified_auth_governance_audit SET confirmation_id=? WHERE operation_id=?")
        .bind(id().as_bytes().as_slice())
        .bind(first.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        reconcile().await,
        Err(GovernanceReconcileError::Conflict)
    ));
    sqlx::query("UPDATE unified_auth_governance_audit SET confirmation_id=? WHERE operation_id=?")
        .bind(confirmations[0].unwrap().as_bytes().as_slice())
        .bind(first.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM unified_auth_governance_audit WHERE operation_id=?")
        .bind(first.operation_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        reconcile().await,
        Err(GovernanceReconcileError::Unknown)
    ));
    sqlx::query("INSERT INTO unified_auth_governance_audit (operation_id,admission_digest,scope_digest,change_bytes,confirmation_id) VALUES (?,?,?,?,?)")
        .bind(first.operation_id.as_bytes().as_slice()).bind([16u8;32].as_slice()).bind([17u8;32].as_slice())
        .bind(batch.changes()[0].canonical_change_bytes())
        .bind(confirmations[0].unwrap().as_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM unified_auth_mutation_outbox WHERE message_id=?")
        .bind(first.message_id.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        reconcile().await,
        Err(GovernanceReconcileError::Unknown)
    ));
    pool.close().await;
    assert!(matches!(
        reconcile().await,
        Err(GovernanceReconcileError::Unknown)
    ));
}
