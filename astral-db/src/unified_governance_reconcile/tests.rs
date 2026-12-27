use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity, ExpectedBindingSet,
    ExpectedRuleSet, GovernanceAction, GovernanceDraft, OwnerScope, PreparedGovernanceChange,
    TenantScope,
};

use crate::unified_governance_ledger::{BatchLedgerHeader, BatchLedgerItem, OutboxState};

use super::*;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn fixture() -> (GovernanceBatch, BatchLedgerCapture) {
    let operation = id(1);
    let actor = CandidateIdentity {
        user_id: id(3),
        identity_card_id: id(4),
        user_card_id: id(5),
        tenant_id: id(6),
    };
    let draft = GovernanceDraft {
        operation_id: operation,
        message_id: id(2),
        actor,
        target_tenant_id: id(6),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(7),
            generation: NonZeroU64::MIN,
            current_version: b"v1".to_vec(),
            current_hash: [9; 32],
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: id(10),
            generation: NonZeroU64::MIN,
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(12),
            binding: BindingRecord {
                binding_id: id(13),
                user_card_id: id(10),
                rule_set_id: id(7),
                layer: BindingLayer::Base,
                validity: None,
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfTenant,
                removal: None,
            },
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(14),
                binding_id: id(13),
                rule_set_id: id(7),
                observed_version: b"v1".to_vec(),
                confirmer_user_id: actor.user_id,
                scope: b"self".to_vec(),
                operation_id: operation.as_bytes().to_vec(),
                confirmed_at: b"1".to_vec(),
                revocation: None,
            },
        },
    };
    let change = PreparedGovernanceChange::prepare(draft).unwrap();
    let event = change.event().clone();
    let batch = GovernanceBatch::prepare(id(15), vec![change]).unwrap();
    let capture = BatchLedgerCapture {
        header: BatchLedgerHeader {
            batch_id: batch.batch_id(),
            actor,
            target_tenant_id: actor.tenant_id,
            operation_count: 1,
            batch_digest: *batch.digest(),
            admission_digest: [16; 32],
            scope_digest: [17; 32],
            committed_at: 100,
        },
        items: vec![BatchLedgerItem {
            ordinal: 0,
            actor,
            event: event.clone(),
            audit_admission_digest: Some([16; 32]),
            audit_scope_digest: Some([17; 32]),
            audit_change_hash: Some(event.change_digest),
            audit_change_len: Some(batch.changes()[0].canonical_change_bytes().len() as u64),
            confirmation_id: Some(id(14)),
            outbox_message_id: Some(event.message_id),
            outbox_state: Some(OutboxState::Pending),
            committed_at: 100,
        }],
    };
    (batch, capture)
}

#[test]
fn exact_expectation_binds_batch_event_audit_and_time() {
    let (batch, capture) = fixture();
    let confirmations = [Some(id(14))];
    let expected =
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &confirmations, 100).unwrap();
    assert!(matches_expectation(&capture, &expected).is_ok());
    let mut changed = fixture().1;
    changed.items[0].event.change_digest[0] ^= 1;
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
    let mut changed = fixture().1;
    changed.items[0].audit_change_hash = Some([99; 32]);
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
    let mut changed = fixture().1;
    changed.items[0].audit_change_len = Some(1);
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
    let mut changed = fixture().1;
    changed.items[0].confirmation_id = Some(id(19));
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
    let mut changed = fixture().1;
    changed.items[0].committed_at = 101;
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
    let mut changed = fixture().1;
    changed.header.admission_digest[0] ^= 1;
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
}

#[test]
fn unknown_commit_time_still_requires_a_consistent_exact_ledger() {
    let (batch, capture) = fixture();
    let confirmations = [Some(id(14))];
    let expected = GovernanceLedgerExpectation::without_commit_time(
        &batch,
        [16; 32],
        [17; 32],
        &confirmations,
    )
    .unwrap();
    assert!(matches_expectation(&capture, &expected).is_ok());
    let mut changed = fixture().1;
    changed.items[0].committed_at = 101;
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
    let mut changed = fixture().1;
    changed.header.committed_at = 0;
    changed.items[0].committed_at = 0;
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
    let mut changed = fixture().1;
    changed.items[0].event.message_id = id(20);
    assert_eq!(
        matches_expectation(&changed, &expected),
        Err(GovernanceReconcileError::Conflict)
    );
    let wrong = GovernanceLedgerExpectation::without_commit_time(
        &batch,
        [18; 32],
        [17; 32],
        &confirmations,
    )
    .unwrap();
    assert_eq!(
        matches_expectation(&capture, &wrong),
        Err(GovernanceReconcileError::Conflict)
    );
    let mut future_draft = batch.changes()[0].draft().clone();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut future_draft.action else {
        unreachable!()
    };
    confirmation.confirmed_at = b"101".to_vec();
    let future_batch = GovernanceBatch::prepare(
        batch.batch_id(),
        vec![PreparedGovernanceChange::prepare(future_draft).unwrap()],
    )
    .unwrap();
    let mut future_capture = fixture().1;
    future_capture.header.batch_digest = *future_batch.digest();
    future_capture.items[0].event = future_batch.changes()[0].event().clone();
    let future_expected = GovernanceLedgerExpectation::without_commit_time(
        &future_batch,
        [16; 32],
        [17; 32],
        &confirmations,
    )
    .unwrap();
    assert_eq!(
        matches_expectation(&future_capture, &future_expected),
        Err(GovernanceReconcileError::Conflict)
    );
}

#[test]
fn invalid_expectations_and_missing_ledger_never_indicate_rollback() {
    let (batch, _) = fixture();
    assert!(matches!(
        GovernanceLedgerExpectation::new(&batch, [0; 32], [17; 32], &[Some(id(14))], 100),
        Err(GovernanceReconcileError::InvalidRequest)
    ));
    assert!(matches!(
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &[], 100),
        Err(GovernanceReconcileError::InvalidRequest)
    ));
    assert!(matches!(
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &[Some(id(0))], 100),
        Err(GovernanceReconcileError::InvalidRequest)
    ));
    assert!(matches!(
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &[Some(id(19))], 100),
        Err(GovernanceReconcileError::InvalidRequest)
    ));
    assert!(matches!(
        GovernanceLedgerExpectation::new(&batch, [16; 32], [17; 32], &[None], 0),
        Err(GovernanceReconcileError::InvalidRequest)
    ));
    assert_eq!(
        ledger_error(BatchLedgerError::Missing),
        GovernanceReconcileError::Unknown
    );
    assert_eq!(
        ledger_error(BatchLedgerError::Incomplete),
        GovernanceReconcileError::Unknown
    );
}
