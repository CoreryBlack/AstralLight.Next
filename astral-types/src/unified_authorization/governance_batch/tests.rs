use std::num::NonZeroU64;

use super::*;
use crate::unified_authorization::{
    BindingConfirmationRecord, BindingLayer, BindingRecord, ExpectedBindingSet, ExpectedRuleSet,
    GovernanceAction, GovernanceDraft, OwnerScope, TenantScope,
};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}
fn generation(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn change(
    operation: u8,
    message: u8,
    card: u8,
    rule_set: u8,
    revision: u64,
) -> PreparedGovernanceChange {
    let operation_id = id(operation);
    let binding_id = id(operation + 40);
    PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id,
        message_id: id(message),
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        target_tenant_id: id(4),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(rule_set),
            generation: generation(1),
            current_version: b"v1".to_vec(),
            current_hash: [7; 32],
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: id(card),
            generation: generation(revision),
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(5),
            binding: BindingRecord {
                binding_id,
                user_card_id: id(card),
                rule_set_id: id(rule_set),
                layer: BindingLayer::Base,
                validity: None,
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfTenant,
                removal: None,
            },
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(operation + 80),
                binding_id,
                rule_set_id: id(rule_set),
                observed_version: b"v1".to_vec(),
                confirmer_user_id: id(1),
                scope: b"self".to_vec(),
                operation_id: operation_id.as_bytes().to_vec(),
                confirmed_at: b"1".to_vec(),
                revocation: None,
            },
        },
    })
    .unwrap()
}

#[test]
fn batch_binds_all_ordered_changes_and_contiguous_scope_revisions() {
    let changes = vec![
        change(10, 20, 30, 31, 1),
        change(11, 21, 30, 32, 2),
        change(12, 22, 33, 34, 5),
    ];
    let batch = GovernanceBatch::prepare(id(9), changes.clone()).unwrap();
    assert_eq!(batch.changes().len(), 3);
    assert_eq!(batch.target_tenant_id(), id(4));
    assert_eq!(batch, GovernanceBatch::prepare(id(9), changes).unwrap());
    let reordered = GovernanceBatch::prepare(
        id(9),
        vec![
            change(12, 22, 33, 34, 5),
            change(10, 20, 30, 31, 1),
            change(11, 21, 30, 32, 2),
        ],
    )
    .unwrap();
    assert_ne!(batch.digest(), reordered.digest());
}

#[test]
fn batch_rejects_duplicate_id_and_skipped_generation() {
    assert_eq!(
        GovernanceBatch::prepare(
            id(9),
            vec![change(10, 20, 30, 31, 1), change(10, 21, 33, 34, 1)]
        ),
        Err(GovernanceBatchError::DuplicateIdentity)
    );
    assert_eq!(
        GovernanceBatch::prepare(
            id(9),
            vec![change(10, 20, 30, 31, 1), change(11, 21, 30, 32, 3)]
        ),
        Err(GovernanceBatchError::NonContiguousGeneration)
    );
}

#[test]
fn batch_rejects_mixed_actor_and_unbounded_input() {
    let first = change(10, 20, 30, 31, 1);
    let mut foreign = change(11, 21, 33, 34, 1).draft().clone();
    foreign.actor.user_card_id = id(99);
    let foreign = PreparedGovernanceChange::prepare(foreign).unwrap();
    assert_eq!(
        GovernanceBatch::prepare(id(9), vec![first.clone(), foreign]),
        Err(GovernanceBatchError::MixedAuthority)
    );
    assert_eq!(
        GovernanceBatch::prepare(id(9), vec![]),
        Err(GovernanceBatchError::InvalidSize)
    );
    assert_eq!(
        GovernanceBatch::prepare(id(9), vec![first; 65]),
        Err(GovernanceBatchError::InvalidSize)
    );
}

#[test]
fn durable_batch_reconstruction_binds_all_rows_order_and_actor() {
    let batch = GovernanceBatch::prepare(
        id(9),
        vec![change(10, 20, 30, 31, 1), change(11, 21, 33, 34, 1)],
    )
    .unwrap();
    let events: Vec<_> = batch.changes().iter().map(|c| c.event().clone()).collect();
    let digest = |events: &[GovernanceEvent], actor| {
        governance_batch_digest(batch.batch_id(), actor, batch.target_tenant_id(), events).unwrap()
    };
    assert_eq!(&digest(&events, batch.actor()), batch.digest());
    assert_ne!(&digest(&events[..1], batch.actor()), batch.digest());
    let mut reordered = events.clone();
    reordered.reverse();
    assert_ne!(&digest(&reordered, batch.actor()), batch.digest());
    let mut modified = events.clone();
    modified[0].change_digest[0] ^= 1;
    assert_ne!(&digest(&modified, batch.actor()), batch.digest());
    let mut another_actor = batch.actor();
    another_actor.user_card_id = id(99);
    assert_ne!(&digest(&events, another_actor), batch.digest());
}

#[test]
fn durable_batch_reconstruction_rejects_invalid_or_foreign_events() {
    let batch = GovernanceBatch::prepare(id(9), vec![change(10, 20, 30, 31, 1)]).unwrap();
    let mut event = batch.changes()[0].event().clone();
    let verify = |event: GovernanceEvent| {
        governance_batch_digest(
            batch.batch_id(),
            batch.actor(),
            batch.target_tenant_id(),
            &[event],
        )
    };
    event.tenant_id = id(99);
    assert_eq!(
        verify(event.clone()),
        Err(GovernanceBatchError::MixedAuthority)
    );
    event.tenant_id = batch.target_tenant_id();
    event.schema_version = 2;
    assert_eq!(
        verify(event.clone()),
        Err(GovernanceBatchError::InvalidEvent)
    );
    event.schema_version = 1;
    event.operation_id = id(0);
    assert_eq!(verify(event), Err(GovernanceBatchError::InvalidEvent));
}

#[test]
fn different_bindings_cannot_share_a_confirmation_identity() {
    let first = change(10, 20, 30, 31, 1);
    let mut next = change(11, 21, 33, 32, 1).draft().clone();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut next.action else {
        panic!("fixture must bind")
    };
    confirmation.confirmation_id = first.draft().action.inserted_confirmation_id().unwrap();
    assert_eq!(
        GovernanceBatch::prepare(
            id(9),
            vec![first, PreparedGovernanceChange::prepare(next).unwrap()]
        ),
        Err(GovernanceBatchError::DuplicateIdentity)
    );
}
