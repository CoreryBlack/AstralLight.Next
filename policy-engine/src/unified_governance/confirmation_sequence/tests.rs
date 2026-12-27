use std::num::NonZeroU64;

use super::*;
use astral_types::unified_authorization::{
    BindingLayer, BindingRecord, CandidateIdentity, ExpectedBindingSet, ExpectedRuleSet,
    GovernanceDraft, OwnerScope, PreparedGovernanceChange, Removal, TenantScope,
};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}
fn actor() -> CandidateIdentity {
    CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    }
}
fn binding() -> BindingRecord {
    BindingRecord {
        binding_id: id(8),
        user_card_id: id(9),
        rule_set_id: id(10),
        layer: BindingLayer::Base,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        removal: None,
    }
}
fn confirmation(operation: u8) -> BindingConfirmationRecord {
    BindingConfirmationRecord {
        confirmation_id: id(20),
        binding_id: id(8),
        rule_set_id: id(10),
        observed_version: b"v1".to_vec(),
        confirmer_user_id: id(1),
        scope: b"scope".to_vec(),
        operation_id: id(operation).as_bytes().to_vec(),
        confirmed_at: b"100".to_vec(),
        revocation: None,
    }
}
fn prepared(operation: u8, revision: u64, action: GovernanceAction) -> PreparedGovernanceChange {
    PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(operation),
        message_id: id(operation + 40),
        actor: actor(),
        target_tenant_id: id(4),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(10),
            generation: NonZeroU64::new(1).unwrap(),
            current_version: b"v1".to_vec(),
            current_hash: [7; 32],
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: id(9),
            generation: NonZeroU64::new(revision).unwrap(),
        }),
        action,
    })
    .unwrap()
}
fn bind() -> PreparedGovernanceChange {
    prepared(
        11,
        1,
        GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(5),
            binding: binding(),
            confirmation: confirmation(11),
        },
    )
}
fn unbind(revision: u64, digest: [u8; 32]) -> PreparedGovernanceChange {
    prepared(
        12,
        revision,
        GovernanceAction::UnbindRuleSet {
            beneficiary_user_id: id(5),
            binding_before: binding(),
            confirmation_set_digest: digest,
            affected_scope: b"scope".to_vec(),
            removed_at: 100,
        },
    )
}
fn set(confirmations: Vec<BindingConfirmationRecord>) -> BindingConfirmationSetCandidate {
    BindingConfirmationSetCandidate {
        binding_id: id(8),
        rule_set_id: id(10),
        confirmations,
    }
}

#[test]
fn bind_then_unbind_uses_the_confirmation_created_by_the_first_step() {
    let expected = binding_confirmation_set_digest(id(8), id(10), &[confirmation(11)]).unwrap();
    let batch = GovernanceBatch::prepare(id(30), vec![bind(), unbind(2, expected)]).unwrap();
    let steps = plan_binding_confirmation_sequence(&batch, &[]).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].after_digest(), steps[1].before_digest());
    assert_eq!(steps[1].before_digest(), steps[1].after_digest());
    assert!(steps.iter().all(|step| step.matches_batch(&batch)));
    let wrong = GovernanceBatch::prepare(id(31), vec![bind(), unbind(2, [9; 32])]).unwrap();
    assert_eq!(
        plan_binding_confirmation_sequence(&wrong, &[]),
        Err(ConfirmationSequenceError::Conflict)
    );
}

#[test]
fn existing_unbind_requires_its_exact_complete_confirmation_candidate() {
    let current = confirmation(11);
    let digest =
        binding_confirmation_set_digest(id(8), id(10), std::slice::from_ref(&current)).unwrap();
    let batch = GovernanceBatch::prepare(id(30), vec![unbind(1, digest)]).unwrap();
    assert_eq!(
        plan_binding_confirmation_sequence(&batch, &[]),
        Err(ConfirmationSequenceError::Incomplete)
    );
    assert_eq!(
        plan_binding_confirmation_sequence(&batch, &[set(vec![])]),
        Err(ConfirmationSequenceError::Conflict)
    );
    let steps = plan_binding_confirmation_sequence(&batch, &[set(vec![current.clone()])]).unwrap();
    assert_eq!(steps[0].before_digest(), &digest);
    let mut changed = current;
    changed.revocation = Some(Removal {
        removed_at: 100,
        removed_by: id(1),
    });
    assert_eq!(
        plan_binding_confirmation_sequence(&batch, &[set(vec![changed.clone()])]),
        Err(ConfirmationSequenceError::Conflict)
    );
    changed.revocation.as_mut().unwrap().removed_at = 0;
    assert_eq!(
        plan_binding_confirmation_sequence(&batch, &[set(vec![changed])]),
        Err(ConfirmationSequenceError::Invalid)
    );
}

#[test]
fn duplicate_confirmation_identity_across_bindings_is_rejected() {
    let current = confirmation(11);
    let digest =
        binding_confirmation_set_digest(id(8), id(10), std::slice::from_ref(&current)).unwrap();
    let batch = GovernanceBatch::prepare(id(30), vec![unbind(1, digest)]).unwrap();
    let mut other = current.clone();
    other.binding_id = id(22);
    assert_eq!(
        plan_binding_confirmation_sequence(
            &batch,
            &[
                set(vec![current]),
                BindingConfirmationSetCandidate {
                    binding_id: id(22),
                    rule_set_id: id(10),
                    confirmations: vec![other]
                },
            ]
        ),
        Err(ConfirmationSequenceError::Conflict)
    );
}

#[test]
fn confirm_and_revoke_require_exact_history_and_never_remove_the_binding() {
    let empty = binding_confirmation_set_digest(id(8), id(10), &[]).unwrap();
    let current = confirmation(11);
    let live =
        binding_confirmation_set_digest(id(8), id(10), std::slice::from_ref(&current)).unwrap();
    let confirm = prepared(
        11,
        1,
        GovernanceAction::ConfirmBinding {
            binding: binding(),
            beneficiary_user_id: id(5),
            confirmation: current.clone(),
            confirmation_set_digest: empty,
        },
    );
    let revoke = prepared(
        12,
        2,
        GovernanceAction::RevokeConfirmation {
            binding_before: binding(),
            beneficiary_user_id: id(5),
            confirmation_id: id(20),
            confirmation_set_digest: live,
            revoked_at: 101,
        },
    );
    let batch = GovernanceBatch::prepare(id(30), vec![confirm, revoke]).unwrap();
    let steps = plan_binding_confirmation_sequence(&batch, &[set(vec![])]).unwrap();
    assert_eq!(steps[0].after_digest(), &live);
    assert_eq!(steps[1].before_digest(), &live);
    assert_ne!(steps[1].after_digest(), &empty);
    assert_ne!(steps[1].after_digest(), &live);
    assert!(plan_binding_confirmation_sequence(&batch, &[set(vec![current])]).is_err());
    assert!(plan_binding_confirmation_sequence(&batch, &[]).is_err());
}
