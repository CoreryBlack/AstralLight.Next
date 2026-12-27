use super::*;
use astral_types::unified_authorization::{
    BindingConfirmationRecord, CandidateIdentity, ExpectedBindingSet, ExpectedRuleSet,
    GovernanceDraft, PreparedGovernanceChange,
};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}
fn gen(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}
fn actor() -> CandidateIdentity {
    CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    }
}
fn row(binding_id: u8, rule_set_id: u8, layer: BindingLayer) -> BindingRecord {
    BindingRecord {
        binding_id: id(binding_id),
        user_card_id: id(9),
        rule_set_id: id(rule_set_id),
        layer,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        removal: None,
    }
}
fn candidate(bindings: Vec<BindingRecord>) -> BindingSetCandidate {
    BindingSetCandidate {
        user_card_id: id(9),
        owner_user_id: id(5),
        tenant_id: id(4),
        generation: gen(1),
        bindings,
    }
}
fn prepared(operation: u8, generation: u64, action: GovernanceAction) -> PreparedGovernanceChange {
    let set = match &action {
        GovernanceAction::BindRuleSet { binding, .. } => binding.rule_set_id,
        GovernanceAction::UnbindRuleSet { binding_before, .. } => binding_before.rule_set_id,
        _ => unreachable!(),
    };
    PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(operation),
        message_id: id(operation + 40),
        actor: actor(),
        target_tenant_id: id(4),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: set,
            generation: gen(1),
            current_version: b"v1".to_vec(),
            current_hash: [7; 32],
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: id(9),
            generation: gen(generation),
        }),
        action,
    })
    .unwrap()
}
fn bind(operation: u8, generation: u64, binding: BindingRecord) -> PreparedGovernanceChange {
    prepared(
        operation,
        generation,
        GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(5),
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(operation + 80),
                binding_id: binding.binding_id,
                rule_set_id: binding.rule_set_id,
                observed_version: b"v1".to_vec(),
                confirmer_user_id: id(1),
                scope: b"scope".to_vec(),
                operation_id: id(operation).as_bytes().to_vec(),
                confirmed_at: b"1".to_vec(),
                revocation: None,
            },
            binding,
        },
    )
}
fn unbind(
    operation: u8,
    generation: u64,
    binding_before: BindingRecord,
) -> PreparedGovernanceChange {
    prepared(
        operation,
        generation,
        GovernanceAction::UnbindRuleSet {
            beneficiary_user_id: id(5),
            binding_before,
            confirmation_set_digest: [5; 32],
            affected_scope: b"scope".to_vec(),
            removed_at: 100,
        },
    )
}

#[test]
fn overlay_condition_uses_the_prior_steps_of_the_same_atomic_batch() {
    let base = row(10, 11, BindingLayer::Base);
    let overlay = row(12, 13, BindingLayer::Overlay);
    let removal_then_overlay = GovernanceBatch::prepare(
        id(30),
        vec![unbind(14, 1, base.clone()), bind(15, 2, overlay.clone())],
    )
    .unwrap();
    let steps =
        plan_binding_sequence(&removal_then_overlay, &[candidate(vec![base.clone()])]).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(
        steps[1].overlay(),
        OverlayClassificationCandidate::OverlayOnly
    );
    assert_eq!(steps[0].after_digest(), steps[1].before_digest());
    assert_eq!(steps[1].previous_generation(), gen(2));
    assert_eq!(steps[1].next_generation(), gen(3));
    assert!(steps
        .iter()
        .all(|step| step.matches_batch(&removal_then_overlay)));
    let mut reread = candidate(vec![]);
    reread.generation = gen(2);
    let next = GovernanceBatch::prepare(id(32), vec![bind(18, 2, overlay.clone())]).unwrap();
    let fresh_steps = plan_binding_sequence(&next, &[reread]).unwrap();
    assert_eq!(steps[0].after_digest(), fresh_steps[0].before_digest());

    let base_then_overlay =
        GovernanceBatch::prepare(id(31), vec![bind(16, 1, base), bind(17, 2, overlay)]).unwrap();
    let steps = plan_binding_sequence(&base_then_overlay, &[candidate(vec![])]).unwrap();
    assert_eq!(steps[1].overlay(), OverlayClassificationCandidate::HasBase);
}

#[test]
fn unremoved_base_counts_even_when_its_window_is_past() {
    let mut base = row(10, 11, BindingLayer::Base);
    base.validity = Some(ValidityWindow {
        from: Some(1),
        until: Some(2),
    });
    let overlay = row(12, 13, BindingLayer::Overlay);
    let batch = GovernanceBatch::prepare(id(30), vec![bind(15, 1, overlay)]).unwrap();
    assert_eq!(
        plan_binding_sequence(&batch, &[candidate(vec![base])]).unwrap()[0].overlay(),
        OverlayClassificationCandidate::HasBase
    );
    assert_eq!(
        plan_binding_sequence(&batch, &[candidate(vec![])]).unwrap()[0].overlay(),
        OverlayClassificationCandidate::OverlayOnly
    );
}

#[test]
fn absent_or_conflicting_source_state_never_becomes_an_empty_card() {
    let base = row(10, 11, BindingLayer::Base);
    let overlay = row(12, 13, BindingLayer::Overlay);
    let batch = GovernanceBatch::prepare(id(30), vec![bind(15, 1, overlay.clone())]).unwrap();
    assert_eq!(
        plan_binding_sequence(&batch, &[]),
        Err(BindingSequenceError::Incomplete)
    );
    let mut wrong = candidate(vec![]);
    wrong.owner_user_id = id(99);
    assert_eq!(
        plan_binding_sequence(&batch, &[wrong]),
        Err(BindingSequenceError::Conflict)
    );
    let mut wrong = candidate(vec![]);
    wrong.generation = gen(2);
    assert_eq!(
        plan_binding_sequence(&batch, &[wrong]),
        Err(BindingSequenceError::Conflict)
    );
    let mut wrong = candidate(vec![]);
    wrong.tenant_id = id(99);
    assert_eq!(
        plan_binding_sequence(&batch, &[wrong]),
        Err(BindingSequenceError::Conflict)
    );
    assert_eq!(
        plan_binding_sequence(&batch, &[candidate(vec![overlay])]),
        Err(BindingSequenceError::Conflict)
    );
    let remove = GovernanceBatch::prepare(id(31), vec![unbind(14, 1, base.clone())]).unwrap();
    let mut changed = base;
    changed.owner_scope = OwnerScope::AllUsers;
    assert_eq!(
        plan_binding_sequence(&remove, &[candidate(vec![changed])]),
        Err(BindingSequenceError::Conflict)
    );
}

#[test]
fn binding_state_digest_is_order_independent_and_binds_scope() {
    let first = row(10, 11, BindingLayer::Base);
    let second = row(16, 17, BindingLayer::Base);
    let overlay = row(12, 13, BindingLayer::Overlay);
    let batch = GovernanceBatch::prepare(id(30), vec![bind(15, 1, overlay)]).unwrap();
    let a =
        plan_binding_sequence(&batch, &[candidate(vec![first.clone(), second.clone()])]).unwrap();
    let b = plan_binding_sequence(&batch, &[candidate(vec![second, first.clone()])]).unwrap();
    assert_eq!(a[0].before_digest(), b[0].before_digest());
    let mut changed = first;
    changed.owner_scope = OwnerScope::AllUsers;
    let c = plan_binding_sequence(&batch, &[candidate(vec![changed])]).unwrap();
    assert_ne!(a[0].before_digest(), c[0].before_digest());
}

#[test]
fn empty_unbounded_window_matches_the_persisted_null_representation() {
    let base = row(10, 11, BindingLayer::Base);
    let batch = GovernanceBatch::prepare(id(30), vec![unbind(14, 1, base.clone())]).unwrap();
    let absent = plan_binding_sequence(&batch, &[candidate(vec![base.clone()])]).unwrap();
    let mut same = base;
    same.validity = Some(ValidityWindow {
        from: None,
        until: None,
    });
    let empty = plan_binding_sequence(&batch, &[candidate(vec![same])]).unwrap();
    assert_eq!(absent[0].before_digest(), empty[0].before_digest());
    assert_eq!(absent[0].after_digest(), empty[0].after_digest());
}

#[test]
fn card_state_changes_require_all_and_only_the_current_binding_heads() {
    let b = row(10, 11, BindingLayer::Base);
    let mut draft = bind(14, 1, b.clone()).draft().clone();
    let head = draft.expected_rule_set.take().unwrap();
    let batch = |rule_sets| {
        let mut draft = draft.clone();
        draft.action = GovernanceAction::SetUserCardState {
            user_card_id: id(9),
            beneficiary_user_id: id(5),
            enable: true,
            rule_sets,
        };
        GovernanceBatch::prepare(
            id(30),
            vec![PreparedGovernanceChange::prepare(draft).unwrap()],
        )
        .unwrap()
    };
    assert!(plan_binding_sequence(&batch(vec![]), &[candidate(vec![])]).is_ok());
    assert!(plan_binding_sequence(&batch(vec![]), &[candidate(vec![b.clone()])]).is_err());
    assert!(plan_binding_sequence(&batch(vec![head.clone()]), &[candidate(vec![])]).is_err());
    assert!(plan_binding_sequence(&batch(vec![head]), &[candidate(vec![b])]).is_ok());
}
