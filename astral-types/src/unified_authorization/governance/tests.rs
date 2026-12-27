use super::*;
use crate::unified_authorization::{canonical_rule_set_version_bytes, rule_set_version_digest};

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

fn generation(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn binding_draft() -> GovernanceDraft {
    let operation_id = id(1);
    GovernanceDraft {
        operation_id,
        message_id: id(2),
        actor: CandidateIdentity {
            user_id: id(3),
            identity_card_id: id(4),
            user_card_id: id(5),
            tenant_id: id(6),
        },
        target_tenant_id: id(6),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(7),
            generation: generation(8),
            current_version: b"v1".to_vec(),
            current_hash: [9; 32],
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: id(10),
            generation: generation(11),
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(12),
            binding: BindingRecord {
                binding_id: id(13),
                user_card_id: id(10),
                rule_set_id: id(7),
                layer: BindingLayer::Base,
                validity: Some(ValidityWindow {
                    from: Some(20),
                    until: Some(30),
                }),
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfTenant,
                removal: None,
            },
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(14),
                binding_id: id(13),
                rule_set_id: id(7),
                observed_version: b"v1".to_vec(),
                confirmer_user_id: id(3),
                scope: b"self".to_vec(),
                operation_id: operation_id.as_bytes().to_vec(),
                confirmed_at: b"1".to_vec(),
                revocation: None,
            },
        },
    }
}

fn replace_draft() -> GovernanceDraft {
    let mut draft = binding_draft();
    let version = b"v2";
    let content = br#"{"rules":[]}"#;
    let timestamp = b"time";
    let hash_input = canonical_rule_set_version_bytes(version, content, timestamp);
    let hash = rule_set_version_digest(version, content, timestamp);
    draft.expected_binding_set = None;
    draft.action = GovernanceAction::ReplaceRuleSetVersion {
        rule_set_id: id(7),
        version: IntegrityCheckedRuleSetVersion::verify(
            version,
            content,
            timestamp,
            &hash_input,
            &hash,
        )
        .unwrap(),
        confirmation: RuleSetChangeConfirmationRecord {
            confirmation_id: id(15),
            rule_set_id: id(7),
            version: version.to_vec(),
            confirmer_user_id: id(3),
            affected_scope: b"scope".to_vec(),
            operation_id: draft.operation_id.as_bytes().to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        },
    };
    draft
}

#[test]
fn binding_event_fences_the_complete_card_set() {
    let prepared = PreparedGovernanceChange::prepare(binding_draft()).unwrap();
    assert_eq!(
        prepared.event().kind,
        GovernanceEventKind::CardBindingChanged
    );
    assert_eq!(prepared.event().aggregate_id, id(10));
    assert_eq!(prepared.event().previous_generation, generation(11));
    assert_eq!(prepared.event().next_generation, generation(12));
    assert_eq!(prepared.event().operation_id, id(1));
    assert_eq!(prepared.event().message_id, id(2));
}

#[test]
fn canonical_change_material_matches_the_committed_event_digest() {
    for draft in [binding_draft(), replace_draft()] {
        let prepared = PreparedGovernanceChange::prepare(draft).unwrap();
        let encoded = prepared.canonical_change_bytes();
        assert!(encoded.starts_with(CHANGE_DOMAIN));
        assert!(encoded.len() <= MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES);
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(&encoded)),
            prepared.event().change_digest
        );
        let mut streamed = Sha256::new();
        encode_draft(&mut streamed, prepared.draft());
        assert_eq!(
            <[u8; 32]>::from(streamed.finalize()),
            prepared.event().change_digest
        );
    }
}

#[test]
fn audit_material_rejects_self_consistent_but_invalid_changes() {
    use crate::unified_authorization::{
        verify_governance_change_confirmation, verify_governance_change_material,
    };

    let bind = PreparedGovernanceChange::prepare(binding_draft()).unwrap();
    let replace = PreparedGovernanceChange::prepare(replace_draft()).unwrap();
    let mut unbind_draft = binding_draft();
    let GovernanceAction::BindRuleSet { binding, .. } = &unbind_draft.action else {
        unreachable!()
    };
    unbind_draft.action = GovernanceAction::UnbindRuleSet {
        beneficiary_user_id: id(12),
        binding_before: binding.clone(),
        confirmation_set_digest: [20; 32],
        affected_scope: b"impact".to_vec(),
        removed_at: 100,
    };
    let unbind = PreparedGovernanceChange::prepare(unbind_draft).unwrap();
    let GovernanceAction::BindRuleSet {
        binding,
        confirmation,
        ..
    } = bind.draft().action.clone()
    else {
        unreachable!()
    };
    let mut draft = binding_draft();
    draft.action = GovernanceAction::ConfirmBinding {
        binding: binding.clone(),
        confirmation,
        beneficiary_user_id: id(12),
        confirmation_set_digest: [1; 32],
    };
    let confirm = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    draft.action = GovernanceAction::RevokeConfirmation {
        binding_before: binding,
        confirmation_id: id(14),
        beneficiary_user_id: id(12),
        confirmation_set_digest: [2; 32],
        revoked_at: 100,
    };
    let revoke = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    let head = draft.expected_rule_set.take().unwrap();
    draft.action = GovernanceAction::SetUserCardState {
        beneficiary_user_id: id(12),
        user_card_id: id(10),
        enable: false,
        rule_sets: vec![head.clone()],
    };
    let disable = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    draft.action = GovernanceAction::SetUserCardState {
        beneficiary_user_id: id(12),
        user_card_id: id(10),
        enable: true,
        rule_sets: vec![],
    };
    let enable = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    draft.expected_rule_set = Some(head);
    draft.expected_binding_set = None;
    draft.action = GovernanceAction::RetireRuleSet;
    let retire = PreparedGovernanceChange::prepare(draft).unwrap();
    for prepared in [
        &bind, &replace, &unbind, &confirm, &revoke, &disable, &enable, &retire,
    ] {
        let bytes = prepared.canonical_change_bytes();
        let confirmation = match &prepared.draft().action {
            GovernanceAction::BindRuleSet { confirmation, .. } => {
                Some(confirmation.confirmation_id)
            }
            GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => {
                Some(confirmation.confirmation_id)
            }
            GovernanceAction::ConfirmBinding { confirmation, .. } => {
                Some(confirmation.confirmation_id)
            }
            _ => None,
        };
        assert_eq!(
            verify_governance_change_confirmation(
                &bytes,
                prepared.draft().actor,
                prepared.event(),
                100
            )
            .unwrap(),
            confirmation,
        );
        assert!(verify_governance_change_material(
            &bytes,
            prepared.draft().actor,
            prepared.event(),
            100,
        )
        .is_ok());
        let mut foreign = prepared.draft().actor;
        foreign.user_card_id = id(99);
        assert!(verify_governance_change_material(&bytes, foreign, prepared.event(), 100).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        let mut forged = prepared.event().clone();
        forged.change_digest = Sha256::digest(&trailing).into();
        assert!(
            verify_governance_change_material(&trailing, prepared.draft().actor, &forged, 100)
                .is_err()
        );
        for cut in 0..bytes.len() {
            let truncated = &bytes[..cut];
            let mut forged = prepared.event().clone();
            forged.change_digest = Sha256::digest(truncated).into();
            assert!(verify_governance_change_material(
                truncated,
                prepared.draft().actor,
                &forged,
                100
            )
            .is_err());
        }
    }

    let mut invalid_bind = binding_draft();
    invalid_bind.actor.user_id = id(99);
    let mut bytes = Vec::new();
    encode_draft(&mut bytes, &invalid_bind);
    let mut forged = bind.event().clone();
    forged.change_digest = Sha256::digest(&bytes).into();
    assert!(verify_governance_change_material(&bytes, invalid_bind.actor, &forged, 100).is_err());

    let mut invalid_replace = replace_draft();
    let GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } = &mut invalid_replace.action
    else {
        unreachable!()
    };
    confirmation.version = b"wrong-version".to_vec();
    let mut bytes = Vec::new();
    encode_draft(&mut bytes, &invalid_replace);
    let mut forged = replace.event().clone();
    forged.change_digest = Sha256::digest(&bytes).into();
    assert!(
        verify_governance_change_material(&bytes, invalid_replace.actor, &forged, 100).is_err()
    );

    assert!(verify_governance_change_material(
        &unbind.canonical_change_bytes(),
        unbind.draft().actor,
        unbind.event(),
        99,
    )
    .is_err());
    for mut draft in [binding_draft(), replace_draft()] {
        match &mut draft.action {
            GovernanceAction::BindRuleSet { confirmation, .. } => {
                confirmation.confirmed_at = b"101".to_vec();
            }
            GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => {
                confirmation.confirmed_at = b"101".to_vec();
            }
            _ => unreachable!(),
        }
        let future = PreparedGovernanceChange::prepare(draft).unwrap();
        let bytes = future.canonical_change_bytes();
        assert!(verify_governance_change_material(
            &bytes,
            future.draft().actor,
            future.event(),
            100
        )
        .is_err());
        assert!(verify_governance_change_material(
            &bytes,
            future.draft().actor,
            future.event(),
            101
        )
        .is_ok());
    }
}

#[test]
fn maximum_confirmation_scope_has_bounded_canonical_material() {
    let mut draft = binding_draft();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut draft.action else {
        unreachable!()
    };
    confirmation.scope = vec![1; MAX_SCOPE];
    let prepared = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    assert!(prepared.canonical_change_bytes().len() <= MAX_GOVERNANCE_CHANGE_PREIMAGE_BYTES);
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut draft.action else {
        unreachable!()
    };
    confirmation.scope.push(1);
    assert!(matches!(
        PreparedGovernanceChange::prepare(draft),
        Err(GovernanceDraftError::InvalidConfirmation)
    ));
}

#[test]
fn unbounded_binding_windows_have_one_semantic_commitment() {
    let mut absent = binding_draft();
    let GovernanceAction::BindRuleSet { binding, .. } = &mut absent.action else {
        unreachable!()
    };
    binding.validity = None;
    let mut empty = absent.clone();
    let GovernanceAction::BindRuleSet { binding, .. } = &mut empty.action else {
        unreachable!()
    };
    binding.validity = Some(ValidityWindow {
        from: None,
        until: None,
    });
    let first = PreparedGovernanceChange::prepare(absent).unwrap();
    let second = PreparedGovernanceChange::prepare(empty).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.event().change_digest, second.event().change_digest);
}

#[test]
fn stable_inputs_reconcile_but_changed_scope_actor_or_revision_does_not() {
    let draft = binding_draft();
    let original = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    assert_eq!(
        original,
        PreparedGovernanceChange::prepare(draft.clone()).unwrap()
    );

    let mut changed = draft.clone();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut changed.action else {
        unreachable!()
    };
    confirmation.scope = b"all".to_vec();
    assert_ne!(
        original.event().change_digest,
        PreparedGovernanceChange::prepare(changed)
            .unwrap()
            .event()
            .change_digest
    );

    let mut changed = draft.clone();
    changed.expected_binding_set.as_mut().unwrap().generation = generation(12);
    assert_ne!(
        original.event().change_digest,
        PreparedGovernanceChange::prepare(changed)
            .unwrap()
            .event()
            .change_digest
    );

    let mut changed = draft;
    changed.actor.user_card_id = id(20);
    assert_ne!(
        original.event().change_digest,
        PreparedGovernanceChange::prepare(changed)
            .unwrap()
            .event()
            .change_digest
    );
}

#[test]
fn rejects_self_confirmation_and_wrong_operation_or_version() {
    let mut self_signed = binding_draft();
    let GovernanceAction::BindRuleSet {
        beneficiary_user_id,
        ..
    } = &mut self_signed.action
    else {
        unreachable!()
    };
    *beneficiary_user_id = self_signed.actor.user_id;
    assert_eq!(
        PreparedGovernanceChange::prepare(self_signed),
        Err(GovernanceDraftError::InvalidConfirmation)
    );

    let mut wrong_operation = binding_draft();
    let GovernanceAction::BindRuleSet { confirmation, .. } = &mut wrong_operation.action else {
        unreachable!()
    };
    confirmation.operation_id = id(99).as_bytes().to_vec();
    assert_eq!(
        PreparedGovernanceChange::prepare(wrong_operation),
        Err(GovernanceDraftError::InvalidConfirmation)
    );

    let mut stale_version = binding_draft();
    stale_version
        .expected_rule_set
        .as_mut()
        .unwrap()
        .current_version = b"v2".to_vec();
    assert_eq!(
        PreparedGovernanceChange::prepare(stale_version),
        Err(GovernanceDraftError::RevisionMismatch)
    );
}

#[test]
fn version_change_advances_the_ruleset_and_binds_the_confirmed_content() {
    let draft = replace_draft();
    let original = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    assert_eq!(
        original.event().kind,
        GovernanceEventKind::RuleSetVersionChanged
    );
    assert_eq!(original.event().aggregate_id, id(7));
    assert_eq!(original.event().previous_generation, generation(8));
    assert_eq!(original.event().next_generation, generation(9));

    let mut wrong_confirmation = draft.clone();
    let GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } =
        &mut wrong_confirmation.action
    else {
        unreachable!()
    };
    confirmation.version = b"v1".to_vec();
    assert_eq!(
        PreparedGovernanceChange::prepare(wrong_confirmation),
        Err(GovernanceDraftError::InvalidConfirmation)
    );

    let mut reused_current = draft;
    reused_current
        .expected_rule_set
        .as_mut()
        .unwrap()
        .current_version = b"v2".to_vec();
    assert_eq!(
        PreparedGovernanceChange::prepare(reused_current),
        Err(GovernanceDraftError::InvalidAction)
    );
}

#[test]
fn invalid_card_revision_and_exhausted_generation_fail_before_preparation() {
    let mut wrong_card = binding_draft();
    wrong_card
        .expected_binding_set
        .as_mut()
        .unwrap()
        .user_card_id = id(99);
    assert_eq!(
        PreparedGovernanceChange::prepare(wrong_card),
        Err(GovernanceDraftError::RevisionMismatch)
    );
    let mut exhausted = binding_draft();
    exhausted.expected_binding_set.as_mut().unwrap().generation = generation(u64::MAX - 1);
    assert_eq!(
        PreparedGovernanceChange::prepare(exhausted),
        Err(GovernanceDraftError::ExhaustedGeneration)
    );
}

#[test]
fn unbinding_commits_to_prior_state_and_the_scope_of_a_possible_expansion() {
    let mut draft = binding_draft();
    let GovernanceAction::BindRuleSet {
        binding,
        confirmation,
        ..
    } = &draft.action
    else {
        unreachable!()
    };
    let confirmation_set_digest =
        binding_confirmation_set_digest(id(13), id(7), std::slice::from_ref(confirmation)).unwrap();
    draft.action = GovernanceAction::UnbindRuleSet {
        beneficiary_user_id: id(12),
        binding_before: binding.clone(),
        confirmation_set_digest,
        affected_scope: b"approved impact".to_vec(),
        removed_at: 100,
    };
    let original = PreparedGovernanceChange::prepare(draft.clone()).unwrap();
    assert_eq!(
        original.event().kind,
        GovernanceEventKind::CardBindingChanged
    );
    let GovernanceAction::UnbindRuleSet { affected_scope, .. } = &mut draft.action else {
        unreachable!()
    };
    *affected_scope = b"broader impact".to_vec();
    assert_ne!(
        original.event().change_digest,
        PreparedGovernanceChange::prepare(draft.clone())
            .unwrap()
            .event()
            .change_digest
    );
    let mut invalid_time = draft.clone();
    let GovernanceAction::UnbindRuleSet { removed_at, .. } = &mut invalid_time.action else {
        unreachable!()
    };
    *removed_at = 0;
    assert_eq!(
        PreparedGovernanceChange::prepare(invalid_time),
        Err(GovernanceDraftError::InvalidAction)
    );
    let GovernanceAction::UnbindRuleSet { binding_before, .. } = &mut draft.action else {
        unreachable!()
    };
    binding_before.removal = Some(crate::unified_authorization::Removal {
        removed_at: 90,
        removed_by: id(3),
    });
    assert_eq!(
        PreparedGovernanceChange::prepare(draft),
        Err(GovernanceDraftError::InvalidAction)
    );
}

#[test]
fn confirmation_set_digest_is_order_independent_and_binds_revocation() {
    let GovernanceAction::BindRuleSet { confirmation, .. } = binding_draft().action else {
        unreachable!()
    };
    let mut old = confirmation.clone();
    old.confirmation_id = id(30);
    old.revocation = Some(crate::unified_authorization::Removal {
        removed_at: 99,
        removed_by: id(3),
    });
    let first =
        binding_confirmation_set_digest(id(13), id(7), &[confirmation.clone(), old.clone()])
            .unwrap();
    let reordered =
        binding_confirmation_set_digest(id(13), id(7), &[old.clone(), confirmation.clone()])
            .unwrap();
    assert_eq!(first, reordered);
    old.revocation.as_mut().unwrap().removed_at = 100;
    assert_ne!(
        first,
        binding_confirmation_set_digest(id(13), id(7), &[confirmation.clone(), old]).unwrap()
    );
    assert_eq!(
        binding_confirmation_set_digest(id(13), id(7), &[confirmation.clone(), confirmation]),
        Err(GovernanceDraftError::InvalidConfirmation)
    );
}

#[test]
fn notification_codec_rejects_unknown_fields_and_forged_transitions() {
    let prepared = PreparedGovernanceChange::prepare(binding_draft()).unwrap();
    let wire = prepared.event().encode_json().unwrap();
    assert_eq!(
        GovernanceEvent::decode_json(&wire).unwrap(),
        *prepared.event()
    );

    let mut object: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    object["extra"] = true.into();
    assert_eq!(
        GovernanceEvent::decode_json(&serde_json::to_vec(&object).unwrap()),
        Err(GovernanceEventError::InvalidWire)
    );
    object.as_object_mut().unwrap().remove("extra");
    object["nextGeneration"] = 30.into();
    assert_eq!(
        GovernanceEvent::decode_json(&serde_json::to_vec(&object).unwrap()),
        Err(GovernanceEventError::InvalidFacts)
    );
    object["nextGeneration"] = 12.into();
    object["schemaVersion"] = 2.into();
    assert_eq!(
        GovernanceEvent::decode_json(&serde_json::to_vec(&object).unwrap()),
        Err(GovernanceEventError::InvalidFacts)
    );
    assert_eq!(
        GovernanceEvent::decode_json(&vec![b' '; 4097]),
        Err(GovernanceEventError::TooLarge)
    );
}
