use std::num::NonZeroU64;

use super::*;
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, BindingConfirmationRecord,
    BindingLayer, BindingRecord, CandidateIdentity, ExpectedBindingSet, GovernanceDraft,
    IntegrityCheckedRuleSetVersion, OwnerScope, PreparedGovernanceChange,
    RuleSetChangeConfirmationRecord, TenantScope,
};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}
fn generation(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}
fn checked(version: &[u8]) -> IntegrityCheckedRuleSetVersion {
    let content = br#"{"rules":[]}"#;
    let canonical = canonical_rule_set_version_bytes(version, content, b"100");
    let digest = rule_set_version_digest(version, content, b"100");
    IntegrityCheckedRuleSetVersion::verify(version, content, b"100", &canonical, &digest).unwrap()
}
fn head(version: &[u8], revision: u64) -> ExpectedRuleSet {
    ExpectedRuleSet {
        rule_set_id: id(10),
        generation: generation(revision),
        current_version: version.to_vec(),
        current_hash: *checked(version).hash(),
    }
}
fn actor() -> CandidateIdentity {
    CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    }
}
fn replace(operation: u8, before: ExpectedRuleSet, version: &[u8]) -> PreparedGovernanceChange {
    PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(operation),
        message_id: id(operation + 40),
        actor: actor(),
        target_tenant_id: id(4),
        expected_rule_set: Some(before),
        expected_binding_set: None,
        action: GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: id(10),
            version: checked(version),
            confirmation: RuleSetChangeConfirmationRecord {
                confirmation_id: id(operation + 80),
                rule_set_id: id(10),
                version: version.to_vec(),
                confirmer_user_id: id(1),
                affected_scope: b"scope".to_vec(),
                operation_id: id(operation).as_bytes().to_vec(),
                confirmed_at: b"100".to_vec(),
                revocation: None,
            },
        },
    })
    .unwrap()
}
fn bind(operation: u8, before: ExpectedRuleSet) -> PreparedGovernanceChange {
    PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(operation),
        message_id: id(operation + 40),
        actor: actor(),
        target_tenant_id: id(4),
        expected_rule_set: Some(before.clone()),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: id(9),
            generation: generation(1),
        }),
        action: GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(5),
            binding: BindingRecord {
                binding_id: id(8),
                user_card_id: id(9),
                rule_set_id: id(10),
                layer: BindingLayer::Base,
                validity: None,
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfTenant,
                removal: None,
            },
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(operation + 80),
                binding_id: id(8),
                rule_set_id: id(10),
                observed_version: before.current_version,
                confirmer_user_id: id(1),
                scope: b"scope".to_vec(),
                operation_id: id(operation).as_bytes().to_vec(),
                confirmed_at: b"100".to_vec(),
                revocation: None,
            },
        },
    })
    .unwrap()
}
fn candidate() -> RuleSetHeadCandidate {
    RuleSetHeadCandidate {
        owner_tenant_id: id(4),
        state: RuleSetState::Active,
        expected: head(b"v1", 1),
    }
}

#[test]
fn later_binding_must_observe_a_prior_version_change() {
    let first = replace(11, head(b"v1", 1), b"v2");
    let valid =
        GovernanceBatch::prepare(id(30), vec![first.clone(), bind(12, head(b"v2", 2))]).unwrap();
    let steps = plan_rule_set_sequence(&valid, &[candidate()]).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].after(), steps[1].before());
    assert_eq!(steps[1].before(), steps[1].after());
    assert!(steps.iter().all(|step| step.matches_batch(&valid)));
    let stale = GovernanceBatch::prepare(id(31), vec![first, bind(12, head(b"v1", 1))]).unwrap();
    assert_eq!(
        plan_rule_set_sequence(&stale, &[candidate()]),
        Err(RuleSetSequenceError::Conflict)
    );
}

#[test]
fn missing_retired_foreign_or_changed_heads_never_pass() {
    let batch = GovernanceBatch::prepare(id(30), vec![bind(12, head(b"v1", 1))]).unwrap();
    assert_eq!(
        plan_rule_set_sequence(&batch, &[]),
        Err(RuleSetSequenceError::Incomplete)
    );
    assert_eq!(
        plan_rule_set_sequence(&batch, &[candidate(), candidate()]),
        Err(RuleSetSequenceError::Incomplete)
    );
    for changed in [
        RuleSetHeadCandidate {
            owner_tenant_id: id(99),
            ..candidate()
        },
        RuleSetHeadCandidate {
            state: RuleSetState::Retired,
            ..candidate()
        },
        RuleSetHeadCandidate {
            expected: head(b"v2", 1),
            ..candidate()
        },
        RuleSetHeadCandidate {
            expected: head(b"v1", 2),
            ..candidate()
        },
    ] {
        assert_eq!(
            plan_rule_set_sequence(&batch, &[changed]),
            Err(RuleSetSequenceError::Conflict)
        );
    }
}

#[test]
fn a_batch_cannot_reuse_a_version_it_has_already_seen() {
    let batch = GovernanceBatch::prepare(
        id(30),
        vec![
            replace(11, head(b"v1", 1), b"v2"),
            replace(12, head(b"v2", 2), b"v3"),
            replace(13, head(b"v3", 3), b"v2"),
        ],
    )
    .unwrap();
    assert_eq!(
        plan_rule_set_sequence(&batch, &[candidate()]),
        Err(RuleSetSequenceError::Conflict)
    );
}

#[test]
fn retirement_advances_generation_without_changing_version_and_blocks_further_grants() {
    let mut draft = replace(11, head(b"v1", 1), b"v2").draft().clone();
    draft.action = GovernanceAction::RetireRuleSet;
    let retire = PreparedGovernanceChange::prepare(draft).unwrap();
    let batch = GovernanceBatch::prepare(id(30), vec![retire.clone()]).unwrap();
    let steps = plan_rule_set_sequence(&batch, &[candidate()]).unwrap();
    assert_eq!(steps[0].after(), &head(b"v1", 2));
    let invalid = GovernanceBatch::prepare(id(30), vec![retire, bind(12, head(b"v1", 2))]).unwrap();
    assert!(plan_rule_set_sequence(&invalid, &[candidate()]).is_err());
}
