use std::{num::NonZeroU64, sync::Arc};

use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, BindingLayer, BindingRecord,
    CandidateIdentity, ExpectedBindingSet, ExpectedRuleSet, GovernanceDraft, OwnerScope,
    PreparedGovernanceChange, RuleEffect, RuleSetChangeConfirmationRecord, TenantScope,
    ValidityWindow,
};

use super::*;
use crate::unified_governance::{
    plan_governance_impact_sequence, ImpactCoverageCandidate, RuleSetConsumersCandidate,
};

fn id(value: u128) -> AuthorizationId {
    AuthorizationId::from_bytes(value.to_be_bytes())
}

fn version(name: &[u8], content: &[u8]) -> IntegrityCheckedRuleSetVersion {
    let canonical = canonical_rule_set_version_bytes(name, content, b"100");
    let hash = rule_set_version_digest(name, content, b"100");
    IntegrityCheckedRuleSetVersion::verify(name, content, b"100", &canonical, &hash).unwrap()
}

fn replace_batch(
    old: &IntegrityCheckedRuleSetVersion,
    new: IntegrityCheckedRuleSetVersion,
) -> GovernanceBatch {
    let operation_id = id(11);
    let change = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id,
        message_id: id(12),
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        target_tenant_id: id(4),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(5),
            generation: NonZeroU64::new(1).unwrap(),
            current_version: old.version().to_vec(),
            current_hash: *old.hash(),
        }),
        expected_binding_set: None,
        action: GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: id(5),
            confirmation: RuleSetChangeConfirmationRecord {
                confirmation_id: id(6),
                rule_set_id: id(5),
                version: new.version().to_vec(),
                confirmer_user_id: id(1),
                affected_scope: b"scope".to_vec(),
                operation_id: operation_id.as_bytes().to_vec(),
                confirmed_at: b"100".to_vec(),
                revocation: None,
            },
            version: new,
        },
    })
    .unwrap();
    GovernanceBatch::prepare(id(13), vec![change]).unwrap()
}

fn affected(binding_id: u128) -> AffectedBindingCandidate {
    AffectedBindingCandidate {
        binding_id: id(binding_id),
        rule_set_id: id(5),
        user_card_id: id(binding_id + 100_000),
        beneficiary_user_id: id(binding_id + 200_000),
        tenant_id: id(4),
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        validity: Some(ValidityWindow {
            from: Some(1),
            until: Some(50),
        }),
    }
}

fn steps(
    batch: &GovernanceBatch,
    bindings: Vec<AffectedBindingCandidate>,
) -> Vec<GovernanceImpactStepCandidate> {
    plan_governance_impact_sequence(
        batch,
        &[RuleSetConsumersCandidate {
            rule_set_id: id(5),
            coverage: ImpactCoverageCandidate::FullRuleSet,
            bindings,
        }],
    )
    .unwrap()
}

#[test]
fn deny_removal_and_future_allow_are_both_included() {
    let old = version(b"v1", br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","validity":{"until":500}}]}"#);
    let new = version(b"v2", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","validity":{"from":600}}]}"#);
    let batch = replace_batch(&old, new);
    let steps = steps(&batch, vec![affected(20)]);
    let versions = [RuleSetVersionCandidate {
        rule_set_id: id(5),
        version: Arc::new(old.clone()),
    }];
    let plan = plan_governance_rule_impacts(&batch, &steps, &versions).unwrap();
    assert!(plan.matches_inputs(&batch, &steps));
    assert_eq!(plan.impacts().len(), 2);
    assert_eq!(plan.impacts()[0].side(), RuleImpactSide::Before);
    assert_eq!(plan.impacts()[0].rule().effect, RuleEffect::Deny);
    assert_eq!(plan.impacts()[1].side(), RuleImpactSide::After);
    assert_eq!(plan.impacts()[1].rule().effect, RuleEffect::Allow);
    assert_eq!(plan.impacts()[1].rule().validity.unwrap().from, Some(600));
    assert_eq!(
        plan.impacts()[0].binding().validity.unwrap().until,
        Some(50)
    );
    assert!(plan
        .impacts()
        .iter()
        .all(|impact| impact.may_expand_access()));
    assert!(plan
        .impacts()
        .iter()
        .all(|impact| !impact.may_self_expand()));
    assert!(plan
        .impacts()
        .iter()
        .all(|impact| impact.matches_batch(&batch)));

    let changed_steps = steps_for_other_binding(&batch);
    assert!(!plan.matches_inputs(&batch, &changed_steps));
    let mut changed_scope = affected(20);
    changed_scope.owner_scope = OwnerScope::AllUsers;
    let changed_scope_steps = steps_for_scope(&batch, changed_scope);
    assert!(!plan.matches_inputs(&batch, &changed_scope_steps));
    let mut actor_binding = affected(20);
    actor_binding.beneficiary_user_id = batch.actor().user_id;
    let actor_steps = steps_for_scope(&batch, actor_binding);
    let actor_plan = plan_governance_rule_impacts(&batch, &actor_steps, &versions).unwrap();
    assert!(actor_plan
        .impacts()
        .iter()
        .all(|impact| impact.may_self_expand()));
    let wrong = [RuleSetVersionCandidate {
        rule_set_id: id(5),
        version: Arc::new(version(b"v1", br#"{"rules":[]}"#)),
    }];
    assert!(matches!(
        plan_governance_rule_impacts(&batch, &steps, &wrong),
        Err(RuleImpactError::Conflict)
    ));
}

fn steps_for_other_binding(batch: &GovernanceBatch) -> Vec<GovernanceImpactStepCandidate> {
    steps(batch, vec![affected(21)])
}

fn steps_for_scope(
    batch: &GovernanceBatch,
    binding: AffectedBindingCandidate,
) -> Vec<GovernanceImpactStepCandidate> {
    steps(batch, vec![binding])
}

#[test]
fn empty_result_still_binds_the_entire_batch_and_steps() {
    let old = version(b"v1", br#"{"rules":[]}"#);
    let batch = replace_batch(&old, version(b"v2", br#"{"rules":[]}"#));
    let steps = steps(&batch, vec![]);
    let versions = [RuleSetVersionCandidate {
        rule_set_id: id(5),
        version: Arc::new(old),
    }];
    let plan = plan_governance_rule_impacts(&batch, &steps, &versions).unwrap();
    assert!(plan.impacts().is_empty());
    assert!(plan.matches_inputs(&batch, &steps));
    assert!(!plan.matches_inputs(&batch, &[]));
}

#[test]
fn later_unbind_uses_the_version_published_earlier_in_the_batch() {
    let old = version(
        b"v1",
        br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY"}]}"#,
    );
    let new = version(
        b"v2",
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"}]}"#,
    );
    let first = replace_batch(&old, new.clone());
    let row = affected(20);
    let remove = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(14),
        message_id: id(15),
        actor: first.changes()[0].draft().actor,
        target_tenant_id: id(4),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(5),
            generation: NonZeroU64::new(2).unwrap(),
            current_version: new.version().to_vec(),
            current_hash: *new.hash(),
        }),
        expected_binding_set: Some(ExpectedBindingSet {
            user_card_id: row.user_card_id,
            generation: NonZeroU64::new(1).unwrap(),
        }),
        action: GovernanceAction::UnbindRuleSet {
            beneficiary_user_id: row.beneficiary_user_id,
            binding_before: BindingRecord {
                binding_id: row.binding_id,
                user_card_id: row.user_card_id,
                rule_set_id: row.rule_set_id,
                layer: BindingLayer::Base,
                validity: row.validity,
                owner_scope: row.owner_scope,
                tenant_scope: row.tenant_scope,
                removal: None,
            },
            confirmation_set_digest: [9; 32],
            affected_scope: b"scope".to_vec(),
            removed_at: 200,
        },
    })
    .unwrap();
    let batch = GovernanceBatch::prepare(id(13), vec![first.changes()[0].clone(), remove]).unwrap();
    let steps = steps(&batch, vec![row]);
    let versions = [RuleSetVersionCandidate {
        rule_set_id: id(5),
        version: Arc::new(old),
    }];
    let plan = plan_governance_rule_impacts(&batch, &steps, &versions).unwrap();
    assert_eq!(plan.impacts().len(), 3);
    assert_eq!(plan.impacts()[0].rule().effect, RuleEffect::Deny);
    assert_eq!(plan.impacts()[1].rule().effect, RuleEffect::Allow);
    assert_eq!(plan.impacts()[2].operation_id(), id(14));
    assert_eq!(plan.impacts()[2].side(), RuleImpactSide::Before);
    assert_eq!(plan.impacts()[2].version_hash(), new.hash());
    assert!(!plan.impacts()[2].may_expand_access());
}

#[test]
fn excessive_rule_cross_product_is_rejected() {
    let old = version(b"v1", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"},{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY"}]}"#);
    let batch = replace_batch(&old, version(b"v2", br#"{"rules":[]}"#));
    let steps = steps(&batch, (20..2069).map(affected).collect());
    let versions = [RuleSetVersionCandidate {
        rule_set_id: id(5),
        version: Arc::new(old),
    }];
    assert!(matches!(
        plan_governance_rule_impacts(&batch, &steps, &versions),
        Err(RuleImpactError::BudgetExceeded)
    ));
}

#[test]
fn disabling_card_checks_each_bound_version_once_and_only_for_that_card() {
    let deny = version(
        b"v1",
        br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY"}]}"#,
    );
    let allow = version(
        b"v2",
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"write","effect":"ALLOW"}]}"#,
    );
    let mut draft = replace_batch(&deny, allow.clone()).changes()[0]
        .draft()
        .clone();
    let first = affected(20);
    let second = AffectedBindingCandidate {
        binding_id: id(21),
        rule_set_id: id(6),
        ..first
    };
    let head = draft.expected_rule_set.take().unwrap();
    let other = ExpectedRuleSet {
        rule_set_id: id(6),
        current_version: allow.version().to_vec(),
        current_hash: *allow.hash(),
        generation: NonZeroU64::MIN,
    };
    draft.expected_binding_set = Some(ExpectedBindingSet {
        user_card_id: first.user_card_id,
        generation: NonZeroU64::MIN,
    });
    draft.action = GovernanceAction::SetUserCardState {
        beneficiary_user_id: first.beneficiary_user_id,
        user_card_id: first.user_card_id,
        enable: false,
        rule_sets: vec![head, other],
    };
    let batch = GovernanceBatch::prepare(
        id(13),
        vec![PreparedGovernanceChange::prepare(draft).unwrap()],
    )
    .unwrap();
    let consumers = [
        RuleSetConsumersCandidate {
            rule_set_id: id(5),
            coverage: ImpactCoverageCandidate::FullRuleSet,
            bindings: vec![first, affected(22)],
        },
        RuleSetConsumersCandidate {
            rule_set_id: id(6),
            coverage: ImpactCoverageCandidate::FullRuleSet,
            bindings: vec![second],
        },
    ];
    assert!(plan_governance_impact_sequence(&batch, &consumers[..1]).is_err());
    let steps = plan_governance_impact_sequence(&batch, &consumers).unwrap();
    let versions = [
        RuleSetVersionCandidate {
            rule_set_id: id(5),
            version: Arc::new(deny),
        },
        RuleSetVersionCandidate {
            rule_set_id: id(6),
            version: Arc::new(allow),
        },
    ];
    assert!(plan_governance_rule_impacts(&batch, &steps, &versions[..1]).is_err());
    let plan = plan_governance_rule_impacts(&batch, &steps, &versions).unwrap();
    assert_eq!(plan.impacts().len(), 2);
    assert_eq!(plan.impacts()[0].binding(), first);
    assert_eq!(plan.impacts()[1].binding(), second);
    assert!(plan.impacts()[0].may_expand_access());
    assert!(!plan.impacts()[1].may_expand_access());
}
