use super::*;
use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, BindingConfirmationRecord,
    BindingRecord, CandidateIdentity, ExpectedBindingSet, ExpectedRuleSet, GovernanceDraft,
    IntegrityCheckedRuleSetVersion, OwnerScope, PreparedGovernanceChange,
    RuleSetChangeConfirmationRecord, TenantScope,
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

fn binding(layer: BindingLayer) -> BindingRecord {
    BindingRecord {
        binding_id: id(8),
        user_card_id: id(9),
        rule_set_id: id(10),
        layer,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        removal: None,
    }
}

fn draft(operation: u8, generation: u64, action: GovernanceAction) -> PreparedGovernanceChange {
    let is_version = matches!(&action, GovernanceAction::ReplaceRuleSetVersion { .. });
    PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: id(operation),
        message_id: id(operation + 40),
        actor: actor(),
        target_tenant_id: id(4),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(10),
            generation: gen(1),
            current_version: b"v1".to_vec(),
            current_hash: [7; 32],
        }),
        expected_binding_set: (!is_version).then_some(ExpectedBindingSet {
            user_card_id: id(9),
            generation: gen(generation),
        }),
        action,
    })
    .unwrap()
}

fn bind(layer: BindingLayer) -> PreparedGovernanceChange {
    draft(
        11,
        1,
        GovernanceAction::BindRuleSet {
            beneficiary_user_id: id(5),
            binding: binding(layer),
            confirmation: BindingConfirmationRecord {
                confirmation_id: id(6),
                binding_id: id(8),
                rule_set_id: id(10),
                observed_version: b"v1".to_vec(),
                confirmer_user_id: id(1),
                scope: b"scope".to_vec(),
                operation_id: id(11).as_bytes().to_vec(),
                confirmed_at: b"1".to_vec(),
                revocation: None,
            },
        },
    )
}

fn unbind(scope: &[u8]) -> PreparedGovernanceChange {
    draft(
        12,
        2,
        GovernanceAction::UnbindRuleSet {
            beneficiary_user_id: id(5),
            binding_before: binding(BindingLayer::Base),
            confirmation_set_digest: [3; 32],
            affected_scope: scope.to_vec(),
            removed_at: 100,
        },
    )
}

fn replace() -> PreparedGovernanceChange {
    let content = br#"{"rules":[]}"#;
    let canonical = canonical_rule_set_version_bytes(b"v2", content, b"time");
    let hash = rule_set_version_digest(b"v2", content, b"time");
    let version =
        IntegrityCheckedRuleSetVersion::verify(b"v2", content, b"time", &canonical, &hash).unwrap();
    draft(
        13,
        1,
        GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: id(10),
            version,
            confirmation: RuleSetChangeConfirmationRecord {
                confirmation_id: id(7),
                rule_set_id: id(10),
                version: b"v2".to_vec(),
                confirmer_user_id: id(1),
                affected_scope: b"all".to_vec(),
                operation_id: id(13).as_bytes().to_vec(),
                confirmed_at: b"1".to_vec(),
                revocation: None,
            },
        },
    )
}

#[test]
fn batch_requires_each_management_action_and_each_impact_review() {
    let batch = GovernanceBatch::prepare(
        id(30),
        vec![bind(BindingLayer::Base), unbind(b"scope"), replace()],
    )
    .unwrap();
    let plan = plan_governance_requirements(&batch);
    let actions: Vec<_> = plan
        .requirements()
        .iter()
        .map(|row| (row.permission().resource(), row.permission().action()))
        .collect();
    assert_eq!(
        actions,
        vec![
            ("binding", "create"),
            ("binding", "confirm"),
            ("binding", "remove"),
            ("rule_set", "version-publish"),
            ("rule_set", "confirm-change")
        ]
    );
    let impacts: Vec<_> = plan.impacts().iter().map(|row| row.kind()).collect();
    assert_eq!(
        impacts,
        vec![
            GovernanceImpactKind::BindingGrant,
            GovernanceImpactKind::BindingRemoval,
            GovernanceImpactKind::SharedVersionChange
        ]
    );
    assert!(plan
        .requirements()
        .iter()
        .all(|row| row.matches_batch(&batch)));
    assert!(plan.matches_batch(&batch));
    assert!(plan.impacts().iter().all(|row| row.matches_batch(&batch)));
    assert!(
        matches!(plan.requirements()[0].target(), GovernanceTarget::Binding {
        tenant_id, binding_id, user_card_id, rule_set_id, beneficiary_user_id,
    } if tenant_id == id(4) && binding_id == id(8) && user_card_id == id(9)
        && rule_set_id == id(10) && beneficiary_user_id == id(5))
    );
    assert!(
        matches!(plan.requirements()[3].target(), GovernanceTarget::RuleSet { tenant_id, rule_set_id }
        if tenant_id == id(4) && rule_set_id == id(10))
    );
    let altered = GovernanceBatch::prepare(
        id(30),
        vec![bind(BindingLayer::Base), unbind(b"other"), replace()],
    )
    .unwrap();
    assert!(plan
        .requirements()
        .iter()
        .all(|row| !row.matches_batch(&altered)));
    assert!(!plan.matches_batch(&altered));
    assert!(plan
        .impacts()
        .iter()
        .all(|row| !row.matches_batch(&altered)));
}

#[test]
fn every_planned_governance_action_is_a_registered_builtin() {
    let registry = astral_types::ResourceRegistry::global();
    for permission in [
        GovernancePermission::BindingCreate,
        GovernancePermission::BindingConfirm,
        GovernancePermission::BindingRemove,
        GovernancePermission::BindingCreateOverlayOnly,
        GovernancePermission::RuleSetVersionPublish,
        GovernancePermission::RuleSetConfirmChange,
    ] {
        assert!(registry.is_builtin_resource(permission.resource()));
        assert!(registry
            .validate(permission.resource(), permission.action())
            .is_ok());
    }
}

#[test]
fn affected_binding_candidates_follow_batch_order() {
    let batch = GovernanceBatch::prepare(
        id(30),
        vec![bind(BindingLayer::Base), unbind(b"scope"), replace()],
    )
    .unwrap();
    let existing = AffectedBindingCandidate {
        binding_id: id(21),
        rule_set_id: id(10),
        user_card_id: id(22),
        beneficiary_user_id: id(23),
        tenant_id: id(4),
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        validity: None,
    };
    let candidate = RuleSetConsumersCandidate {
        rule_set_id: id(10),
        coverage: ImpactCoverageCandidate::FullRuleSet,
        bindings: vec![existing],
    };
    let steps = plan_governance_impact_sequence(&batch, &[candidate]).unwrap();
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[0].kind(), GovernanceImpactKind::BindingGrant);
    assert_eq!(steps[0].affected()[0].binding_id, id(8));
    assert_eq!(steps[1].kind(), GovernanceImpactKind::BindingRemoval);
    assert_eq!(steps[1].affected()[0].binding_id, id(8));
    assert_eq!(steps[2].kind(), GovernanceImpactKind::SharedVersionChange);
    assert_eq!(steps[2].affected(), &[existing]);
    assert!(steps.iter().all(|step| step.matches_batch(&batch)));
}

#[test]
fn affected_scope_requires_explicit_complete_candidate_and_same_tenant() {
    let batch = GovernanceBatch::prepare(id(30), vec![replace()]).unwrap();
    assert_eq!(
        plan_governance_impact_sequence(&batch, &[]),
        Err(ImpactSequenceError::Incomplete)
    );
    let empty = RuleSetConsumersCandidate {
        rule_set_id: id(10),
        coverage: ImpactCoverageCandidate::FullRuleSet,
        bindings: vec![],
    };
    assert!(
        plan_governance_impact_sequence(&batch, &[empty]).unwrap()[0]
            .affected()
            .is_empty()
    );
    let foreign = AffectedBindingCandidate {
        binding_id: id(21),
        rule_set_id: id(10),
        user_card_id: id(22),
        beneficiary_user_id: id(23),
        tenant_id: id(99),
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        validity: None,
    };
    assert_eq!(
        plan_governance_impact_sequence(
            &batch,
            &[RuleSetConsumersCandidate {
                rule_set_id: id(10),
                coverage: ImpactCoverageCandidate::FullRuleSet,
                bindings: vec![foreign]
            }]
        ),
        Err(ImpactSequenceError::Conflict)
    );
    assert_eq!(
        plan_governance_impact_sequence(
            &batch,
            &[RuleSetConsumersCandidate {
                rule_set_id: id(10),
                coverage: ImpactCoverageCandidate::ChangedBindingsOnly,
                bindings: vec![],
            }]
        ),
        Err(ImpactSequenceError::Incomplete)
    );
    let binding_only = GovernanceBatch::prepare(id(31), vec![bind(BindingLayer::Base)]).unwrap();
    let partial = RuleSetConsumersCandidate {
        rule_set_id: id(10),
        coverage: ImpactCoverageCandidate::ChangedBindingsOnly,
        bindings: vec![],
    };
    assert_eq!(
        plan_governance_impact_sequence(&binding_only, &[partial]).unwrap()[0]
            .affected()
            .len(),
        1
    );
}

#[test]
fn overlay_only_requires_authoritative_conditional_classification() {
    let batch = GovernanceBatch::prepare(id(30), vec![bind(BindingLayer::Overlay)]).unwrap();
    let plan = plan_governance_requirements(&batch);
    assert_eq!(plan.requirements().len(), 3);
    assert_eq!(
        plan.requirements()[2].permission(),
        GovernancePermission::BindingCreateOverlayOnly
    );
    assert_eq!(
        plan.requirements()[2].condition(),
        GovernanceRequirementCondition::OverlayOnly
    );
    assert_eq!(plan.impacts().len(), 1);
}
