use std::{num::NonZeroU64, sync::Arc};

use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, AuthorizationId,
    BindingConfirmationRecord, BindingLayer, BindingRecord, CandidateIdentity, ExpectedRuleSet,
    GovernanceAction, GovernanceBatch, GovernanceDraft, IntegrityCheckedRuleSetVersion,
    PreparedGovernanceChange, RuleSetChangeConfirmationRecord, RuleSetRecord, RuleSetState,
};

use super::*;
use crate::unified_governance::{
    plan_governance_impact_sequence, plan_governance_rule_impacts, AffectedBindingCandidate,
    ImpactCoverageCandidate, RuleSetConsumersCandidate, RuleSetVersionCandidate,
};

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn version(name: &[u8], content: &[u8]) -> IntegrityCheckedRuleSetVersion {
    let canonical = canonical_rule_set_version_bytes(name, content, b"100");
    let hash = rule_set_version_digest(name, content, b"100");
    IntegrityCheckedRuleSetVersion::verify(name, content, b"100", &canonical, &hash).unwrap()
}

fn impact(beneficiary: u8, tenant: u8) -> GovernanceRuleImpactCandidate {
    impact_scoped(beneficiary, tenant, OwnerScope::AllUsers)
}

fn impact_scoped(
    beneficiary: u8,
    tenant: u8,
    owner_scope: OwnerScope,
) -> GovernanceRuleImpactCandidate {
    plan_fixture(beneficiary, tenant, owner_scope).2.impacts()[0].clone()
}

fn plan_fixture(
    beneficiary: u8,
    tenant: u8,
    owner_scope: OwnerScope,
) -> (
    GovernanceBatch,
    Vec<GovernanceImpactStepCandidate>,
    GovernanceRuleImpactPlan,
) {
    plan_fixture_start(beneficiary, tenant, owner_scope, None)
}

fn plan_fixture_start(
    beneficiary: u8,
    tenant: u8,
    owner_scope: OwnerScope,
    from: Option<i64>,
) -> (
    GovernanceBatch,
    Vec<GovernanceImpactStepCandidate>,
    GovernanceRuleImpactPlan,
) {
    let old = version(b"v1", br#"{"rules":[]}"#);
    let content = r#"{"rules":[{"ruleId":"grant","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"until":200}},{"ruleId":"write","resource":"invoice","action":"write","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"until":200}}]}"#;
    let content = match from {
        Some(value) => content.replace(
            "\"validity\":{\"until\":200}",
            &format!("\"validity\":{{\"from\":{value},\"until\":200}}"),
        ),
        None => content.to_owned(),
    };
    let new = version(b"v2", content.as_bytes());
    let operation = id(10);
    let change = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: operation,
        message_id: id(11),
        actor: CandidateIdentity {
            user_id: id(1),
            identity_card_id: id(2),
            user_card_id: id(3),
            tenant_id: id(4),
        },
        target_tenant_id: id(tenant),
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(5),
            generation: NonZeroU64::MIN,
            current_version: old.version().to_vec(),
            current_hash: *old.hash(),
        }),
        expected_binding_set: None,
        action: GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: id(5),
            confirmation: RuleSetChangeConfirmationRecord {
                confirmation_id: id(6),
                rule_set_id: id(5),
                version: b"v2".to_vec(),
                confirmer_user_id: id(1),
                affected_scope: b"scope".to_vec(),
                operation_id: operation.as_bytes().to_vec(),
                confirmed_at: b"100".to_vec(),
                revocation: None,
            },
            version: new,
        },
    })
    .unwrap();
    let batch = GovernanceBatch::prepare(id(12), vec![change]).unwrap();
    let steps = plan_governance_impact_sequence(
        &batch,
        &[RuleSetConsumersCandidate {
            rule_set_id: id(5),
            coverage: ImpactCoverageCandidate::FullRuleSet,
            bindings: vec![AffectedBindingCandidate {
                binding_id: id(7),
                rule_set_id: id(5),
                user_card_id: id(8),
                beneficiary_user_id: id(beneficiary),
                tenant_id: id(tenant),
                owner_scope,
                tenant_scope: TenantScope::SelfAndDescendants,
                validity: None,
            }],
        }],
    )
    .unwrap();
    let plan = plan_governance_rule_impacts(
        &batch,
        &steps,
        &[RuleSetVersionCandidate {
            rule_set_id: id(5),
            version: Arc::new(old),
        }],
    )
    .unwrap();
    (batch, steps, plan)
}

struct Registry;
impl CandidateRegistry for Registry {
    fn state(&self, resource: &str, action: &str) -> RegistryState {
        if (resource, action) == ("invoice", "read") {
            RegistryState::Active
        } else {
            RegistryState::Inactive
        }
    }
}

fn binding(version: &IntegrityCheckedRuleSetVersion) -> BindingInput<'_> {
    BindingInput::Present {
        version,
        validity: None,
        owner_scope: OwnerScope::AllUsers,
        tenant_scope: TenantScope::SelfAndDescendants,
        binding_confirmation: BindingConfirmationState::Active,
        change_confirmation: RuleSetChangeConfirmationState::Active,
    }
}

fn request(impact: &GovernanceRuleImpactCandidate) -> DelegationCoverageRequest<'_> {
    DelegationCoverageRequest {
        impact,
        target_relation: TenantRelation::Unknown,
        observed_at: 100,
        actor_card_validity: None,
    }
}

#[test]
fn allow_intervals_must_cover_the_entire_requested_window() {
    let impact = impact(9, 4);
    let covered = version(b"a", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"from":100,"until":150}},{"ruleId":"b","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"from":150,"until":200}}]}"#);
    assert_eq!(
        assess_delegation_candidate(&request(&impact), &Registry, &[binding(&covered)]),
        DelegationCoverageCandidate::Covered
    );
    let gap = version(b"b", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"from":100,"until":149}},{"ruleId":"b","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"from":150,"until":200}}]}"#);
    assert_eq!(
        assess_delegation_candidate(&request(&impact), &Registry, &[binding(&gap)]),
        DelegationCoverageCandidate::NotCovered
    );
    let mut expiring = request(&impact);
    expiring.actor_card_validity = Some(ValidityWindow {
        from: None,
        until: Some(150),
    });
    assert_eq!(
        assess_delegation_candidate(&expiring, &Registry, &[binding(&covered)]),
        DelegationCoverageCandidate::NotCovered
    );
}

#[test]
fn future_grant_requires_current_authority_as_well_as_future_coverage() {
    let (_, _, plan) = plan_fixture_start(9, 4, OwnerScope::AllUsers, Some(150));
    let impact = &plan.impacts()[0];
    let future_only = version(b"a", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"from":150,"until":200}}]}"#);
    assert_eq!(
        assess_delegation_candidate(&request(impact), &Registry, &[binding(&future_only)]),
        DelegationCoverageCandidate::NotCovered
    );
    let current_and_future = version(b"b", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"until":150}},{"ruleId":"b","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants","validity":{"from":150,"until":200}}]}"#);
    assert_eq!(
        assess_delegation_candidate(&request(impact), &Registry, &[binding(&current_and_future)]),
        DelegationCoverageCandidate::Covered
    );
    let current_deny = version(b"d", br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","validity":{"until":150}}]}"#);
    assert_eq!(
        assess_delegation_candidate(
            &request(impact),
            &Registry,
            &[binding(&current_and_future), binding(&current_deny)]
        ),
        DelegationCoverageCandidate::Denied
    );
    let mut future_card = request(impact);
    future_card.actor_card_validity = Some(ValidityWindow {
        from: Some(101),
        until: None,
    });
    assert_eq!(
        assess_delegation_candidate(&future_card, &Registry, &[binding(&current_and_future)]),
        DelegationCoverageCandidate::Incomplete
    );
}

#[test]
fn a_future_deny_in_any_branch_blocks_even_type_only_expansion() {
    let impact = impact(9, 4);
    let allow = version(b"a", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"}]}"#);
    let deny = version(b"d", br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","validity":{"from":160,"until":170}}]}"#);
    assert_eq!(
        assess_delegation_candidate(
            &request(&impact),
            &Registry,
            &[binding(&allow), BindingInput::Incomplete, binding(&deny)]
        ),
        DelegationCoverageCandidate::Denied
    );
    assert_eq!(
        assess_delegation_candidate(
            &request(&impact),
            &Registry,
            &[binding(&allow), BindingInput::Incomplete]
        ),
        DelegationCoverageCandidate::Incomplete
    );
    let other_users_self_objects = impact_scoped(9, 4, OwnerScope::SelfUser);
    assert_eq!(
        assess_delegation_candidate(
            &request(&other_users_self_objects),
            &Registry,
            &[binding(&allow), binding(&deny)],
        ),
        DelegationCoverageCandidate::Denied
    );
    let after_expiry = version(b"late", br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","validity":{"from":200}}]}"#);
    assert_eq!(
        assess_delegation_candidate(
            &request(&impact),
            &Registry,
            &[binding(&allow), binding(&after_expiry)]
        ),
        DelegationCoverageCandidate::Covered
    );
}

#[test]
fn self_confirmation_and_insufficient_owner_or_tenant_scope_do_not_pass() {
    let self_impact = impact(1, 4);
    assert_eq!(
        assess_delegation_candidate(&request(&self_impact), &Registry, &[]),
        DelegationCoverageCandidate::SelfConfirmation
    );
    let other = impact(9, 4);
    let narrow_owner = version(b"a", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","tenantScope":"self+descendants"}]}"#);
    assert_eq!(
        assess_delegation_candidate(&request(&other), &Registry, &[binding(&narrow_owner)]),
        DelegationCoverageCandidate::NotCovered
    );
    let narrow_tenant = version(b"b", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all"}]}"#);
    assert_eq!(
        assess_delegation_candidate(&request(&other), &Registry, &[binding(&narrow_tenant)]),
        DelegationCoverageCandidate::NotCovered
    );
}

#[test]
fn descendant_relation_must_be_supplied_and_the_scope_must_cover_it() {
    let impact = impact(9, 5);
    let allow = version(b"a", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"}]}"#);
    let mut req = request(&impact);
    assert_eq!(
        assess_delegation_candidate(&req, &Registry, &[binding(&allow)]),
        DelegationCoverageCandidate::Incomplete
    );
    req.target_relation = TenantRelation::Unrelated;
    assert_eq!(
        assess_delegation_candidate(&req, &Registry, &[binding(&allow)]),
        DelegationCoverageCandidate::NotCovered
    );
    req.target_relation = TenantRelation::Descendant;
    assert_eq!(
        assess_delegation_candidate(&req, &Registry, &[binding(&allow)]),
        DelegationCoverageCandidate::Covered
    );
}

#[test]
fn unbounded_scope_needs_unbounded_coverage_and_gaps_are_not_bridged() {
    let target = Interval {
        start: 100,
        end: None,
    };
    assert!(!covers(
        target,
        &mut [Interval {
            start: 100,
            end: Some(200)
        }]
    ));
    assert!(covers(
        target,
        &mut [
            Interval {
                start: 100,
                end: Some(200)
            },
            Interval {
                start: 200,
                end: None
            },
        ]
    ));
    assert!(!covers(
        target,
        &mut [
            Interval {
                start: 100,
                end: Some(199)
            },
            Interval {
                start: 200,
                end: None
            },
        ]
    ));
}

#[test]
fn interval_union_matches_discrete_half_open_coverage_for_all_small_pairs() {
    let target = Interval {
        start: 2,
        end: Some(5),
    };
    for a_start in 1..=5 {
        for a_end in a_start + 1..=6 {
            for b_start in 1..=5 {
                for b_end in b_start + 1..=6 {
                    let expected = (2..5).all(|time| {
                        (a_start <= time && time < a_end) || (b_start <= time && time < b_end)
                    });
                    let mut intervals = [
                        Interval {
                            start: b_start,
                            end: Some(b_end),
                        },
                        Interval {
                            start: a_start,
                            end: Some(a_end),
                        },
                    ];
                    assert_eq!(covers(target, &mut intervals), expected);
                }
            }
        }
    }
}

#[test]
fn incomplete_confirmation_and_excess_bindings_cannot_be_covered() {
    let impact = impact(9, 4);
    let allow = version(b"a", br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"}]}"#);
    let invalid = BindingInput::Present {
        version: &allow,
        validity: None,
        owner_scope: OwnerScope::AllUsers,
        tenant_scope: TenantScope::SelfAndDescendants,
        binding_confirmation: BindingConfirmationState::Invalid,
        change_confirmation: RuleSetChangeConfirmationState::Active,
    };
    assert_eq!(
        assess_delegation_candidate(&request(&impact), &Registry, &[invalid]),
        DelegationCoverageCandidate::Incomplete
    );
    let too_many: Vec<_> = std::iter::repeat_with(|| BindingInput::Withdrawn)
        .take(MAX_BINDINGS + 1)
        .collect();
    assert_eq!(
        assess_delegation_candidate(&request(&impact), &Registry, &too_many),
        DelegationCoverageCandidate::BudgetExceeded
    );
}

fn retained_self_outcome(
    next_content: &[u8],
    binding_confirmed: bool,
    version_confirmed: bool,
    affected_card: u8,
    binding_owner_scope: OwnerScope,
) -> DelegationCoverageCandidate {
    use crate::unified_rules::{LoadedBinding, LoadedBindingRow};

    let old = version(b"v1", br#"{"rules":[{"ruleId":"allow","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all"},{"ruleId":"deny","resource":"invoice","action":"write","effect":"DENY","ownerScope":"all"}]}"#);
    let next = version(b"v2", next_content);
    let actor = CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    };
    let operation = id(10);
    let change = PreparedGovernanceChange::prepare(GovernanceDraft {
        operation_id: operation,
        message_id: id(11),
        actor,
        target_tenant_id: actor.tenant_id,
        expected_rule_set: Some(ExpectedRuleSet {
            rule_set_id: id(5),
            generation: NonZeroU64::MIN,
            current_version: old.version().to_vec(),
            current_hash: *old.hash(),
        }),
        expected_binding_set: None,
        action: GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id: id(5),
            confirmation: RuleSetChangeConfirmationRecord {
                confirmation_id: id(6),
                rule_set_id: id(5),
                version: b"v2".to_vec(),
                confirmer_user_id: actor.user_id,
                affected_scope: b"scope".to_vec(),
                operation_id: operation.as_bytes().to_vec(),
                confirmed_at: b"100".to_vec(),
                revocation: None,
            },
            version: next,
        },
    })
    .unwrap();
    let batch = GovernanceBatch::prepare(id(12), vec![change]).unwrap();
    let steps = plan_governance_impact_sequence(
        &batch,
        &[RuleSetConsumersCandidate {
            rule_set_id: id(5),
            coverage: ImpactCoverageCandidate::FullRuleSet,
            bindings: vec![AffectedBindingCandidate {
                binding_id: id(7),
                rule_set_id: id(5),
                user_card_id: id(affected_card),
                beneficiary_user_id: actor.user_id,
                tenant_id: actor.tenant_id,
                owner_scope: OwnerScope::AllUsers,
                tenant_scope: TenantScope::SelfTenant,
                validity: None,
            }],
        }],
    )
    .unwrap();
    let plan = plan_governance_rule_impacts(
        &batch,
        &steps,
        &[RuleSetVersionCandidate {
            rule_set_id: id(5),
            version: Arc::new(old.clone()),
        }],
    )
    .unwrap();
    let binding = BindingRecord {
        binding_id: id(7),
        user_card_id: actor.user_card_id,
        rule_set_id: id(5),
        layer: BindingLayer::Base,
        validity: None,
        owner_scope: binding_owner_scope,
        tenant_scope: TenantScope::SelfTenant,
        removal: None,
    };
    let set = RuleSetRecord {
        rule_set_id: id(5),
        owner_tenant_id: actor.tenant_id,
        current_version: b"v1".to_vec(),
        state: RuleSetState::Active,
    };
    let confirmations = [BindingConfirmationRecord {
        confirmation_id: id(20),
        binding_id: binding.binding_id,
        rule_set_id: binding.rule_set_id,
        observed_version: b"v1".to_vec(),
        confirmer_user_id: id(9),
        scope: b"scope".to_vec(),
        operation_id: b"original".to_vec(),
        confirmed_at: b"100".to_vec(),
        revocation: None,
    }];
    let changes = [RuleSetChangeConfirmationRecord {
        confirmation_id: id(21),
        rule_set_id: binding.rule_set_id,
        version: b"v1".to_vec(),
        confirmer_user_id: id(9),
        affected_scope: b"scope".to_vec(),
        operation_id: b"original".to_vec(),
        confirmed_at: b"100".to_vec(),
        revocation: None,
    }];
    let rows = [LoadedBindingRow::Loaded(LoadedBinding {
        binding: &binding,
        rule_set: Some(&set),
        version_rule_set_id: Some(binding.rule_set_id),
        version: Some(&old),
        binding_confirmations: binding_confirmed.then_some(confirmations.as_slice()),
        change_confirmations: version_confirmed.then_some(changes.as_slice()),
    })];
    assess_loaded_batch_delegation_candidates(
        &BatchDelegationCoverageRequest {
            batch: &batch,
            steps: &steps,
            plan: &plan,
            target_relation: TenantRelation::Unknown,
            observed_at: 100,
            actor_card_validity: None,
        },
        &Registry,
        &rows,
    )
}

#[test]
fn retained_self_rules_require_exact_confirmed_binding_and_do_not_hide_expansion() {
    let unchanged = br#"{"rules":[{"ruleId":"allow","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all"},{"ruleId":"deny","resource":"invoice","action":"write","effect":"DENY","ownerScope":"all"}]}"#;
    let additional_allow = br#"{"rules":[{"ruleId":"allow","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all"},{"ruleId":"deny","resource":"invoice","action":"write","effect":"DENY","ownerScope":"all"},{"ruleId":"new","resource":"invoice","action":"read","effect":"ALLOW"}]}"#;
    let removed_deny = br#"{"rules":[{"ruleId":"allow","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all"}]}"#;
    let altered_allow = br#"{"rules":[{"ruleId":"allow","resource":"invoice","action":"read","effect":"ALLOW"},{"ruleId":"deny","resource":"invoice","action":"write","effect":"DENY","ownerScope":"all"}]}"#;
    let check = |body: &[u8], binding, version, card, scope| {
        retained_self_outcome(body, binding, version, card, scope)
    };
    assert_eq!(
        check(unchanged, true, true, 3, OwnerScope::AllUsers),
        DelegationCoverageCandidate::NoExpansion
    );
    for body in [additional_allow.as_slice(), removed_deny, altered_allow] {
        assert_eq!(
            check(body, true, true, 3, OwnerScope::AllUsers),
            DelegationCoverageCandidate::SelfConfirmation
        );
    }
    for (binding, version, card, scope) in [
        (false, true, 3, OwnerScope::AllUsers),
        (true, false, 3, OwnerScope::AllUsers),
        (true, true, 8, OwnerScope::AllUsers),
        (true, true, 3, OwnerScope::SelfUser),
    ] {
        assert_eq!(
            check(unchanged, binding, version, card, scope),
            DelegationCoverageCandidate::SelfConfirmation
        );
    }
}

#[test]
fn batch_requires_every_expansion_and_preserves_deny_priority() {
    struct AllRegistry;
    impl CandidateRegistry for AllRegistry {
        fn state(&self, resource: &str, action: &str) -> RegistryState {
            if resource == "invoice" && (action == "read" || action == "write") {
                RegistryState::Active
            } else {
                RegistryState::Inactive
            }
        }
    }
    let (batch, steps, plan) = plan_fixture(9, 4, OwnerScope::AllUsers);
    assert_eq!(plan.impacts().len(), 2);
    let req = BatchDelegationCoverageRequest {
        batch: &batch,
        steps: &steps,
        plan: &plan,
        target_relation: TenantRelation::Unknown,
        observed_at: 100,
        actor_card_validity: None,
    };
    let read_only = version(b"a", br#"{"rules":[{"ruleId":"r","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"}]}"#);
    assert_eq!(
        assess_batch_delegation_candidates(&req, &AllRegistry, &[binding(&read_only)]),
        DelegationCoverageCandidate::NotCovered
    );
    let both = version(b"b", br#"{"rules":[{"ruleId":"r","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"},{"ruleId":"w","resource":"invoice","action":"write","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"}]}"#);
    assert_eq!(
        assess_batch_delegation_candidates(&req, &AllRegistry, &[binding(&both)]),
        DelegationCoverageCandidate::Covered
    );
    let deny = version(
        b"d",
        br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"write","effect":"DENY"}]}"#,
    );
    assert_eq!(
        assess_batch_delegation_candidates(
            &req,
            &AllRegistry,
            &[binding(&both), BindingInput::Incomplete, binding(&deny)]
        ),
        DelegationCoverageCandidate::Denied
    );
    let wrong_steps = BatchDelegationCoverageRequest { steps: &[], ..req };
    assert_eq!(
        assess_batch_delegation_candidates(&wrong_steps, &AllRegistry, &[binding(&both)]),
        DelegationCoverageCandidate::Incomplete
    );
}
