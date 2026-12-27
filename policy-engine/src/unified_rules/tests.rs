use super::*;
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest,
};

struct Registry {
    active: Vec<(&'static str, &'static str)>,
    available: bool,
}

impl CandidateRegistry for Registry {
    fn state(&self, resource: &str, action: &str) -> RegistryState {
        if !self.available {
            RegistryState::Unknown
        } else if self.active.contains(&(resource, action)) {
            RegistryState::Active
        } else {
            RegistryState::Inactive
        }
    }
}

fn version(content: &[u8]) -> IntegrityCheckedRuleSetVersion {
    let input = canonical_rule_set_version_bytes(b"1", content, b"1");
    let hash = rule_set_version_digest(b"1", content, b"1");
    IntegrityCheckedRuleSetVersion::verify(b"1", content, b"1", &input, &hash).unwrap()
}

fn present(version: &IntegrityCheckedRuleSetVersion) -> BindingInput<'_> {
    BindingInput::Present {
        version,
        validity: None,
        owner_scope: OwnerScope::AllUsers,
        tenant_scope: TenantScope::SelfAndDescendants,
        binding_confirmation: BindingConfirmationState::Active,
        change_confirmation: RuleSetChangeConfirmationState::Active,
    }
}

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

fn request<'a>(resource: &'a str, action: &'a str, at: i64) -> CandidateRequest<'a> {
    CandidateRequest {
        user_id: id(1),
        card_tenant_id: id(2),
        resource,
        action,
        observed_at: at,
        target: CandidateTarget::TypeOnly,
    }
}

fn registry() -> Registry {
    Registry {
        active: vec![
            ("invoice", "read"),
            ("invoice", "write"),
            ("invoice", "update"),
        ],
        available: true,
    }
}

#[test]
fn indexed_matches_keep_future_denials_and_ignore_unrelated_windows() {
    let v = version(
        br#"{"rules":[
        {"ruleId":"z","resource":"invoice","action":"read","effect":"ALLOW"},
        {"ruleId":"b","resource":"invoice","action":"write","effect":"DENY","validity":{"from":11}},
        {"ruleId":"a","resource":"invoice","action":"read","effect":"DENY","validity":{"from":20}}
    ]}"#,
    );
    let at = |time| {
        analyze_candidates(
            &request("invoice", "read", time),
            &registry(),
            &[present(&v)],
        )
    };
    assert_eq!(at(10).outcome, CandidateOutcome::PossibleAllow);
    assert_eq!(at(10).next_transition, Some(20));
    assert_eq!(at(20).outcome, CandidateOutcome::MatchingDeny);
}

#[test]
fn valid_deny_wins_across_bindings_even_with_incomplete_evidence() {
    let allow = version(
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"}]}"#,
    );
    let deny = version(
        br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY"}]}"#,
    );
    let req = request("invoice", "read", 10);
    for bindings in [
        vec![present(&allow), BindingInput::Incomplete, present(&deny)],
        vec![present(&deny), present(&allow), BindingInput::Incomplete],
    ] {
        assert_eq!(
            analyze_candidates(&req, &registry(), &bindings).outcome,
            CandidateOutcome::MatchingDeny
        );
    }
    assert_eq!(
        analyze_candidates(
            &req,
            &registry(),
            &[present(&allow), BindingInput::Incomplete]
        )
        .outcome,
        CandidateOutcome::Incomplete
    );
    assert_eq!(
        analyze_candidates(
            &req,
            &registry(),
            &[present(&allow), BindingInput::Withdrawn]
        )
        .outcome,
        CandidateOutcome::PossibleAllow
    );
}

#[test]
fn tenant_owned_rule_sets_reject_personal_scope_and_object_id_predicates() {
    let allow = version(br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all"}]}"#);
    let personal_deny = version(br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","ownerScope":"self"}]}"#);
    let tenant_deny = version(br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","ownerScope":"all"}]}"#);
    let object_predicate = br#"{"rules":[{"ruleId":"x","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","objectId":"00112233-4455-6677-8899-aabbccddeeff"}]}"#;
    let mut req = request("invoice", "read", 10);
    req.target = CandidateTarget::TenantObject {
        tenant: Some(id(2)),
        relation: TenantRelation::Unknown,
    };
    assert_eq!(
        analyze_candidates(
            &req,
            &registry(),
            &[present(&allow), present(&personal_deny)]
        )
        .outcome,
        CandidateOutcome::PossibleAllow
    );
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&allow), present(&tenant_deny)]).outcome,
        CandidateOutcome::MatchingDeny
    );
    let input = canonical_rule_set_version_bytes(b"1", object_predicate, b"1");
    let hash = rule_set_version_digest(b"1", object_predicate, b"1");
    assert!(
        IntegrityCheckedRuleSetVersion::verify(b"1", object_predicate, b"1", &input, &hash)
            .is_err()
    );
}

#[test]
fn registered_resource_and_action_match_exactly_without_aliases() {
    let content = version(
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"write","effect":"ALLOW"}]}"#,
    );
    assert_eq!(
        analyze_candidates(
            &request("invoice", "write", 1),
            &registry(),
            &[present(&content)]
        )
        .outcome,
        CandidateOutcome::PossibleAllow
    );
    assert_eq!(
        analyze_candidates(
            &request("invoice", "update", 1),
            &registry(),
            &[present(&content)]
        )
        .outcome,
        CandidateOutcome::NoMatch
    );
    assert_eq!(
        analyze_candidates(&request("*", "write", 1), &registry(), &[present(&content)]).outcome,
        CandidateOutcome::Unregistered
    );
    let wildcard =
        version(br#"{"rules":[{"ruleId":"a","resource":"*","action":"write","effect":"ALLOW"}]}"#);
    assert_eq!(
        analyze_candidates(
            &request("invoice", "write", 1),
            &registry(),
            &[present(&wildcard)]
        )
        .outcome,
        CandidateOutcome::Incomplete
    );
}

#[test]
fn validated_registry_snapshot_drives_exact_candidate_matching() {
    use astral_types::unified_authorization::{RegistrationState, RegistryEntry};
    use std::num::NonZeroU64;

    let snapshot = RegistrySnapshot::new(
        NonZeroU64::MIN,
        [RegistryEntry {
            resource: "invoice".into(),
            actions: vec!["write".into()],
            state: RegistrationState::Active,
        }],
    )
    .unwrap();
    let content = version(
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"write","effect":"ALLOW"}]}"#,
    );
    assert_eq!(
        analyze_candidates(
            &request("invoice", "write", 1),
            &snapshot,
            &[present(&content)]
        )
        .outcome,
        CandidateOutcome::PossibleAllow
    );
    assert_eq!(
        analyze_candidates(
            &request("invoice", "update", 1),
            &snapshot,
            &[present(&content)]
        )
        .outcome,
        CandidateOutcome::Unregistered
    );
}

#[test]
fn invalid_registry_in_any_rule_prevents_using_that_version() {
    let content = version(br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"},{"ruleId":"b","resource":"unregistered","action":"read","effect":"DENY"}]}"#);
    let req = request("invoice", "read", 1);
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&content)]).outcome,
        CandidateOutcome::Incomplete
    );
    let unavailable = Registry {
        active: vec![],
        available: false,
    };
    assert_eq!(
        analyze_candidates(&req, &unavailable, &[present(&content)]).outcome,
        CandidateOutcome::Incomplete
    );
}

#[test]
fn object_scope_intersects_binding_and_rule_and_unknown_facts_stay_pending() {
    let content = version(br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"}]}"#);
    let binding = BindingInput::Present {
        version: &content,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfAndDescendants,
        binding_confirmation: BindingConfirmationState::Active,
        change_confirmation: RuleSetChangeConfirmationState::Active,
    };
    let mut req = request("invoice", "read", 1);
    req.target = CandidateTarget::Object {
        owner: Some(id(1)),
        tenant: Some(id(3)),
        relation: TenantRelation::Descendant,
    };
    let result = analyze_candidates(&req, &registry(), &[binding]);
    assert_eq!(result.outcome, CandidateOutcome::PossibleAllow);
    assert_eq!(result.owner_scope, Some(OwnerScope::SelfUser));

    req.target = CandidateTarget::Object {
        owner: Some(id(4)),
        tenant: Some(id(3)),
        relation: TenantRelation::Descendant,
    };
    assert_eq!(
        analyze_candidates(
            &req,
            &registry(),
            &[BindingInput::Present {
                version: &content,
                validity: None,
                owner_scope: OwnerScope::SelfUser,
                tenant_scope: TenantScope::SelfAndDescendants,
                binding_confirmation: BindingConfirmationState::Active,
                change_confirmation: RuleSetChangeConfirmationState::Active,
            }]
        )
        .outcome,
        CandidateOutcome::ScopeDenied
    );
    req.target = CandidateTarget::Object {
        owner: Some(id(1)),
        tenant: Some(id(3)),
        relation: TenantRelation::Unknown,
    };
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&content)]).outcome,
        CandidateOutcome::Incomplete
    );
    req.target = CandidateTarget::Object {
        owner: None,
        tenant: Some(id(2)),
        relation: TenantRelation::Unrelated,
    };
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&content)]).outcome,
        CandidateOutcome::Incomplete
    );
}

#[test]
fn explicitly_tenant_owned_objects_never_invent_a_personal_owner() {
    let allow_all = version(br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self+descendants"}]}"#);
    let allow_self = version(br#"{"rules":[{"ruleId":"s","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"self","tenantScope":"self+descendants"}]}"#);
    let deny_all = version(br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","ownerScope":"all","tenantScope":"self+descendants"}]}"#);
    let mut req = request("invoice", "read", 1);
    req.target = CandidateTarget::TenantObject {
        tenant: Some(id(2)),
        relation: TenantRelation::Unknown,
    };
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&allow_all)]).outcome,
        CandidateOutcome::PossibleAllow
    );
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&allow_self)]).outcome,
        CandidateOutcome::ScopeDenied
    );
    assert_eq!(
        analyze_candidates(
            &req,
            &registry(),
            &[present(&allow_all), present(&deny_all)]
        )
        .outcome,
        CandidateOutcome::MatchingDeny
    );
    req.target = CandidateTarget::TenantObject {
        tenant: None,
        relation: TenantRelation::Unknown,
    };
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&allow_all)]).outcome,
        CandidateOutcome::Incomplete
    );
    req.target = CandidateTarget::TenantObject {
        tenant: Some(id(3)),
        relation: TenantRelation::Unknown,
    };
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&allow_all)]).outcome,
        CandidateOutcome::Incomplete
    );
    req.target = CandidateTarget::TenantObject {
        tenant: Some(id(3)),
        relation: TenantRelation::Unrelated,
    };
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&allow_all)]).outcome,
        CandidateOutcome::ScopeDenied
    );
    req.target = CandidateTarget::Object {
        owner: None,
        tenant: Some(id(2)),
        relation: TenantRelation::Unknown,
    };
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&allow_all)]).outcome,
        CandidateOutcome::Incomplete
    );
}

#[test]
fn future_deny_activation_is_recorded_and_prevents_stale_allow_reuse() {
    let allow = version(
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"}]}"#,
    );
    let deny = version(br#"{"rules":[{"ruleId":"d","resource":"invoice","action":"read","effect":"DENY","validity":{"from":20,"until":30}}]}"#);
    let before = analyze_candidates(
        &request("invoice", "read", 19),
        &registry(),
        &[present(&allow), present(&deny)],
    );
    assert_eq!(before.outcome, CandidateOutcome::PossibleAllow);
    assert_eq!(before.next_transition, Some(20));
    assert_eq!(
        analyze_candidates(
            &request("invoice", "read", 20),
            &registry(),
            &[present(&allow), present(&deny)]
        )
        .outcome,
        CandidateOutcome::MatchingDeny
    );
    assert_eq!(
        analyze_candidates(
            &request("invoice", "read", 30),
            &registry(),
            &[present(&allow), present(&deny)]
        )
        .outcome,
        CandidateOutcome::PossibleAllow
    );
}

#[test]
fn malformed_binding_window_is_never_treated_as_no_match() {
    let content = version(
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"}]}"#,
    );
    let bad = BindingInput::Present {
        version: &content,
        validity: Some(ValidityWindow {
            from: Some(10),
            until: Some(10),
        }),
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        binding_confirmation: BindingConfirmationState::Active,
        change_confirmation: RuleSetChangeConfirmationState::Active,
    };
    assert_eq!(
        analyze_candidates(&request("invoice", "read", 1), &registry(), &[bad]).outcome,
        CandidateOutcome::Incomplete
    );
}

#[test]
fn missing_or_revoked_confirmation_never_becomes_a_possible_allow() {
    let content = version(
        br#"{"rules":[{"ruleId":"a","resource":"invoice","action":"read","effect":"ALLOW"}]}"#,
    );
    let req = request("invoice", "read", 1);
    let candidate = |binding_confirmation, change_confirmation| BindingInput::Present {
        version: &content,
        validity: None,
        owner_scope: OwnerScope::SelfUser,
        tenant_scope: TenantScope::SelfTenant,
        binding_confirmation,
        change_confirmation,
    };
    assert_eq!(
        analyze_candidates(
            &req,
            &registry(),
            &[candidate(
                BindingConfirmationState::Invalid,
                RuleSetChangeConfirmationState::Active,
            )],
        )
        .outcome,
        CandidateOutcome::Incomplete
    );
    assert_eq!(
        analyze_candidates(
            &req,
            &registry(),
            &[candidate(
                BindingConfirmationState::Active,
                RuleSetChangeConfirmationState::Missing,
            )],
        )
        .outcome,
        CandidateOutcome::Incomplete
    );
    assert_eq!(
        analyze_candidates(
            &req,
            &registry(),
            &[candidate(
                BindingConfirmationState::Withdrawn,
                RuleSetChangeConfirmationState::Active,
            )],
        )
        .outcome,
        CandidateOutcome::NoMatch
    );
}

#[test]
fn personal_security_needs_self_rule_and_exact_actor() {
    let self_rule=version(br#"{"rules":[{"ruleId":"a","resource":"personal_security","action":"enable","effect":"ALLOW","ownerScope":"self"}]}"#);
    let broad=version(br#"{"rules":[{"ruleId":"b","resource":"personal_security","action":"enable","effect":"ALLOW","ownerScope":"all"}]}"#);
    let deny=version(br#"{"rules":[{"ruleId":"d","resource":"personal_security","action":"enable","effect":"DENY","ownerScope":"all"}]}"#);
    let registry = Registry {
        active: vec![("personal_security", "enable")],
        available: true,
    };
    let target = |user, tenant| CandidateTarget::Object {
        owner: Some(id(user)),
        tenant: Some(id(tenant)),
        relation: TenantRelation::Descendant,
    };
    let check = |target, bindings: &[BindingInput<'_>]| {
        analyze_candidates(
            &CandidateRequest {
                target,
                ..request("personal_security", "enable", 10)
            },
            &registry,
            bindings,
        )
        .outcome
    };
    assert_eq!(
        check(target(1, 2), &[present(&self_rule)]),
        CandidateOutcome::PossibleAllow
    );
    assert_eq!(
        check(target(1, 2), &[present(&self_rule), present(&deny)]),
        CandidateOutcome::MatchingDeny
    );
    assert_eq!(
        check(target(1, 2), &[present(&broad)]),
        CandidateOutcome::ScopeDenied
    );
    for other in [target(3, 2), target(1, 3), CandidateTarget::TypeOnly] {
        assert_eq!(
            check(other, &[present(&self_rule), present(&broad)]),
            CandidateOutcome::ScopeDenied
        );
    }
}

#[test]
fn darkstar_requires_complete_attribution_even_when_owner_mismatches() {
    let restricted=version(br#"{"rules":[{"ruleId":"mine","resource":"invoice","action":"read","effect":"DENY","ownerScope":"self","tenantScope":"self+descendants"}]}"#);
    let local=version(br#"{"rules":[{"ruleId":"local","resource":"invoice","action":"read","effect":"ALLOW","ownerScope":"all","tenantScope":"self"}]}"#);
    let mut req = request("invoice", "read", 1);
    req.target = CandidateTarget::Object {
        owner: Some(id(4)),
        tenant: Some(id(3)),
        relation: TenantRelation::Unknown,
    };
    for bindings in [
        [present(&restricted), present(&local)],
        [present(&local), present(&restricted)],
    ] {
        let result = analyze_candidates(&req, &registry(), &bindings);
        assert_eq!(result.outcome, CandidateOutcome::Incomplete);
        assert_eq!(result.owner_scope, None);
    }
    req.target = CandidateTarget::Object {
        owner: Some(id(4)),
        tenant: Some(id(3)),
        relation: TenantRelation::Descendant,
    };
    assert_eq!(
        analyze_candidates(&req, &registry(), &[present(&restricted)]).outcome,
        CandidateOutcome::ScopeDenied
    );
}
