//! AAIF #22. These are synthetic case-specific mandates, not production roles.
//! Use the same confirmed bindings, sessions and request check as other scope tests.
//! Installation in this parent is safe: the other tests install only in children.
use super::{add_binding, id, version};
use astral_authorization_root::{
    memory_v1_db_rows::{
        CandidateRows, CurrentSelection, IdentityCardRow, RuleSetChangeConfirmationRow, RuleSetRow,
        RuleSetStatus, TenantRow, UserCardRow, UserCardStatus, UserRow,
    },
    memory_v1_hamt::CandidateBudget,
    memory_v1_registry::RegistryDeclaration,
    memory_v1_request::RequestRootScope,
    memory_v1_root::{install_process_root, ManagementMutationV2, MutationPrecondition, RootOwner},
    memory_v1_rules::{OwnerScope, TenantScope},
    memory_v1_session_authority::MemoryV1SessionAuthority,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::{
    memory_v1_formal::{MemoryV1Decision, MemoryV1Request},
    PolicyEngine,
};
use serde_json::json;

const CASES: [(&str, &str, &str); 12] = [
    ("1", "order-revocation", "notify-holders"),
    ("2", "freeze-purchase", "check-receiver"),
    ("3", "suspend-reliance", "refresh-status"),
    ("3a", "quarantine-restore", "compare-witness"),
    ("3b", "maintain-hold", "reconcile-attempt"),
    ("4", "approve-exception", "escalate"),
    ("5", "approve-subdelegation", "review-hop"),
    ("5a", "allocate-share", "check-allocations"),
    ("5b", "authorize-reservation", "reconcile-budget"),
    ("6", "withdraw-grant", "check-expiry"),
    ("7", "authorize-disclosure", "minimize-report"),
    ("8", "hear-contest", "record-remedy"),
];
// Numbered fixture principals. A separate board may authorize a distinct
// intervention. It may not replay prior work or act as an appeal reviewer.
const HANDOFFS: [(&str, &str, u8); 6] = [
    ("5", "approve-root-mandate", 6),
    ("1", "acknowledge-notice", 2),
    ("3b", "assess-duplicate-risk", 3),
    ("3b", "authorize-distinct-intervention", 6),
    ("4", "set-exception-policy", 6),
    ("8", "authorize-reissue", 6),
];
fn actions(decide: &'static str, act: &'static str) -> [&'static str; 5] {
    [
        decide,
        act,
        "verify-correction",
        "accept-residual",
        "close-incident",
    ]
}

fn setup(now: i64) -> RootOwner {
    let mut rows = CandidateRows::default();
    for n in [10, 11] {
        rows.tenants.push(TenantRow {
            tenant_id: id(n),
            parent_tenant_id: None,
        });
    }
    let mut selections = vec![];
    // The sixth principal has a valid session and a lapsed decision mandate.
    for n in 0..7u8 {
        let set = 40 + n;
        rows.users.push(UserRow { user_id: id(1 + n) });
        rows.identity_cards.push(IdentityCardRow {
            identity_card_id: id(20 + n),
            user_id: id(1 + n),
        });
        rows.user_cards.push(UserCardRow {
            user_card_id: id(30 + n),
            user_id: id(1 + n),
            tenant_id: id(10),
            status: UserCardStatus::Active,
        });
        let mut rules = Vec::new();
        let mut add_rule = |case: &str, action: &str| {
            rules.push(json!({
                "ruleId": format!("rule-{case}-{action}"),
                "resource": format!("review-{case}"),
                "action": action, "effect": "ALLOW", "ownerScope":"all"
            }));
        };
        if n < 6 {
            for (case, decide, act) in CASES {
                add_rule(case, actions(decide, act)[usize::from(n % 5)]);
            }
        }
        for (case, action, principal) in HANDOFFS {
            if n == principal {
                add_rule(case, action);
            }
        }
        let payload = serde_json::to_vec(&json!({"rules":rules})).unwrap();
        rows.rule_sets.push(RuleSetRow {
            status: RuleSetStatus::Active,
            rule_set_id: id(set),
            owner_tenant_id: id(10),
            current_version_bytes: vec![1],
        });
        rows.rule_set_versions.push(version(set, &payload));
        rows.rule_set_change_confirmations
            .push(RuleSetChangeConfirmationRow {
                confirmation_id: id(set + 100),
                rule_set_id: id(set),
                version_bytes: vec![1],
                confirmer_user_id: id(1),
                affected_scope_bytes: vec![1],
                operation_id: vec![set],
                confirmed_at_bytes: vec![1],
                revoked_at: None,
                revoked_by: None,
            });
        selections.push(CurrentSelection {
            rule_set_id: id(set),
            version_bytes: vec![1],
        });
        add_binding(
            &mut rows,
            60 + n,
            30 + n,
            set,
            OwnerScope::AllUsers,
            TenantScope::SelfTenant,
        );
        if n == 5 {
            rows.bindings.last_mut().unwrap().valid_until = Some(now - 120);
        }
    }
    // The executor also holds properly confirmed cards for each of the
    // other functions. Action allow alone cannot prove independence.
    for n in 7..10 {
        rows.user_cards.push(UserCardRow {
            user_card_id: id(30 + n),
            user_id: id(2),
            tenant_id: id(10),
            status: UserCardStatus::Active,
        });
        add_binding(
            &mut rows,
            60 + n,
            30 + n,
            35 + n,
            OwnerScope::AllUsers,
            TenantScope::SelfTenant,
        );
    }
    let owner = install_process_root(
        rows,
        selections,
        CandidateBudget {
            max_table_rows: 128,
            max_bindings_per_read: 16,
        },
    )
    .unwrap();
    let registry: Vec<_> = CASES
        .iter()
        .map(|&(case, decide, act)| RegistryDeclaration {
            resource: format!("review-{case}"),
            actions: actions(decide, act)
                .into_iter()
                .chain(
                    HANDOFFS
                        .into_iter()
                        .filter_map(|(resource, name, _)| (resource == case).then_some(name)),
                )
                .chain(["resume-work", "replay-original"])
                .map(str::to_owned)
                .collect(),
        })
        .collect();
    owner.install_registry(&registry).unwrap();
    owner.adopt_serving_for_isolated_tests().unwrap();
    owner
}

#[test]
fn independent_mandates_do_not_confer_replay_or_cross_tenant_rights() {
    // The comparison holds policy time constant while removing evidence.
    const NOW: i64 = 1_800_000_000;
    let now = NOW;
    let owner = setup(now);
    let authority = MemoryV1SessionAuthority::with_clock_for_test(|| {
        Some((i128::from(NOW) * 1_000_000_000, 0))
    });
    authority.bind_to_root(&owner).unwrap();
    let engine = PolicyEngine::new();
    let credentials: Vec<_> = (0..10u8)
        .map(|n| {
            let person = if n >= 7 { 1 } else { n };
            authority
                .identity_session_adapter()
                .issue_unchecked_for_test(
                    CandidateIdentity {
                        user_id: AuthorizationId::from_bytes(id(1 + person)),
                        identity_card_id: AuthorizationId::from_bytes(id(20 + person)),
                        user_card_id: AuthorizationId::from_bytes(id(30 + n)),
                        tenant_id: AuthorizationId::from_bytes(id(10)),
                    },
                    now - 60,
                    3600,
                )
                .unwrap()
        })
        .collect();
    let check = |actor: usize, case: &str, action: &str, tenant: u8, allow: bool| {
        let scope = RequestRootScope::new(owner.handle(), Default::default());
        let root = scope.extension();
        let sess = authority
            .verifier()
            .verify_and_bind(credentials[actor].credential(), now, &root)
            .unwrap();
        let op = format!("review-{actor}-{case}-{action}-{tenant}");
        let out = engine.evaluate_memory_v1(
            &root,
            &sess,
            &MemoryV1Request {
                resource: &format!("review-{case}"),
                action,
                target: Some(case.as_bytes()),
                target_tenant: Some(&id(tenant)),
                target_owner: Some(&id(2)),
                operation_id: op.as_bytes(),
                operation_fingerprint: op.as_bytes(),
            },
        );
        let expected = if allow {
            MemoryV1Decision::Allow
        } else {
            MemoryV1Decision::Deny
        };
        assert_eq!(out.decision, expected, "{op}: {out:?}");
        assert_eq!(out.admission.is_some(), allow);
        if let Some(a) = out.admission {
            assert_eq!(
                a.identity().user_card_id,
                AuthorizationId::from_bytes(id(30 + actor as u8))
            );
            assert_eq!(a.action(), action);
            return Some(a.identity().to_owned());
        }
        None
    };
    let executor = check(1, "3b", "reconcile-attempt", 10, true).unwrap();
    let mut participants = vec![executor];
    for (i, action) in ["verify-correction", "accept-residual", "close-incident"]
        .into_iter()
        .enumerate()
    {
        let other_card = check(7 + i, "3b", action, 10, true).unwrap();
        assert_ne!(executor.user_card_id, other_card.user_card_id);
        assert!(!executor.independent_in_same_tenant(&other_card));
        check(7 + i, "3b", "replay-original", 10, false);
        check(7 + i, "3b", action, 11, false);
        let distinct = check(2 + i, "3b", action, 10, true).unwrap();
        assert!(participants
            .iter()
            .all(|p| p.independent_in_same_tenant(&distinct)));
        participants.push(distinct);
        println!("ISSUE22_SEPARATION action={action} same_user=blocked distinct=accepted cross_tenant=denied replay=denied");
    }
    for (case, decide, act) in CASES {
        let permitted = actions(decide, act);
        for actor in 0..7 {
            for (delegate, action) in permitted.iter().enumerate() {
                check(actor, case, action, 10, actor == delegate);
                check(actor, case, action, 11, false);
            }
            for a in ["resume-work", "replay-original"] {
                check(actor, case, a, 10, false);
            }
        }
        println!(
            "ISSUE22_MANDATE {}",
            json!({"case":case,"actions":permitted,"cards":[30,31,32,33,34],"expired_card":35,"allow":5,"deny":79,"board_card":36,"tenant":10,"other_tenant":11})
        );
    }
    for (case, action, holder) in HANDOFFS {
        for actor in 0..7 {
            check(actor, case, action, 10, actor == usize::from(holder));
            check(actor, case, action, 11, false);
        }
        println!(
            "ISSUE22_HANDOFF {}",
            json!({"case":case,"action":action,"card":30+holder,"allow":1,"deny":13})
        );
    }
    // Remove the only current decision mandate. No escalation, risk acceptance
    // or closure card inherits this permission, even with a still-valid login.
    let version = owner.handle().metadata().unwrap().version;
    owner
        .execute_mutation_with_precondition_for_isolated_tests(
            &ManagementMutationV2::ConfirmationRevoke {
                confirmation_id: id(140),
                revoked_at: now,
                revoked_by: id(1),
            },
            &MutationPrecondition {
                evaluated_root_version: version,
            },
        )
        .unwrap();
    for actor in 0..7 {
        check(actor, "4", "approve-exception", 10, false);
        check(actor, "8", "hear-contest", 10, false);
    }
    check(1, "4", "escalate", 10, true);
    check(2, "8", "verify-correction", 10, true);
    // A separate mandate cannot substitute for an absent approver. Even
    // its legitimate holder loses the handoff after that mandate is withdrawn.
    let version = owner.handle().metadata().unwrap().version;
    owner
        .execute_mutation_with_precondition_for_isolated_tests(
            &ManagementMutationV2::ConfirmationRevoke {
                confirmation_id: id(146),
                revoked_at: now,
                revoked_by: id(1),
            },
            &MutationPrecondition {
                evaluated_root_version: version,
            },
        )
        .unwrap();
    for (case, action, holder) in HANDOFFS {
        check(usize::from(holder), case, action, 10, holder != 6);
    }
    println!("ISSUE22_BOARD_WITHDRAWN independent=2 board=0");
    println!("ISSUE22_WITHDRAWN approval=0 contest=0 escalation=1 verification=1");
}
