//! memory—v1: Fixed card, binding and rule; only the number of sibling tenants varies.

use super::{fixture_with_tenant_scope, id};
use astral_authorization_root::memory_v1_db_rows::TenantRow;
use astral_authorization_root::memory_v1_hamt::CandidateBudget;
use astral_authorization_root::memory_v1_registry::RegistryDeclaration;
use astral_authorization_root::memory_v1_request::RequestRootScope;
use astral_authorization_root::memory_v1_root::install_isolated_test_root;
use astral_authorization_root::memory_v1_rules::TenantScope;
use astral_authorization_root::memory_v1_session_authority::MemoryV1SessionAuthority;
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::memory_v1_formal::{
    MemoryV1Decision, MemoryV1DenySource, MemoryV1PendingSource, MemoryV1Request,
};
use policy_engine::PolicyEngine;
use std::time::Instant;

// memory—v1: Each sample includes scope creation, session binding and full evaluation.
fn exercise(width: u32, samples: usize) {
    let (mut rows, selections) = fixture_with_tenant_scope(1, TenantScope::SelfAndDescendants);
    let parent = id(3);
    let foreign = id(70);
    let leaf = id(71);
    rows.tenants.extend((1..=width).map(|n| TenantRow {
        tenant_id: u128::from(n).to_be_bytes(),
        parent_tenant_id: Some(parent),
    }));
    rows.tenants.extend([
        TenantRow {
            tenant_id: foreign,
            parent_tenant_id: None,
        },
        TenantRow {
            tenant_id: leaf,
            parent_tenant_id: Some(1_u128.to_be_bytes()),
        },
    ]);
    let owner = install_isolated_test_root(
        rows,
        selections,
        CandidateBudget {
            max_table_rows: width as usize + 32,
            max_bindings_per_read: 1,
        },
    )
    .unwrap();
    owner
        .install_registry(&[RegistryDeclaration {
            resource: "document".into(),
            actions: vec!["read".into()],
        }])
        .unwrap();
    owner.adopt_serving_for_isolated_tests().unwrap();
    let authority = MemoryV1SessionAuthority::with_clock_for_test(|| Some((1_000_000_000_000, 0)));
    authority.bind_to_root(&owner).unwrap();
    let token = authority
        .identity_session_adapter()
        .issue_unchecked_for_test(
            CandidateIdentity {
                user_id: AuthorizationId::from_bytes(id(1)),
                identity_card_id: AuthorizationId::from_bytes(id(2)),
                user_card_id: AuthorizationId::from_bytes(id(4)),
                tenant_id: AuthorizationId::from_bytes(parent),
            },
            990,
            300,
        )
        .unwrap();
    let verifier = authority.verifier();
    let engine = PolicyEngine::new();
    let handle = owner.handle();
    use MemoryV1Decision::{Allow, Deny, Pending};
    for (case, tenant, expected) in [
        ("same", Some(parent.as_slice()), Allow),
        ("grandchild", Some(leaf.as_slice()), Allow),
        ("unrelated", Some(foreign.as_slice()), Deny),
        ("absent-id", Some(id(72).as_slice()), Deny),
        ("malformed-id", Some(&[42][..]), Deny),
        ("no-attribution", None, Pending),
    ] {
        let request = MemoryV1Request {
            resource: "document",
            action: "read",
            target: Some(b"object"),
            target_owner: Some(&id(1)),
            target_tenant: tenant,
            operation_id: b"tree-read",
            operation_fingerprint: b"tree-read-fingerprint",
        };
        let mut times = Vec::with_capacity(samples);
        for n in 0..samples + 10 {
            let start = Instant::now();
            let scope = RequestRootScope::new(handle.clone(), Default::default());
            let root = scope.extension();
            let session = verifier
                .verify_and_bind(token.credential(), 1000, &root)
                .unwrap();
            let result = engine.evaluate_memory_v1(&root, &session, &request);
            let ns = start.elapsed().as_nanos();
            assert_eq!(
                result.decision, expected,
                "{case}: {:?} / {:?}",
                result.deny_source, result.pending_source
            );
            assert_eq!(result.admission.is_some(), expected == Allow);
            assert_eq!(
                result.deny_source,
                (expected == Deny).then_some(MemoryV1DenySource::ScopeDenied)
            );
            assert_eq!(
                result.pending_source,
                (expected == Pending).then_some(MemoryV1PendingSource::ContextInvalid)
            );
            if n >= 10 {
                times.push(ns);
            }
        }
        times.sort_unstable();
        let p = |percent: usize| times[(samples * percent).div_ceil(100) - 1];
        println!("tree_width={width} target={case} decision={expected:?} n={samples} p50_ns={} p95_ns={} p99_ns={}", p(50), p(95), p(99));
    }
}

#[test]
fn object_scope_across_tenant_branches() {
    exercise(4, 1);
}

#[test]
#[ignore = "memory-v1 release tree-width measurement"]
fn object_scope_tree_width_cost() {
    for width in [8, 128, 2048] {
        exercise(width, 256);
    }
}
