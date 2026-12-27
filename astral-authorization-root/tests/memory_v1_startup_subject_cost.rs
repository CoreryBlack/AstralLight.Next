//! memory—v1: Cost of deriving an unsigned startup subject from a local candidate.
//! No admission, signing, database access or journal I/O is measured.

#![cfg(feature = "test-support")]

use std::hint::black_box;
use std::time::Instant;

use astral_authorization_root::memory_v1_adoption::{
    startup::startup_registry_digest, ColdLoadFacts, MEMORY_V1_CANDIDATE_SCHEMA_VERSION,
};
use astral_authorization_root::memory_v1_db_rows::CandidateRows;
use astral_authorization_root::memory_v1_hamt::CandidateBudget;
use astral_authorization_root::memory_v1_registry::RegistryDeclaration;
use astral_authorization_root::memory_v1_root::install_isolated_test_root;
use astral_types::{memory_v1_journal::JournalAnchor, unified_authorization::AuthorizationId};

// memory—v1: Time subject derivation, checking the digest outside each sample.
#[test]
#[ignore = "release execution cost of the startup subject, not a service startup benchmark"]
fn startup_subject_cost() {
    const SAMPLES: usize = 200;
    for resources in [8, 128, 512] {
        let rows = CandidateRows::default();
        let facts = ColdLoadFacts {
            schema_contract_version: MEMORY_V1_CANDIDATE_SCHEMA_VERSION,
            schema_fingerprint: [1; 32],
            snapshot_counts: rows.table_counts(),
            scanned_counts: rows.table_counts(),
            captured_at_unix_seconds: 1,
        };
        let owner = install_isolated_test_root(
            rows,
            Vec::new(),
            CandidateBudget {
                max_table_rows: 100,
                max_bindings_per_read: 10,
            },
        )
        .unwrap();
        let declarations: Vec<_> = (0..resources)
            .rev()
            .map(|i| RegistryDeclaration {
                resource: format!("resource-{i}"),
                actions: (0..8).rev().map(|j| format!("action-{j}")).collect(),
            })
            .collect();
        let expected = startup_registry_digest(&declarations);
        owner.install_registry(&declarations).unwrap();
        let install = AuthorizationId::from_bytes([2; 16]);
        let epoch = AuthorizationId::from_bytes([3; 16]);
        let tail = JournalAnchor::new(AuthorizationId::from_bytes([4; 16]), 0, 0, [5; 32]).unwrap();
        let subject = || {
            owner
                .startup_subject(&facts, install, [6; 32], epoch, tail)
                .unwrap()
        };
        for _ in 0..20 {
            assert_eq!(black_box(subject()).registry_digest, expected);
        }
        let mut times = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let start = Instant::now();
            let result = black_box(subject());
            times.push(start.elapsed().as_nanos());
            assert_eq!(result.registry_digest, expected);
        }
        times.sort_unstable();
        let percentile = |p: usize| times[(SAMPLES * p).div_ceil(100) - 1];
        println!(
            "resources={resources} actions_per_resource=8 samples={SAMPLES} p50_ns={} p95_ns={} p99_ns={}",
            percentile(50), percentile(95), percentile(99)
        );
    }
}
