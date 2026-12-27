use super::*;
use crate::unified_request_fence::{LocalFenceScope, MemoryCheckpoint, MemoryStamp};

struct ReplicaRepository {
    inner: Repository,
    issuer: Option<LocalReplicaIssuer>,
    fence: Arc<LocalRequestFence>,
    root: MemoryCheckpoint,
    session: MemoryStamp,
    change_after_registration: bool,
    change_during_audit: bool,
}

impl ReplicaRepository {
    fn new(change_after_registration: bool) -> Self {
        let fence = Arc::new(LocalRequestFence::new_generation_bound(64, 64).unwrap());
        let recovery = fence.recovery_checkpoint().unwrap();
        fence
            .install_recovery_window(&recovery, Instant::now(), Duration::from_secs(2))
            .unwrap();
        fence.record_externally_reconciled(&recovery).unwrap();
        let root = fence.memory_checkpoint().unwrap();
        let session_scopes: Vec<_> = read_scopes(&request(), &evidence(&["ALLOW"]))
            .into_iter()
            .filter(|scope| {
                matches!(
                    scope,
                    LocalFenceScope::Session { .. }
                        | LocalFenceScope::SessionFamily { .. }
                        | LocalFenceScope::PrincipalSessions { .. }
                )
            })
            .collect();
        let session = fence
            .seal_memory(fence.memory_checkpoint().unwrap(), &session_scopes)
            .unwrap();
        Self {
            inner: Repository::new(vec![evidence(&["ALLOW"])]),
            issuer: None,
            fence,
            root,
            session,
            change_after_registration,
            change_during_audit: false,
        }
    }

    fn paired_engine(&mut self) -> PolicyEngine {
        let (engine, issuer) = PolicyEngine::new_with_local_replica_authority(
            signing_key().verifying_key().to_bytes(),
        )
        .unwrap();
        self.issuer = Some(issuer);
        self.inner.mint_fixture_proof = false;
        engine.with_unified_local_fence(self.fence.clone())
    }

    fn deny(change_during_audit: bool) -> Self {
        let mut repository = Self::new(false);
        repository.inner = Repository::new(vec![evidence(&["DENY"])]);
        repository.change_during_audit = change_during_audit;
        repository
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for ReplicaRepository {
    async fn capture_local(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<Option<LocalReplicaEvidence>, UnifiedPolicyRepositoryError> {
        let Some(issuer) = &self.issuer else {
            return Ok(None);
        };
        let evidence = self.capture(request, nonce).await?;
        issuer.bind(request, nonce, evidence).map(Some)
    }

    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let evidence = self.inner.capture(request, nonce).await?;
        let evidence =
            evidence.with_replica_registration(request, &self.fence, &self.root, &self.session)?;
        if self.change_after_registration {
            self.fence
                .begin(
                    id(91),
                    [42; 32],
                    &[LocalFenceScope::GlobalRuleSet { rule_set: id(10) }],
                )
                .map_err(|_| UnifiedPolicyRepositoryError)?;
        }
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        if self.change_during_audit {
            self.fence
                .begin(
                    id(91),
                    [42; 32],
                    &[LocalFenceScope::GlobalRuleSet { rule_set: id(10) }],
                )
                .map_err(|_| UnifiedPolicyRepositoryError)?;
        }
        self.inner.persist_deny(intent).await
    }
}

#[tokio::test]
async fn registered_replica_uses_one_capture_and_holds_the_drain() {
    let mut repository = ReplicaRepository::new(false);
    let engine = repository.paired_engine();
    let UnifiedPolicyDecision::Allow { validity, .. } =
        engine.evaluate(&request(), &repository).await
    else {
        panic!("expected allow");
    };
    assert_eq!(repository.inner.reads_requested.lock().unwrap().len(), 1);
    repository
        .fence
        .begin(
            id(91),
            [42; 32],
            &[LocalFenceScope::GlobalRuleSet { rule_set: id(10) }],
        )
        .unwrap();
    assert!(validity.remaining().is_none());
    assert_eq!(
        repository.fence.operation_drained(id(91), [42; 32]),
        Ok(true)
    );
    drop(validity);
    assert_eq!(
        repository.fence.operation_drained(id(91), [42; 32]),
        Ok(true)
    );
}

#[tokio::test]
async fn change_after_registration_cannot_produce_allow() {
    let mut repository = ReplicaRepository::new(true);
    let engine = repository.paired_engine();
    assert!(matches!(
        engine.evaluate(&request(), &repository).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    assert_eq!(repository.inner.reads_requested.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn stale_installation_checkpoint_cannot_register() {
    let mut repository = ReplicaRepository::new(false);
    repository
        .fence
        .begin(
            id(91),
            [42; 32],
            &[LocalFenceScope::GlobalRuleSet { rule_set: id(10) }],
        )
        .unwrap();
    repository
        .fence
        .finish_after_external_reconciliation(id(91), [42; 32])
        .unwrap();
    let engine = repository.paired_engine();
    assert!(matches!(
        engine.evaluate(&request(), &repository).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
}

#[tokio::test]
async fn registered_replica_requires_the_same_engine_fence() {
    for foreign in [false, true] {
        let mut repository = ReplicaRepository::new(false);
        let paired = repository.paired_engine();
        let engine = if foreign {
            paired.with_unified_local_fence(ReplicaRepository::new(false).fence)
        } else {
            PolicyEngine::new_with_local_replica_authority(signing_key().verifying_key().to_bytes())
                .unwrap()
                .0
        };
        assert!(matches!(
            engine.evaluate(&request(), &repository).await,
            UnifiedPolicyDecision::Pending { .. }
        ));
    }
}

struct ReplayedLocalEvidence {
    evidence: std::sync::Mutex<Option<LocalReplicaEvidence>>,
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for ReplayedLocalEvidence {
    async fn capture_local(
        &self,
        _: &UnifiedPolicyRequest,
        _: UnifiedCaptureNonce,
    ) -> Result<Option<LocalReplicaEvidence>, UnifiedPolicyRepositoryError> {
        Ok(self.evidence.lock().unwrap().take())
    }

    async fn capture(
        &self,
        _: &UnifiedPolicyRequest,
        _: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        Err(UnifiedPolicyRepositoryError)
    }

    async fn persist_deny(
        &self,
        _: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        Err(UnifiedPolicyRepositoryError)
    }
}

#[tokio::test]
async fn a_local_observation_cannot_be_replayed_for_another_request() {
    let mut repository = ReplicaRepository::new(false);
    let engine = repository.paired_engine();
    let evidence = repository
        .capture_local(
            &request(),
            UnifiedCaptureNonce::from_bytes([8; 16]).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let replay = ReplayedLocalEvidence {
        evidence: std::sync::Mutex::new(Some(evidence)),
    };
    assert!(matches!(
        engine.evaluate(&request(), &replay).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
}

#[tokio::test]
async fn failed_page_admission_releases_the_actor_delivery_registration() {
    let mut repository = ReplicaRepository::new(false);
    let engine = repository.paired_engine();
    let UnifiedPolicyDecision::Allow { mut validity, .. } =
        engine.evaluate(&request(), &repository).await
    else {
        panic!("expected allow")
    };
    assert!(!validity.can_finish_response());
    validity
        .protect_page(
            &repository.fence.memory_checkpoint().unwrap(),
            id(4),
            &[id(99)],
        )
        .unwrap();
    repository
        .fence
        .begin(
            id(92),
            [43; 32],
            &[LocalFenceScope::GlobalRuleSet { rule_set: id(99) }],
        )
        .unwrap();
    assert!(validity.acquire_delivery_permit().is_none());
    repository
        .fence
        .begin(
            id(91),
            [42; 32],
            &[LocalFenceScope::GlobalRuleSet { rule_set: id(10) }],
        )
        .unwrap();
    assert_eq!(
        repository.fence.operation_drained(id(91), [42; 32]),
        Ok(true)
    );
}

#[tokio::test]
async fn local_read_keeps_the_original_time_boundary() {
    use astral_types::unified_authorization::ValidityWindow;
    let mut repository = ReplicaRepository::new(false);
    let mut sample = evidence(&["ALLOW"]);
    sample.user_card.validity = Some(ValidityWindow {
        from: None,
        until: Some(101),
    });
    repository.inner = Repository::new(vec![sample]);
    let engine = repository.paired_engine();
    assert!(matches!(
        engine.evaluate(&request(), &repository).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Changed,
            ..
        }
    ));
}

#[tokio::test]
async fn delivery_permit_is_ordered_with_revocation() {
    for revoke_first in [false, true] {
        let mut repository = ReplicaRepository::new(false);
        let engine = repository.paired_engine();
        let UnifiedPolicyDecision::Allow { validity, .. } =
            engine.evaluate(&request(), &repository).await
        else {
            panic!("expected allow");
        };
        let permit = if revoke_first {
            repository
                .fence
                .begin(
                    id(91),
                    [42; 32],
                    &[LocalFenceScope::GlobalRuleSet { rule_set: id(10) }],
                )
                .unwrap();
            assert!(validity.acquire_delivery_permit().is_none());
            None
        } else {
            let permit = validity.acquire_delivery_permit().unwrap();
            repository
                .fence
                .begin(
                    id(91),
                    [42; 32],
                    &[LocalFenceScope::GlobalRuleSet { rule_set: id(10) }],
                )
                .unwrap();
            assert!(!permit.can_finish_response());
            assert_eq!(
                repository.fence.operation_drained(id(91), [42; 32]),
                Ok(false)
            );
            Some(permit)
        };
        drop(permit);
        assert_eq!(
            repository.fence.operation_drained(id(91), [42; 32]),
            Ok(true)
        );
    }
}

#[tokio::test]
async fn registered_denial_keeps_audit_and_rechecks_after_persistence() {
    for change in [false, true] {
        let mut repository = ReplicaRepository::deny(change);
        let engine = repository.paired_engine();
        let decision = engine.evaluate(&request(), &repository).await;
        if change {
            assert!(matches!(
                decision,
                UnifiedPolicyDecision::WithheldDeny { .. }
            ));
        } else {
            assert!(matches!(decision, UnifiedPolicyDecision::Deny { .. }));
        }
        assert_eq!(repository.inner.reads_requested.lock().unwrap().len(), 1);
        assert_eq!(repository.inner.audit_calls.load(Ordering::SeqCst), 1);
    }
}

// Diagnostic only. The fixture signs real challenges but does not measure
// Gateway, HTTP, database, broker or distributed coordination latency.
#[tokio::test]
#[ignore = "release-only fixture timing; requires ASTRAL_REQUEST_BENCH_CSV"]
async fn release_registered_read_timing() {
    use std::io::Write;
    assert!(!std::hint::black_box(cfg!(debug_assertions)));
    let mut output = std::fs::File::create_new(
        std::env::var_os("ASTRAL_REQUEST_BENCH_CSV").expect("output path"),
    )
    .unwrap();
    writeln!(output, "path,sample,elapsed_ns,captures").unwrap();
    for registered in [false, true] {
        let mut elapsed = Vec::with_capacity(1024);
        for sample in 0..1152 {
            let mut replica = ReplicaRepository::new(false);
            let facts = evidence(&["ALLOW"]);
            let legacy = Repository::new(vec![facts.clone(), facts]);
            let engine = replica.paired_engine();
            let request = request();
            let start = Instant::now();
            let decision = with_unified_request_scope(async {
                if registered {
                    engine.evaluate(&request, &replica).await
                } else {
                    engine.evaluate(&request, &legacy).await
                }
            })
            .await;
            assert!(matches!(decision, UnifiedPolicyDecision::Allow { .. }));
            drop(decision);
            let ns = start.elapsed().as_nanos();
            let captures = if registered {
                replica.inner.reads_requested.lock().unwrap().len()
            } else {
                legacy.reads_requested.lock().unwrap().len()
            };
            assert_eq!(captures, if registered { 1 } else { 2 });
            if sample >= 128 {
                elapsed.push(ns);
                writeln!(
                    output,
                    "{},{},{ns},{captures}",
                    if registered {
                        "registered"
                    } else {
                        "double_capture"
                    },
                    sample - 128
                )
                .unwrap();
            }
        }
        elapsed.sort_unstable();
        eprintln!(
            "registered={registered} n={} p50={} p95={} p99={} max={} ns",
            elapsed.len(),
            elapsed[511],
            elapsed[972],
            elapsed[1013],
            elapsed[1023]
        );
    }
    output.sync_all().unwrap();
}

#[tokio::test]
async fn request_cannot_switch_replica_issuer_or_change_to_signed_evidence() {
    for use_signed in [false, true] {
        with_unified_request_scope(async {
            let mut first = ReplicaRepository::new(false);
            let local = first.paired_engine();
            let UnifiedPolicyDecision::Allow { validity, .. } =
                local.evaluate(&request(), &first).await
            else {
                panic!("expected replica allow");
            };
            assert!(validity.remaining().is_some());
            let next = if use_signed {
                let signed = Repository::new(vec![evidence(&["ALLOW"]); 2]);
                engine().evaluate(&request(), &signed).await
            } else {
                let mut second = ReplicaRepository::new(false);
                second.paired_engine().evaluate(&request(), &second).await
            };
            assert!(matches!(
                next,
                UnifiedPolicyDecision::Pending {
                    reason: UnifiedPendingReason::Changed,
                    ..
                }
            ));
            assert!(validity.remaining().is_none());
        })
        .await;
    }
}
