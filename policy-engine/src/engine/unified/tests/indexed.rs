use super::*;
use RuleVersionRead::{Full, Metadata};

async fn warm(index: &Arc<UnifiedRuleIndex>) {
    let sample = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![sample.clone(), sample]);
    assert!(matches!(
        engine()
            .with_unified_rule_index(index.clone())
            .evaluate(&request(), &repo)
            .await,
        UnifiedPolicyDecision::Allow { .. }
    ));
    assert_eq!(*repo.per_set.lock().unwrap(), [vec![Full], vec![Metadata]]);
}

#[tokio::test]
async fn shared_index_reuses_rules_but_recomputes_each_read_and_mutation() {
    let index = Arc::default();
    warm(&index).await;
    let engine = engine().with_unified_rule_index(index);
    let facts = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![facts; 5]);
    let before = MATCH_CALLS.get();
    let mut request = request();
    assert!(matches!(
        engine.evaluate(&request, &repo).await,
        UnifiedPolicyDecision::Allow { .. }
    ));
    request.kind = UnifiedRequestKind::Mutation;
    let probe = UnifiedMutationProbe::new(&request).unwrap();
    let UnifiedMutationProbeDecision::Candidate(candidate) = engine.evaluate(&probe, &repo).await
    else {
        panic!("expected mutation candidate")
    };
    let recheck = UnifiedMutationRecheck::new(&request, &candidate).unwrap();
    assert_eq!(
        engine.evaluate(&recheck, &repo).await,
        UnifiedMutationRecheckDecision::Unchanged
    );
    assert_eq!(MATCH_CALLS.get() - before, 2);
    assert_eq!(*repo.per_set.lock().unwrap(), vec![vec![Metadata]; 5]);
}

#[tokio::test]
async fn mixed_snapshot_fetches_only_missing_set_and_new_deny_wins() {
    let index = Arc::default();
    warm(&index).await;
    let engine = engine().with_unified_rule_index(index);
    let facts = evidence(&["ALLOW", "DENY"]);
    let repo = Repository::new(vec![facts; 6]);
    for _ in 0..2 {
        assert!(matches!(
            engine.evaluate(&request(), &repo).await,
            UnifiedPolicyDecision::Deny {
                reason: UnifiedDenyReason::MatchingDeny,
                ..
            }
        ));
    }
    let mut modes = vec![vec![Metadata, Metadata]; 6];
    modes[0][1] = Full;
    assert_eq!(*repo.per_set.lock().unwrap(), modes);
    assert_eq!(repo.audit_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn changed_headers_or_publication_cannot_reuse_warm_allow() {
    let index = Arc::default();
    warm(&index).await;
    let engine = engine().with_unified_rule_index(index);
    let mut changed = evidence(&["ALLOW"]);
    changed.publication_heads[1].commitment_hash[0] ^= 1;
    let mut time = metadata_only(evidence(&["ALLOW"]));
    let UnifiedLoadedRow::Loaded(binding) = &mut time.bindings[0] else {
        unreachable!()
    };
    binding.metadata.as_mut().unwrap().timestamp.push(1);
    for sample in [time, changed, evidence(&["DENY"])] {
        let repo = Repository::new(vec![sample]);
        assert!(matches!(
            engine.evaluate(&request(), &repo).await,
            UnifiedPolicyDecision::Pending {
                reason: UnifiedPendingReason::Changed,
                ..
            }
        ));
        assert_eq!(*repo.per_set.lock().unwrap(), [vec![Metadata]]);
    }
}

#[tokio::test]
async fn warm_rules_require_new_authority_signature_and_current_session() {
    let index = Arc::default();
    warm(&index).await;
    let plan = UnifiedRuleReadPlan {
        mode: Full,
        index: Some(index.clone()),
    };
    assert_eq!(plan.for_set(id(4), id(10), 1, b"v1"), Metadata);
    assert_eq!(plan.for_set(id(9), id(10), 1, b"v1"), Full);
    assert_eq!(plan.for_set(id(4), id(10), 2, b"v1"), Full);
    assert_eq!(plan.for_set(id(4), id(10), 1, b"v2"), Full);
    let engine = engine().with_unified_rule_index(index);
    let mut unsigned = Repository::new(vec![evidence(&["ALLOW"])]);
    unsigned.mint_fixture_proof = false;
    let mut expired = evidence(&["ALLOW"]);
    expired.observed_at = 1000;
    for repo in [unsigned, Repository::new(vec![expired])] {
        assert!(matches!(
            engine.evaluate(&request(), &repo).await,
            UnifiedPolicyDecision::Pending { .. }
        ));
        assert_eq!(*repo.per_set.lock().unwrap(), [vec![Metadata]]);
    }
}

#[tokio::test]
async fn new_generation_replaces_warm_allow_once_and_rejects_older_full_body() {
    let index = Arc::default();
    warm(&index).await;
    let engine = engine().with_unified_rule_index(index);
    let mut next = evidence(&["DENY"]);
    let mut dependency = next.dependencies.rule_sets()[&id(10)].clone();
    dependency.generation = generation(2);
    next.dependencies =
        CandidateDependencySnapshot::new(next.dependencies.input().clone(), [(id(10), dependency)])
            .unwrap();
    let head = &mut next.publication_heads[1];
    head.source_generation = generation(2);
    head.publication_revision = generation(2);
    head.commitment_hash[0] ^= 1;
    head.artifact_hash[0] ^= 1;
    let repo = Repository::new(vec![next; 6]);
    for _ in 0..2 {
        assert!(matches!(
            engine.evaluate(&request(), &repo).await,
            UnifiedPolicyDecision::Deny { .. }
        ));
    }
    let mut expected = vec![vec![Metadata]; 6];
    expected[0] = vec![Full];
    assert_eq!(*repo.per_set.lock().unwrap(), expected);
    let old = Repository::new(vec![evidence(&["ALLOW"])]);
    assert!(matches!(
        engine.evaluate(&request(), &old).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Changed,
            ..
        }
    ));
}

#[tokio::test]
async fn cold_or_unsigned_header_cannot_populate_a_shared_index() {
    let index = Arc::default();
    let engine = engine().with_unified_rule_index(Arc::clone(&index));
    let mut unsigned = Repository::new(vec![evidence(&["ALLOW"])]);
    unsigned.mint_fixture_proof = false;
    for repo in [
        unsigned,
        Repository::new(vec![metadata_only(evidence(&["ALLOW"]))]),
    ] {
        assert!(matches!(
            engine.evaluate(&request(), &repo).await,
            UnifiedPolicyDecision::Pending { .. }
        ));
    }
    warm(&index).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_cards_share_a_version_but_keep_their_own_binding_windows() {
    let index = Arc::default();
    warm(&index).await;
    let mut tasks = tokio::task::JoinSet::new();
    for card in 30..46 {
        let engine = engine().with_unified_rule_index(Arc::clone(&index));
        tasks.spawn(async move {
            let mut facts = evidence(&["ALLOW"]);
            let mut request = request();
            request.identity.user_card_id = id(card);
            request.request_digest = [card; 32];
            request.audit_id = id(card + 100);
            facts.user_card.user_card_id = id(card);
            facts.publication_heads[0].scope.aggregate_id = id(card);
            let UnifiedLoadedRow::Loaded(binding) = &mut facts.bindings[0] else { unreachable!() };
            binding.binding.user_card_id = id(card);
            let active = card % 2 == 0;
            if !active {
                binding.binding.validity = Some(astral_types::unified_authorization::ValidityWindow { from: Some(120), until: None });
            }
            let mut input = facts.dependencies.input().clone();
            input.identity = request.identity;
            input.request_digest = request.request_digest;
            facts.dependencies = CandidateDependencySnapshot::new(input, facts.dependencies.rule_sets().clone()).unwrap();
            let captures = if active { 2 } else { 3 };
            let repo = Repository::new(vec![facts; captures]);
            let decision = engine.evaluate(&request, &repo).await;
            if active {
                assert!(matches!(decision, UnifiedPolicyDecision::Allow { .. }));
            } else {
                assert!(matches!(decision, UnifiedPolicyDecision::Deny { reason: UnifiedDenyReason::NoMatchingAllow, audit_id, .. } if audit_id == request.audit_id));
            }
            assert_eq!(*repo.per_set.lock().unwrap(), vec![vec![Metadata];captures]);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}

#[derive(Default)]
struct Publisher {
    received: Mutex<
        Vec<(
            PublicationBoundary,
            astral_types::unified_authorization::RuleSetContent,
        )>,
    >,
    busy: std::sync::atomic::AtomicBool,
}

impl VerifiedRuleConsumer for Publisher {
    fn share_verified(
        &self,
        head: &PublicationBoundary,
        rules: &astral_types::unified_authorization::RuleSetContent,
    ) -> Result<(), UnifiedPendingReason> {
        if self.busy.load(Ordering::SeqCst) {
            return Err(UnifiedPendingReason::Unavailable);
        }
        self.received
            .lock()
            .unwrap()
            .push((head.clone(), rules.clone()));
        Ok(())
    }
}

#[tokio::test]
async fn publisher_receives_the_exact_checked_objects_in_either_order() {
    let publisher = Arc::new(Publisher::default());
    let index = Arc::new(UnifiedRuleIndex::with_consumer(publisher.clone()));
    let engine = engine().with_unified_rule_index(index.clone());
    let sample = evidence(&["ALLOW"]);
    let UnifiedLoadedRow::Loaded(binding) = &sample.bindings[0] else {
        unreachable!()
    };
    let original = binding.version.as_ref().unwrap().rules();
    let head = &sample.publication_heads[1];
    let mut unsigned = Repository::new(vec![sample.clone()]);
    unsigned.mint_fixture_proof = false;
    assert!(matches!(
        engine.evaluate(&request(), &unsigned).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    assert!(publisher.received.lock().unwrap().is_empty());
    let repo = Repository::new(vec![sample.clone(); 4]);
    for _ in 0..2 {
        assert!(matches!(
            engine.evaluate(&request(), &repo).await,
            UnifiedPolicyDecision::Allow { .. }
        ));
    }
    assert_eq!(publisher.received.lock().unwrap().len(), 1);
    index.publication_installed(head.clone()).unwrap();
    let received = publisher.received.lock().unwrap();
    assert_eq!(received.len(), 2);
    for (published, rules) in received.iter() {
        assert_eq!(published, head);
        assert!(std::ptr::eq(
            original.rules()[0].as_ref(),
            rules.rules()[0].as_ref()
        ));
    }
}

#[tokio::test]
async fn failed_share_cannot_become_a_warm_hit() {
    let publisher = Arc::new(Publisher::default());
    let index = Arc::new(UnifiedRuleIndex::with_consumer(publisher.clone()));
    let engine = engine().with_unified_rule_index(index.clone());
    publisher.busy.store(true, Ordering::SeqCst);
    let repo = Repository::new(vec![evidence(&["ALLOW"])]);
    assert!(matches!(
        engine.evaluate(&request(), &repo).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Unavailable,
            ..
        }
    ));
    publisher.busy.store(false, Ordering::SeqCst);
    warm(&index).await;
    assert_eq!(publisher.received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn publication_releases_payload_before_next_request_and_blocks_stale_refill() {
    let index = Arc::new(UnifiedRuleIndex::default());
    let engine = engine().with_unified_rule_index(index.clone());
    let sample = evidence(&["ALLOW"]);
    let UnifiedLoadedRow::Loaded(binding) = &sample.bindings[0] else {
        unreachable!()
    };
    let weak = Arc::downgrade(&binding.version.as_ref().unwrap().rules().rules()[0]);
    let mut head = sample.publication_heads[1].clone();
    let repo = Repository::new(vec![sample.clone(), sample]);
    let request = request();
    let decision = engine.evaluate(&request, &repo).await;
    assert!(matches!(decision, UnifiedPolicyDecision::Allow { .. }));
    assert!(weak.upgrade().is_some());
    head.publication_revision = generation(2);
    head.source_generation = generation(2);
    head.commitment_hash[0] ^= 1;
    head.artifact_hash[0] ^= 1;
    index.publication_installed(head.clone()).unwrap();
    assert!(weak.upgrade().is_none());
    index.publication_installed(head.clone()).unwrap();
    let stale = Repository::new(vec![evidence(&["ALLOW"])]);
    assert!(matches!(
        engine.evaluate(&request, &stale).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Changed,
            ..
        }
    ));
    let mut next = evidence(&["DENY"]);
    let mut dep = next.dependencies.rule_sets()[&id(10)].clone();
    dep.generation = generation(2);
    next.dependencies =
        CandidateDependencySnapshot::new(next.dependencies.input().clone(), [(id(10), dep)])
            .unwrap();
    next.publication_heads[1] = head;
    let repo = Repository::new(vec![next; 6]);
    for _ in 0..2 {
        assert!(matches!(
            engine.evaluate(&request, &repo).await,
            UnifiedPolicyDecision::Deny { .. }
        ));
    }
    let mut modes = vec![vec![Metadata]; 6];
    modes[0] = vec![Full];
    assert_eq!(*repo.per_set.lock().unwrap(), modes);
    drop(decision);
}

#[tokio::test]
async fn checked_observation_does_not_pin_rules_across_awaits() {
    let index = Arc::new(UnifiedRuleIndex::default());
    let engine = engine().with_unified_rule_index(index.clone());
    let sample = evidence(&["ALLOW"]);
    let UnifiedLoadedRow::Loaded(binding) = &sample.bindings[0] else {
        unreachable!()
    };
    let weak = Arc::downgrade(&binding.version.as_ref().unwrap().rules().rules()[0]);
    let mut head = sample.publication_heads[1].clone();
    let repo = Repository::new(vec![sample]);
    let first = capture(
        &engine,
        &request(),
        &repo,
        tokio::time::Instant::now() + Duration::from_secs(2),
        None,
    )
    .await
    .unwrap();
    head.publication_revision = generation(2);
    head.source_generation = generation(2);
    index.publication_installed(head).unwrap();
    assert!(weak.upgrade().is_none());
    assert_eq!(
        first.proof.analysis.outcome,
        CandidateOutcome::PossibleAllow
    );
}

#[tokio::test]
async fn final_metadata_observation_only_rejects_related_publications() {
    let index = Arc::new(UnifiedRuleIndex::default());
    let engine = engine().with_unified_rule_index(index.clone());
    let both = evidence(&["ALLOW", "ALLOW"]);
    let warm = Repository::new(vec![both.clone(), both.clone()]);
    assert!(matches!(
        engine.evaluate(&request(), &warm).await,
        UnifiedPolicyDecision::Allow { .. }
    ));
    let facts = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![facts; 3]);
    let request = request();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let first = capture(&engine, &request, &repo, deadline, None)
        .await
        .unwrap();
    for (idx, related) in [(2, false), (1, true)] {
        let mut head = both.publication_heads[idx].clone();
        head.publication_revision = generation(2);
        head.source_generation = generation(2);
        index.publication_installed(head).unwrap();
        let result = capture(&engine, &request, &repo, deadline, Some(&first.proof)).await;
        if related {
            assert!(matches!(result, Err(UnifiedPendingReason::Changed)));
        } else {
            assert!(result.is_ok());
        }
    }
    assert_eq!(*repo.per_set.lock().unwrap(), vec![vec![Metadata]; 3]);
}

#[tokio::test]
async fn unbound_target_adds_a_fence_without_replacing_actor_scopes() {
    let mut request = request();
    request.resource = "rule_set".into();
    request.target = CandidateTarget::TenantObject {
        tenant: Some(id(4)),
        relation: crate::unified_rules::TenantRelation::Unknown,
    };
    let request = request.with_rule_set_read_fence(id(99)).unwrap();
    assert!(request.clone().with_rule_set_read_fence(id(10)).is_err());
    let sample = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![sample]);
    let checked = capture(
        &engine(),
        &super::request(),
        &repo,
        tokio::time::Instant::now() + Duration::from_secs(2),
        None,
    )
    .await
    .unwrap();
    let fence = ready_local_fence();
    let engine = engine().with_unified_local_fence(fence.clone());
    let observation = local_fence_observation(&engine, &request, &checked).unwrap();
    assert!(!fence.rule_set_publication_pending(id(1), id(99)).unwrap());
    let lease = fence
        .begin(
            id(91),
            [42; 32],
            &[crate::unified_request_fence::LocalFenceScope::GlobalRuleSet { rule_set: id(99) }],
        )
        .unwrap();
    assert!(!local_fence_unchanged(&engine, observation.as_ref()));
    assert!(fence.rule_set_publication_pending(id(1), id(99)).unwrap());
    assert!(!fence.rule_set_publication_pending(id(1), id(10)).unwrap());
    let crate::unified_request_fence::LocalFenceBegin::Opened(lease) = lease else {
        panic!("expected a fresh fence")
    };
    fence.abort_after_confirmed_rollback(&lease).unwrap();
    assert!(!fence.rule_set_publication_pending(id(1), id(99)).unwrap());
    assert!(!local_fence_unchanged(&engine, observation.as_ref()));
}
