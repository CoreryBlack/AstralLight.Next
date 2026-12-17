use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn setup() -> (Arc<LocalRequestFence>, PolicyEngine, UnifiedMemoryReadSlot) {
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(64, 64).unwrap());
    let recovery = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_service_lease(&recovery, Instant::now(), Duration::from_secs(5))
        .unwrap();
    fence.record_externally_reconciled(&recovery).unwrap();
    let engine = engine().with_unified_local_fence(fence.clone());
    let slot = UnifiedMemoryReadSlot::new(
        fence.clone(),
        Arc::new(signing_key()),
        engine.unified_rule_index.clone().unwrap(),
    );
    (fence, engine, slot)
}

fn facts(effects: &[&str]) -> UnifiedPolicyEvidence {
    let mut facts = evidence(effects);
    facts.observed_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut input = facts.dependencies.input().clone();
    input.session.valid_until = facts.observed_at + 600;
    input.session.token.token_expires_at = input.session.valid_until;
    facts.dependencies =
        CandidateDependencySnapshot::new(input, facts.dependencies.rule_sets().clone()).unwrap();
    facts
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(4)
}

fn install(slot: &UnifiedMemoryReadSlot, revision: u64, effects: &[&str]) -> CandidateTokenSession {
    let ticket = slot.begin_install(1, revision, deadline()).unwrap();
    let facts = facts(effects);
    let token = facts.dependencies.input().session.token;
    ticket.publish(&request(), facts).unwrap();
    token
}

struct NoDatabase;

#[async_trait::async_trait]
impl UnifiedPolicyRepository for NoDatabase {
    async fn capture(
        &self,
        _: &UnifiedPolicyRequest,
        _: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        panic!("memory read attempted an external capture")
    }
    async fn persist_deny(
        &self,
        _: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        panic!("unexpected denial audit")
    }
}

#[tokio::test]
async fn new_request_and_warm_read_use_only_local_facts() {
    let (_, engine, slot) = setup();
    let token = install(&slot, 1, &["ALLOW"]);
    for i in 1..=3 {
        let mut req = request();
        req.request_digest = [i; 32];
        req.audit_id = id(100 + i);
        let decision = slot.evaluate_read(&engine, &req, token, &NoDatabase).await;
        let UnifiedPolicyDecision::Allow { validity, .. } = decision else {
            panic!("{decision:?}")
        };
        assert!(validity.has_local_request_fence());
        assert!(validity.remaining().unwrap() <= Duration::from_secs(4));
    }
}

#[tokio::test]
async fn sealed_heads_in_any_order_bind_each_observation_to_its_own_request() {
    let (_, engine, slot) = setup();
    let install = slot.begin_install(1, 1, deadline()).unwrap();
    let mut image = facts(&["ALLOW", "ALLOW"]);
    let token = image.dependencies.input().session.token;
    image.publication_heads.reverse();
    install.publish(&request(), image).unwrap();
    let mut previous = None;
    for digest in [[71; 32], [72; 32]] {
        let mut req = request();
        req.request_digest = digest;
        let UnifiedPolicyDecision::Allow { validity, .. } =
            slot.evaluate_read(&engine, &req, token, &NoDatabase).await
        else {
            panic!("noncanonical input order changed the decision");
        };
        let guard = validity.memory.unwrap();
        for n in [31, 32] {
            let nonce = UnifiedCaptureNonce::from_bytes([n; 16]).unwrap();
            let mut observation = guard
                .capture_for_test(&req, nonce, &NoDatabase)
                .await
                .unwrap();
            observation.publication_heads.reverse();
            let expected =
                unified_authority_attestation_message(&req, &observation, nonce).unwrap();
            let UnifiedEvidenceCoverage::Attested(UnifiedAuthorityProof(ProofOrigin::Resident(
                proof,
            ))) = &observation.coverage
            else {
                panic!()
            };
            assert!(proof.verifies(&engine, &req, token, &expected));
            if let Some(last) = previous {
                assert!(!proof.verifies(&engine, &req, token, &last));
            }
            previous = Some(expected);
            observation.publication_heads[0].artifact_hash[0] ^= 1;
            assert!(
                check_capture(&engine, &req, observation, nonce, nonce.started_at, None).is_err()
            );
        }
    }
}

// Hold one outstanding HTTP-equivalent response per client across the
// barrier. Exercise the actual two captures with a new challenge and request
// digest on every read. The release profile provides a longer CPU sample.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_memory_readers_keep_independent_response_guards_until_drained() {
    for clients in [32usize, 64] {
        let (fence, engine, slot) = setup();
        let token = install(&slot, 1, &["ALLOW"]);
        let slot = Arc::new(slot);
        let engine = Arc::new(engine);
        let barrier = Arc::new(tokio::sync::Barrier::new(clients + 1));
        let mut readers = tokio::task::JoinSet::new();
        let iterations = if cfg!(debug_assertions) { 4 } else { 512 };
        for client in 0..clients {
            let barrier = barrier.clone();
            let slot = slot.clone();
            let engine = engine.clone();
            readers.spawn(async move {
                let mut req = request();
                barrier.wait().await;
                let mut last = None;
                for i in 0..iterations {
                    let serial = (client * iterations + i + 1) as u128;
                    req.request_digest[..16].copy_from_slice(&serial.to_be_bytes());
                    req.audit_id = AuthorizationId::from_bytes(serial.to_be_bytes());
                    let result = slot.evaluate_read(&engine, &req, token, &NoDatabase).await;
                    let UnifiedPolicyDecision::Allow { validity, .. } = result else {
                        panic!("lost resident read for client {client}: {result:?}");
                    };
                    tokio::task::yield_now().await;
                    assert!(validity.remaining().is_some());
                    last = Some(validity);
                }
                last.unwrap()
            });
        }
        let started = Instant::now();
        barrier.wait().await;
        let mut responses = Vec::new();
        while let Some(guard) = readers.join_next().await {
            responses.push(guard.unwrap());
        }
        println!(
            "MEMORY clients={clients} requests={} elapsed_us={}",
            clients * iterations,
            started.elapsed().as_micros()
        );
        assert_eq!(responses.len(), clients);
        let scope = LocalFenceScope::GlobalRuleSet { rule_set: id(10) };
        fence.begin(id(86), [86; 32], &[scope]).unwrap();
        assert!(responses.iter().all(|r| r.remaining().is_none()));
        let last = responses.pop().unwrap();
        drop(responses);
        assert_eq!(fence.operation_drained(id(86), [86; 32]), Ok(false));
        drop(last);
        assert_eq!(fence.operation_drained(id(86), [86; 32]), Ok(true));
    }
}

#[tokio::test]
async fn miss_wrong_session_tenant_target_or_write_never_falls_back() {
    let (_, engine, slot) = setup();
    let req = request();
    let token = facts(&["ALLOW"]).dependencies.input().session.token;
    assert!(matches!(
        slot.evaluate_read(&engine, &req, token, &NoDatabase).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let token = install(&slot, 1, &["ALLOW"]);
    let mut other = token;
    other.token_digest = [77; 32];
    assert!(matches!(
        slot.evaluate_read(&engine, &req, other, &NoDatabase).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let mut tenant = req.clone();
    tenant.identity.tenant_id = id(80);
    let mut card = req.clone();
    card.identity.user_card_id = id(81);
    let mut action = req.clone();
    action.action = "write".into();
    let mut target = req.clone();
    target.target = CandidateTarget::Object {
        owner: None,
        tenant: None,
        relation: crate::unified_rules::TenantRelation::Unknown,
    };
    let mut write = req.clone();
    write.kind = UnifiedRequestKind::Mutation;
    for changed in [tenant, card, action, target, write] {
        assert!(matches!(
            slot.evaluate_read(&engine, &changed, token, &NoDatabase)
                .await,
            UnifiedPolicyDecision::Pending { .. }
        ));
    }
}

#[tokio::test]
async fn replaced_or_withdrawn_generation_cannot_finish_a_response() {
    let (_, engine, slot) = setup();
    let token = install(&slot, 1, &["ALLOW"]);
    let UnifiedPolicyDecision::Allow { validity, .. } = slot
        .evaluate_read(&engine, &request(), token, &NoDatabase)
        .await
    else {
        panic!()
    };
    let stale = slot.begin_install(1, 2, deadline()).unwrap();
    let stale_image = facts(&["ALLOW"]);
    let token = install(&slot, 2, &["ALLOW"]);
    assert!(stale.publish(&request(), stale_image).is_err());
    assert!(validity.remaining().is_none());
    assert!(slot.begin_install(1, 2, deadline()).is_err());
    assert!(slot.begin_install(1, 4, deadline()).is_err());
    let UnifiedPolicyDecision::Allow { validity, .. } = slot
        .evaluate_read(&engine, &request(), token, &NoDatabase)
        .await
    else {
        panic!()
    };
    assert!(slot.refresh_deadline().is_some());
    slot.invalidate();
    assert!(slot.refresh_deadline().is_none());
    assert!(validity.remaining().is_none());
    assert!(slot.begin_install(1, 1, deadline()).is_err());
    assert!(matches!(
        slot.evaluate_read(&engine, &request(), token, &NoDatabase)
            .await,
        UnifiedPolicyDecision::Pending { .. }
    ));
}

#[tokio::test]
async fn related_fence_blocks_stale_installs_and_reads_after_close() {
    let (fence, engine, slot) = setup();
    let token = install(&slot, 1, &["ALLOW"]);
    let change = |n, scope| {
        fence.begin(id(n), [n; 32], &[scope]).unwrap();
        fence
            .finish_after_external_reconciliation(id(n), [n; 32])
            .unwrap();
    };
    change(81, LocalFenceScope::Session { session: id(99) });
    assert!(matches!(
        slot.evaluate_read(&engine, &request(), token, &NoDatabase)
            .await,
        UnifiedPolicyDecision::Allow { .. }
    ));
    let ticket = slot.begin_install(1, 2, deadline()).unwrap();
    let prior = facts(&["ALLOW"]);
    change(
        82,
        LocalFenceScope::RuleSet {
            tenant: id(4),
            rule_set: id(10),
        },
    );
    assert!(ticket.publish(&request(), prior).is_err());
    assert!(matches!(
        slot.evaluate_read(&engine, &request(), token, &NoDatabase)
            .await,
        UnifiedPolicyDecision::Pending { .. }
    ));
}

#[tokio::test]
async fn denial_uses_durable_audit_only_and_audit_failure_stays_pending() {
    let (_, engine, slot) = setup();
    let token = install(&slot, 1, &["ALLOW", "DENY"]);
    let mut audit = Repository::new(vec![]);
    let decision = slot.evaluate_read(&engine, &request(), token, &audit).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Deny { .. }),
        "{decision:?}"
    );
    audit.fail_audit = true;
    assert!(matches!(
        slot.evaluate_read(&engine, &request(), token, &audit).await,
        UnifiedPolicyDecision::Pending { audit: Some(_), .. }
    ));
    assert_eq!(audit.audit_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn expired_or_isolated_lease_remains_closed() {
    let (fence, engine, slot) = setup();
    let until = Instant::now() + Duration::from_millis(100);
    let ticket = slot.begin_install(1, 1, until).unwrap();
    let sample = facts(&["ALLOW"]);
    let token = sample.dependencies.input().session.token;
    ticket.publish(&request(), sample).unwrap();
    tokio::time::sleep_until(until.into()).await;
    assert!(matches!(
        slot.evaluate_read(&engine, &request(), token, &NoDatabase)
            .await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let token = install(&slot, 2, &["ALLOW"]);
    fence.isolate().unwrap();
    assert!(matches!(
        slot.evaluate_read(&engine, &request(), token, &NoDatabase)
            .await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    assert!(slot.begin_install(1, 3, deadline()).is_err());
}

#[tokio::test]
async fn lease_owner_rotation_and_old_writer_cannot_reactivate_the_slot() {
    let (fence, engine, slot) = setup();
    let token = install(&slot, 1, &["ALLOW"]);
    let UnifiedPolicyDecision::Allow { validity, .. } = slot
        .evaluate_read(&engine, &request(), token, &NoDatabase)
        .await
    else {
        panic!()
    };
    let inflight = slot.begin_install(1, 2, deadline()).unwrap();
    let prior = facts(&["ALLOW"]);
    let _owner = fence.service_lease_epoch().unwrap();
    assert!(!validity.memory_read_current());
    assert!(inflight.publish(&request(), prior).is_err());
    assert!(matches!(
        slot.evaluate_read(&engine, &request(), token, &NoDatabase)
            .await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let next = slot.begin_install(2, 1, deadline()).unwrap();
    next.publish(&request(), facts(&["ALLOW"])).unwrap();
    assert!(slot.begin_install(1, 3, deadline()).is_err());
}

#[test]
fn missing_service_lease_signed_or_incomplete_observations_are_rejected() {
    let unleased =
        UnifiedMemoryReadSlot::new(ready_local_fence(), Arc::new(signing_key()), Arc::default());
    assert!(unleased.begin_install(1, 1, deadline()).is_err());
    let (_, _, slot) = setup();
    let ticket = slot.begin_install(1, 1, deadline()).unwrap();
    let signed =
        facts(&["ALLOW"]).with_authority_proof(UnifiedAuthorityProof::from_signature([1; 64]));
    assert!(ticket.publish(&request(), signed).is_err());
    let ticket = slot.begin_install(1, 1, deadline()).unwrap();
    assert!(ticket
        .publish(&request(), metadata_only(facts(&["ALLOW"])))
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_decisions_lose_the_old_generation_together() {
    let (_, engine, slot) = setup();
    let token = install(&slot, 1, &["ALLOW"]);
    let slot = Arc::new(slot);
    let engine = Arc::new(engine);
    let mut tasks = tokio::task::JoinSet::new();
    for n in 1..=16 {
        let engine = engine.clone();
        let slot = slot.clone();
        tasks.spawn(async move {
            let mut req = request();
            req.request_digest = [n; 32];
            req.audit_id = id(n + 100);
            slot.evaluate_read(&engine, &req, token, &NoDatabase).await
        });
    }
    let mut responses = Vec::new();
    while let Some(result) = tasks.join_next().await {
        let UnifiedPolicyDecision::Allow { validity, .. } = result.unwrap() else {
            panic!()
        };
        responses.push(validity);
    }
    assert_eq!(responses.len(), 16);
    slot.invalidate();
    assert!(responses.iter().all(|v| v.remaining().is_none()));
}

#[tokio::test]
async fn renewal_preserves_the_image_and_never_extends_existing_responses() {
    let (_, engine, slot) = setup();
    let first_deadline = Instant::now() + Duration::from_secs(2);
    let install = slot.begin_install(7, 11, first_deadline).unwrap();
    let sample = facts(&["ALLOW"]);
    let token = sample.dependencies.input().session.token;
    install.publish(&request(), sample).unwrap();
    let UnifiedPolicyDecision::Allow {
        validity: prior, ..
    } = slot
        .evaluate_read(&engine, &request(), token, &NoDatabase)
        .await
    else {
        panic!()
    };
    let next = deadline();
    assert!(slot.renew_verified(8, 11, first_deadline, next).is_err());
    assert!(slot.renew_verified(7, 12, first_deadline, next).is_err());
    assert!(slot
        .renew_verified(7, 11, first_deadline, first_deadline)
        .is_err());
    assert_eq!(
        slot.renew_verified(7, 11, first_deadline, next).unwrap(),
        next
    );
    assert_eq!(prior.deadline, first_deadline);
    assert!(prior.remaining().is_some());
    assert!(slot
        .renew_verified(7, 11, first_deadline, deadline())
        .is_err());
    let UnifiedPolicyDecision::Allow {
        validity: current, ..
    } = slot
        .evaluate_read(&engine, &request(), token, &NoDatabase)
        .await
    else {
        panic!()
    };
    assert_eq!(current.deadline, next);
    slot.invalidate();
    assert!(slot.renew_verified(7, 11, next, deadline()).is_err());
    assert!(current.remaining().is_none() && prior.remaining().is_none());
}

#[tokio::test]
async fn warm_install_accepts_only_exact_resident_metadata_and_drops_retired_rules() {
    let (fence, engine, first) = setup();
    let index = engine.unified_rule_index.as_ref().unwrap();
    let ticket = first.begin_install(1, 1, deadline()).unwrap();
    let full = facts(&["ALLOW"]);
    let token = full.dependencies.input().session.token;
    let mut newer = full.publication_heads[1].clone();
    newer.publication_revision = generation(2);
    newer.source_generation = generation(2);
    newer.artifact_hash = [73; 32];
    newer.commitment_hash = [74; 32];
    ticket.publish(&request(), full).unwrap();
    let other = UnifiedMemoryReadSlot::new(fence, Arc::new(signing_key()), index.clone());
    let ticket = other.begin_install(1, 1, deadline()).unwrap();
    let mut conflict = metadata_only(facts(&["ALLOW"]));
    let UnifiedLoadedRow::Loaded(row) = &mut conflict.bindings[0] else {
        panic!()
    };
    row.metadata.as_mut().unwrap().timestamp = b"not-the-issued-timestamp".to_vec();
    assert!(ticket.publish(&request(), conflict).is_err());
    let ticket = other.begin_install(1, 1, deadline()).unwrap();
    ticket
        .publish(&request(), metadata_only(facts(&["ALLOW"])))
        .unwrap();
    let mut responses = Vec::new();
    for slot in [&first, &other] {
        let UnifiedPolicyDecision::Allow { validity, .. } = slot
            .evaluate_read(&engine, &request(), token, &NoDatabase)
            .await
        else {
            panic!()
        };
        responses.push(validity);
    }
    index.publication_installed(newer).unwrap();
    assert!(responses.iter().all(|r| r.remaining().is_none()));
    for slot in [&first, &other] {
        assert_eq!(slot.refresh_deadline(), None);
        assert!(matches!(
            slot.evaluate_read(&engine, &request(), token, &NoDatabase)
                .await,
            UnifiedPolicyDecision::Pending { .. }
        ));
    }
}

#[tokio::test]
async fn resident_proof_binds_the_engine_challenge_observation_and_live_generation() {
    let (fence, engine, slot) = setup();
    let token = install(&slot, 1, &["ALLOW"]);
    let req = request();
    let UnifiedPolicyDecision::Allow { validity, .. } =
        slot.evaluate_read(&engine, &req, token, &NoDatabase).await
    else {
        panic!()
    };
    let guard = validity.memory.unwrap();
    let nonce = UnifiedCaptureNonce::from_bytes([61; 16]).unwrap();
    let observation = guard
        .capture_for_test(&req, nonce, &NoDatabase)
        .await
        .unwrap();
    let verify = |e: &PolicyEngine, facts, n| {
        check_capture(e, &req, facts, n, nonce.started_at, None).is_ok()
    };
    assert!(verify(&engine, observation.clone(), nonce));
    let next = UnifiedCaptureNonce {
        bytes: [62; 16],
        ..nonce
    };
    assert!(!verify(&engine, observation.clone(), next));
    let mut changed = observation.clone();
    changed.observed_at += 1;
    assert!(!verify(&engine, changed, nonce));
    let mut changed_facts = observation.clone();
    let UnifiedLoadedRow::Loaded(binding) = &mut changed_facts.bindings[0] else {
        panic!()
    };
    binding.metadata.as_mut().unwrap().timestamp.push(1);
    assert!(!verify(&engine, changed_facts, nonce));
    let mut changed_digest = observation.clone();
    changed_digest.dependencies = changed_digest.dependencies.for_request([73; 32]);
    assert!(!verify(&engine, changed_digest, nonce));
    let mut different = observation.clone();
    different.authority_digest = [57; 32];
    assert!(!verify(&engine, different, nonce));
    let mut other = super::engine().with_unified_local_fence(fence.clone());
    assert!(!verify(&other, observation.clone(), nonce));
    other = other.with_unified_rule_index(engine.unified_rule_index.clone().unwrap());
    other.unified_authority_key =
        Some(ed25519_dalek::SigningKey::from_bytes(&[91; 32]).verifying_key());
    assert!(!verify(&other, observation.clone(), nonce));
    assert!(matches!(
        slot.evaluate_read(&other, &req, token, &NoDatabase).await,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let replaced = observation
        .clone()
        .with_authority_proof(UnifiedAuthorityProof::from_signature([0; 64]));
    assert!(!verify(&engine, replaced, nonce));
    slot.invalidate();
    assert!(!verify(&engine, observation, nonce));
    assert!(guard
        .capture_for_test(&req, next, &NoDatabase)
        .await
        .is_err());
}

#[test]
fn later_observation_only_tightens_an_install_deadline() {
    let (_, _, slot) = setup();
    let mut install = slot.begin_install(1, 1, deadline()).unwrap();
    let limit = Instant::now() + Duration::from_secs(1);
    install.limit_deadline(limit);
    install.limit_deadline(deadline());
    install.publish(&request(), facts(&["ALLOW"])).unwrap();
    assert_eq!(slot.refresh_deadline(), Some(limit));
    let mut expired = slot.begin_install(1, 2, deadline()).unwrap();
    expired.limit_deadline(Instant::now());
    assert!(expired.publish(&request(), facts(&["ALLOW"])).is_err());
    assert_eq!(slot.refresh_deadline(), Some(limit));
}
