mod memory_read;

use super::decision_proof::MATCH_CALLS;
use super::*;
use std::{
    collections::VecDeque,
    num::NonZeroU64,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

use crate::unified_rules::{
    CandidateDependencyInput, CandidateSessionBinding, CandidateSessionDependency,
    CandidateTokenSession, RuleSetDependency,
};
use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, rule_set_version_digest, BindingLayer, RegistrationState,
    RegistryEntry, RuleSetState, UserCardState,
};
use ed25519_dalek::{Signer, SigningKey};

fn check(
    engine: &PolicyEngine,
    request: &UnifiedPolicyRequest,
    evidence: UnifiedPolicyEvidence,
    nonce: UnifiedCaptureNonce,
    engine_capture_started_at: Instant,
) -> Result<Checked, UnifiedPendingReason> {
    check_capture(
        engine,
        request,
        evidence,
        nonce,
        engine_capture_started_at,
        None,
    )
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn engine() -> PolicyEngine {
    PolicyEngine::new_with_unified_authority(signing_key().verifying_key().to_bytes()).unwrap()
}

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}
fn generation(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}
fn identity() -> CandidateIdentity {
    CandidateIdentity {
        user_id: id(1),
        identity_card_id: id(2),
        user_card_id: id(3),
        tenant_id: id(4),
    }
}

fn binding(set: u8, effect: &str) -> UnifiedLoadedRow {
    let version = b"v1";
    let timestamp = b"time";
    let content = format!(
        r#"{{"rules":[{{"ruleId":"r{set}","resource":"invoice","action":"read","effect":"{effect}"}}]}}"#
    );
    let canonical = canonical_rule_set_version_bytes(version, content.as_bytes(), timestamp);
    let hash = rule_set_version_digest(version, content.as_bytes(), timestamp);
    UnifiedLoadedRow::Loaded(Box::new(UnifiedLoadedBinding {
        binding: BindingRecord {
            binding_id: id(set + 20),
            user_card_id: id(3),
            rule_set_id: id(set),
            layer: BindingLayer::Base,
            validity: None,
            owner_scope: OwnerScope::SelfUser,
            tenant_scope: TenantScope::SelfTenant,
            removal: None,
        },
        rule_set: Some(RuleSetRecord {
            rule_set_id: id(set),
            owner_tenant_id: id(4),
            current_version: version.to_vec(),
            state: RuleSetState::Active,
        }),
        version_rule_set_id: Some(id(set)),
        metadata: None,
        version: Some(
            IntegrityCheckedRuleSetVersion::verify(
                version,
                content.as_bytes(),
                timestamp,
                &canonical,
                &hash,
            )
            .unwrap(),
        ),
        binding_confirmations: Some(vec![BindingConfirmationRecord {
            confirmation_id: id(set + 40),
            binding_id: id(set + 20),
            rule_set_id: id(set),
            observed_version: version.to_vec(),
            confirmer_user_id: id(8),
            scope: b"scope".to_vec(),
            operation_id: b"operation".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        }]),
        change_confirmations: Some(vec![RuleSetChangeConfirmationRecord {
            confirmation_id: id(set + 60),
            rule_set_id: id(set),
            version: version.to_vec(),
            confirmer_user_id: id(8),
            affected_scope: b"scope".to_vec(),
            operation_id: b"operation".to_vec(),
            confirmed_at: b"1".to_vec(),
            revocation: None,
        }]),
    }))
}

fn evidence(effects: &[&str]) -> UnifiedPolicyEvidence {
    let registry = RegistrySnapshot::new(
        generation(1),
        [RegistryEntry {
            resource: "invoice".into(),
            actions: vec!["read".into(), "write".into()],
            state: RegistrationState::Active,
        }],
    )
    .unwrap();
    let bindings: Vec<_> = effects
        .iter()
        .enumerate()
        .map(|(index, effect)| binding(10 + index as u8, effect))
        .collect();
    let dependencies = CandidateDependencySnapshot::new(
        CandidateDependencyInput {
            identity: identity(),
            request_digest: [5; 32],
            identity_generation: generation(1),
            session: CandidateSessionDependency {
                token: CandidateTokenSession {
                    binding: CandidateSessionBinding {
                        session_id: id(5),
                        token_id: id(6),
                        family_id: id(7),
                        generation: generation(1),
                        epoch: generation(1),
                    },
                    token_expires_at: 1_000,
                    token_digest: [8; 32],
                },
                source_facts_hash: [9; 32],
                valid_until: 1_000,
            },
            binding_set_generation: generation(1),
            source_facts_hash: [10; 32],
            registry_generation: generation(1),
            registry_hash: *registry.content_hash(),
            tenant_tree_generation: generation(1),
            tenant_path_hash: None,
            target: TargetDependency::TypeOnly,
        },
        bindings.iter().map(|row| {
            let UnifiedLoadedRow::Loaded(loaded) = row else {
                unreachable!()
            };
            let version = loaded.version.as_ref().unwrap();
            (
                loaded.binding.rule_set_id,
                RuleSetDependency {
                    version: version.version().to_vec(),
                    content_hash: *version.hash(),
                    generation: generation(1),
                },
            )
        }),
    )
    .unwrap();
    let mut publication_heads = vec![PublicationBoundary {
        scope: astral_types::unified_authorization::PublicationScope {
            tenant_id: id(4),
            aggregate_id: id(3),
            kind: PublicationScopeKind::CardBindings,
        },
        publication_revision: generation(1),
        source_generation: generation(1),
        artifact_hash: [11; 32],
        commitment_hash: [12; 32],
    }];
    for row in &bindings {
        let UnifiedLoadedRow::Loaded(loaded) = row else {
            unreachable!()
        };
        publication_heads.push(PublicationBoundary {
            scope: astral_types::unified_authorization::PublicationScope {
                tenant_id: id(4),
                aggregate_id: loaded.binding.rule_set_id,
                kind: PublicationScopeKind::SharedRuleSet,
            },
            publication_revision: generation(1),
            source_generation: generation(1),
            artifact_hash: [13; 32],
            commitment_hash: [14; 32],
        });
    }
    UnifiedPolicyEvidence {
        user: UserRecord {
            user_id: id(1),
            state: astral_types::unified_authorization::LifecycleState::Active,
        },
        identity_card: IdentityCardRecord {
            identity_card_id: id(2),
            user_id: id(1),
            state: astral_types::unified_authorization::LifecycleState::Active,
            validity: None,
        },
        user_card: UserCardRecord {
            user_card_id: id(3),
            user_id: id(1),
            tenant_id: id(4),
            state: UserCardState::Active,
            validity: None,
        },
        tenant: TenantRecord {
            tenant_id: id(4),
            parent_tenant_id: None,
            state: astral_types::unified_authorization::LifecycleState::Active,
        },
        registry,
        bindings,
        dependencies,
        publication_heads,
        authority_digest: [15; 32],
        coverage: UnifiedEvidenceCoverage::Unknown,
        observed_at: 100,
        target_observation: None,
        source_clock_offset_ms: None,
        capture_started_at: Instant::now(),
    }
}

fn request() -> UnifiedPolicyRequest {
    UnifiedPolicyRequest::new(UnifiedPolicyRequestInput {
        identity: identity(),
        resource: "invoice".into(),
        action: "read".into(),
        kind: UnifiedRequestKind::Read,
        target: CandidateTarget::TypeOnly,
        target_dependency: TargetDependency::TypeOnly,
        target_valid_until: None,
        require_fresh_target_observation: false,
        request_digest: [5; 32],
        audit_id: id(90),
        timeout: Duration::from_secs(1),
    })
    .unwrap()
}

fn owner_bound_fixture(effect: &str) -> (UnifiedPolicyRequest, UnifiedPolicyEvidence) {
    let mut request = request();
    request.target = CandidateTarget::Object {
        owner: Some(id(1)),
        tenant: Some(id(4)),
        relation: crate::unified_rules::TenantRelation::Unknown,
    };
    request.target_dependency = TargetDependency::Object {
        identity_digest: [17; 32],
        revision: generation(1),
    };
    request.target_valid_until = Some(1_000);
    request.require_fresh_target_observation = true;
    let mut sample = evidence(&[effect]);
    let mut input = sample.dependencies.input().clone();
    input.target = request.target_dependency.clone();
    input.tenant_path_hash = Some([18; 32]);
    let rule_sets: Vec<_> = sample
        .dependencies
        .rule_sets()
        .iter()
        .map(|(id, dependency)| (*id, dependency.clone()))
        .collect();
    sample.dependencies = CandidateDependencySnapshot::new(input, rule_sets).unwrap();
    (request, sample)
}

/// A test-only key exercises the exact signed challenge protocol, not a real
/// database, Gateway, target-owner or deployment authority.
fn fixture_proof(
    request: &UnifiedPolicyRequest,
    evidence: &mut UnifiedPolicyEvidence,
    nonce: UnifiedCaptureNonce,
    key: &SigningKey,
) {
    let message = unified_authority_attestation_message(request, evidence, nonce).unwrap();
    evidence.coverage = UnifiedEvidenceCoverage::Attested(UnifiedAuthorityProof::from_signature(
        key.sign(&message).to_bytes(),
    ));
}

fn metadata_only(evidence: UnifiedPolicyEvidence) -> UnifiedPolicyEvidence {
    select_versions(evidence, RuleVersionRead::Metadata.into()).0
}

fn select_versions(
    mut evidence: UnifiedPolicyEvidence,
    plan: UnifiedRuleReadPlan,
) -> (UnifiedPolicyEvidence, Vec<RuleVersionRead>) {
    let mut modes = vec![];
    for row in &mut evidence.bindings {
        let UnifiedLoadedRow::Loaded(binding) = row else {
            continue;
        };
        let set = binding.binding.rule_set_id;
        let mode = match evidence.dependencies.rule_sets().get(&set) {
            Some(dep) => plan.for_set(
                evidence.tenant.tenant_id,
                set,
                dep.generation.get(),
                &dep.version,
            ),
            None => plan.mode,
        };
        modes.push(mode);
        if mode == RuleVersionRead::Full {
            continue;
        }
        if let Some(version) = binding.version.take() {
            binding.metadata = Some(RuleSetVersionMetadata {
                rule_set_id: binding.version_rule_set_id.unwrap(),
                version: version.version().to_vec(),
                timestamp: version.timestamp().to_vec(),
                hash: *version.hash(),
            });
        }
    }
    (evidence, modes)
}

struct Repository {
    per_set: Mutex<Vec<Vec<RuleVersionRead>>>,
    reads_requested: Mutex<Vec<RuleVersionRead>>,
    reads: Mutex<VecDeque<UnifiedPolicyEvidence>>,
    mint_fixture_proof: bool,
    signing_seed: [u8; 32],
    fixed_nonce: Option<UnifiedCaptureNonce>,
    fail_audit: bool,
    audit_delay: Duration,
    audit_calls: AtomicUsize,
}

impl Repository {
    fn new(reads: Vec<UnifiedPolicyEvidence>) -> Self {
        Self {
            per_set: Mutex::default(),
            reads_requested: Mutex::new(Vec::new()),
            reads: Mutex::new(reads.into()),
            mint_fixture_proof: true,
            signing_seed: [42; 32],
            fixed_nonce: None,
            fail_audit: false,
            audit_delay: Duration::ZERO,
            audit_calls: AtomicUsize::new(0),
        }
    }
}

struct FenceDuringSecondCapture {
    inner: Repository,
    fence: std::sync::Arc<crate::unified_request_fence::LocalRequestFence>,
    scope: crate::unified_request_fence::LocalFenceScope,
    calls: AtomicUsize,
}

struct FenceDuringDenyAudit {
    inner: Repository,
    fence: std::sync::Arc<crate::unified_request_fence::LocalRequestFence>,
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for FenceDuringDenyAudit {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        self.inner.capture(request, nonce).await
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        let receipt = self.inner.persist_deny(intent).await?;
        let scope = crate::unified_request_fence::LocalFenceScope::Card {
            tenant: id(4),
            card: id(3),
        };
        self.fence.begin(id(91), [42; 32], &[scope]).unwrap();
        self.fence
            .finish_after_external_reconciliation(id(91), [42; 32])
            .unwrap();
        Ok(receipt)
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for FenceDuringSecondCapture {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let evidence = self.inner.capture(request, nonce).await?;
        if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
            self.fence.begin(id(91), [42; 32], &[self.scope]).unwrap();
            self.fence
                .finish_after_external_reconciliation(id(91), [42; 32])
                .unwrap();
        }
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        self.inner.persist_deny(intent).await
    }
}

fn ready_local_fence() -> std::sync::Arc<crate::unified_request_fence::LocalRequestFence> {
    let fence =
        std::sync::Arc::new(crate::unified_request_fence::LocalRequestFence::new(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    fence
}

#[tokio::test]
async fn decision_and_mutation_lifetimes_do_not_exceed_observed_service_lease() {
    use crate::unified_request_fence::LocalRequestFence;
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(64, 64).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_service_lease(&checkpoint, Instant::now(), Duration::from_secs(2))
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    let mut request = request();
    request.timeout = Duration::from_secs(4);
    for effect in ["ALLOW", "DENY"] {
        // Independent fixtures reuse the same publication ID with different rules.
        let engine = engine().with_unified_local_fence(Arc::clone(&fence));
        let sample = evidence(&[effect]);
        let repository = Repository::new(vec![sample.clone(), sample.clone(), sample]);
        let validity = match engine.evaluate(&request, &repository).await {
            UnifiedPolicyDecision::Allow { validity, .. }
            | UnifiedPolicyDecision::Deny { validity, .. } => validity,
            other => panic!("expected a decision, got {other:?}"),
        };
        assert!(validity
            .remaining()
            .is_some_and(|remaining| remaining <= Duration::from_secs(2)));
    }
    let engine = engine().with_unified_local_fence(fence);
    request.kind = UnifiedRequestKind::Mutation;
    let sample = evidence(&["ALLOW"]);
    let repository = Repository::new(vec![sample.clone(), sample]);
    let UnifiedMutationProbeDecision::Candidate(candidate) = engine
        .evaluate(&UnifiedMutationProbe::new(&request).unwrap(), &repository)
        .await
    else {
        panic!("expected mutation candidate")
    };
    assert!(candidate
        .remaining()
        .is_some_and(|remaining| remaining <= Duration::from_secs(2)));
}

#[tokio::test]
async fn local_fence_blocks_only_relevant_changes_during_unified_evaluation() {
    use crate::unified_request_fence::LocalFenceScope;
    for (scope, should_block) in [
        (
            LocalFenceScope::Card {
                tenant: id(4),
                card: id(3),
            },
            true,
        ),
        (LocalFenceScope::GlobalRuleSet { rule_set: id(10) }, true),
        (LocalFenceScope::Session { session: id(5) }, true),
        (LocalFenceScope::SessionFamily { family: id(7) }, true),
        (LocalFenceScope::PrincipalSessions { user: id(1) }, true),
        (LocalFenceScope::Session { session: id(99) }, false),
        (LocalFenceScope::SessionFamily { family: id(99) }, false),
        (LocalFenceScope::PrincipalSessions { user: id(99) }, false),
        (
            LocalFenceScope::Card {
                tenant: id(4),
                card: id(99),
            },
            false,
        ),
    ] {
        let fence = ready_local_fence();
        let engine = engine().with_unified_local_fence(fence.clone());
        let sample = evidence(&["ALLOW"]);
        let repo = FenceDuringSecondCapture {
            inner: Repository::new(vec![sample.clone(), sample]),
            fence,
            scope,
            calls: AtomicUsize::new(0),
        };
        let decision = engine.evaluate(&request(), &repo).await;
        if should_block {
            assert!(matches!(
                decision,
                UnifiedPolicyDecision::Pending {
                    reason: UnifiedPendingReason::Changed,
                    ..
                }
            ));
        } else {
            assert!(matches!(decision, UnifiedPolicyDecision::Allow { .. }));
        }
    }
}

#[tokio::test]
async fn mutation_candidate_retains_local_fence_observation_until_recheck() {
    use crate::unified_request_fence::LocalFenceScope;
    let fence = ready_local_fence();
    let engine = engine().with_unified_local_fence(fence.clone());
    let mut request = request();
    request.kind = UnifiedRequestKind::Mutation;
    let sample = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![sample.clone(), sample.clone()]);
    let UnifiedMutationProbeDecision::Candidate(candidate) = engine
        .evaluate(&UnifiedMutationProbe::new(&request).unwrap(), &repo)
        .await
    else {
        panic!("expected candidate")
    };
    let recheck = UnifiedMutationRecheck::new(&request, &candidate).unwrap();
    fence
        .begin(
            id(91),
            [42; 32],
            &[LocalFenceScope::Card {
                tenant: id(4),
                card: id(3),
            }],
        )
        .unwrap();
    fence
        .finish_after_external_reconciliation(id(91), [42; 32])
        .unwrap();
    assert!(candidate.remaining().is_none());
    let repo = Repository::new(vec![sample]);
    assert_eq!(
        engine.evaluate(&recheck, &repo).await,
        UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Changed)
    );
}

#[tokio::test]
async fn returned_decision_retains_fence_until_the_request_finishes() {
    use crate::unified_request_fence::LocalFenceScope;
    let fence = ready_local_fence();
    let engine = engine().with_unified_local_fence(fence.clone());
    let sample = evidence(&["ALLOW"]);
    let repository = Repository::new(vec![sample.clone(), sample]);
    let UnifiedPolicyDecision::Allow { validity, .. } =
        engine.evaluate(&request(), &repository).await
    else {
        panic!("expected allow")
    };
    assert!(validity.remaining().is_some());
    let other = LocalFenceScope::Card {
        tenant: id(4),
        card: id(99),
    };
    fence.begin(id(91), [42; 32], &[other]).unwrap();
    assert!(validity.remaining().is_some());
    let affected = LocalFenceScope::GlobalRuleSet { rule_set: id(10) };
    fence.begin(id(92), [43; 32], &[affected]).unwrap();
    assert!(validity.remaining().is_none());
    fence
        .finish_after_external_reconciliation(id(92), [43; 32])
        .unwrap();
    assert!(validity.remaining().is_none());
}

#[tokio::test]
async fn session_changes_wait_for_allow_and_audited_deny_responses() {
    use crate::unified_request_fence::LocalFenceScope;

    for effect in ["ALLOW", "DENY"] {
        for scope in [
            LocalFenceScope::Session { session: id(5) },
            LocalFenceScope::SessionFamily { family: id(7) },
            LocalFenceScope::PrincipalSessions { user: id(1) },
        ] {
            let fence = ready_local_fence();
            let engine = engine().with_unified_local_fence(fence.clone());
            let sample = evidence(&[effect]);
            let repository = Repository::new(vec![sample.clone(), sample.clone(), sample]);
            let validity = match engine.evaluate(&request(), &repository).await {
                UnifiedPolicyDecision::Allow { validity, .. } if effect == "ALLOW" => validity,
                UnifiedPolicyDecision::Deny { validity, .. } if effect == "DENY" => validity,
                _ => panic!("expected an attested {effect} decision"),
            };
            fence.begin(id(92), [43; 32], &[scope]).unwrap();
            assert_eq!(fence.operation_drained(id(92), [43; 32]), Ok(false));
            drop(validity);
            assert_eq!(fence.operation_drained(id(92), [43; 32]), Ok(true));
        }
    }
}

#[tokio::test]
async fn cloned_decision_keeps_request_registered_until_last_owner_drops() {
    use crate::unified_request_fence::LocalFenceScope;
    let fence = ready_local_fence();
    let engine = engine().with_unified_local_fence(fence.clone());
    let sample = evidence(&["ALLOW"]);
    let repository = Repository::new(vec![sample.clone(), sample]);
    let UnifiedPolicyDecision::Allow { validity, .. } =
        engine.evaluate(&request(), &repository).await
    else {
        panic!("expected allow")
    };
    let clone = validity.clone();
    let scope = LocalFenceScope::GlobalRuleSet { rule_set: id(10) };
    fence.begin(id(92), [43; 32], &[scope]).unwrap();
    assert_eq!(fence.operation_drained(id(92), [43; 32]), Ok(false));
    drop(validity);
    assert_eq!(fence.operation_drained(id(92), [43; 32]), Ok(false));
    drop(clone);
    assert_eq!(fence.operation_drained(id(92), [43; 32]), Ok(true));
}

#[tokio::test]
async fn mutation_recheck_can_cross_only_its_own_active_fence() {
    use crate::unified_request_fence::{LocalFenceBegin, LocalFenceScope};
    use std::sync::Arc;
    let fence = ready_local_fence();
    let scope = LocalFenceScope::Card {
        tenant: id(4),
        card: id(3),
    };
    let LocalFenceBegin::Opened(lease) = fence.begin(id(91), [42; 32], &[scope]).unwrap() else {
        panic!("expected owned attempt")
    };
    let lease = Arc::new(lease);
    let normal = engine().with_unified_local_fence(Arc::clone(&fence));
    let owned = engine().with_owned_unified_local_fence(Arc::clone(&fence), Arc::clone(&lease));
    let mut request = request();
    request.kind = UnifiedRequestKind::Mutation;
    let sample = evidence(&["ALLOW"]);
    let blocked = Repository::new(vec![sample.clone()]);
    assert!(matches!(
        normal
            .evaluate(&UnifiedMutationProbe::new(&request).unwrap(), &blocked)
            .await,
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending { .. })
    ));
    let repository = Repository::new(vec![sample.clone(), sample.clone()]);
    let UnifiedMutationProbeDecision::Candidate(candidate) = owned
        .evaluate(&UnifiedMutationProbe::new(&request).unwrap(), &repository)
        .await
    else {
        panic!("expected owned candidate")
    };
    let recheck = UnifiedMutationRecheck::new(&request, &candidate).unwrap();
    let wrong_engine = Repository::new(vec![sample.clone()]);
    assert_eq!(
        normal.evaluate(&recheck, &wrong_engine).await,
        UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Changed)
    );
    let exact_engine = Repository::new(vec![sample]);
    assert_eq!(
        owned.evaluate(&recheck, &exact_engine).await,
        UnifiedMutationRecheckDecision::Unchanged
    );
    assert_eq!(fence.operation_drained(id(91), [42; 32]), Ok(false));
    drop(candidate);
    assert_eq!(fence.operation_drained(id(91), [42; 32]), Ok(true));
    use astral_types::unified_authorization::{
        FenceMember, FenceMembership, FencePlan, FenceScope, FenceScopes,
    };
    let membership = FenceMembership::prepare(
        id(70),
        [71; 32],
        std::num::NonZeroU64::MIN,
        [FenceMember::new(id(72), [73; 32]).unwrap()],
    )
    .unwrap();
    let scopes = FenceScopes::recover([FenceScope::Card {
        tenant: id(4),
        card: id(3),
    }])
    .unwrap();
    let plan = FencePlan::recover(id(91), [42; 32], membership, scopes).unwrap();
    let permit = fence.evaluation_permit_for_plan(&plan).unwrap();
    let permitted = engine()
        .with_unified_local_fence_permit(Arc::clone(&fence), &permit, &[*request.request_digest()])
        .unwrap();
    let allowed = Repository::new(vec![evidence(&["ALLOW"]), evidence(&["ALLOW"])]);
    let result = permitted
        .evaluate(&UnifiedMutationProbe::new(&request).unwrap(), &allowed)
        .await;
    assert!(matches!(
        &result,
        UnifiedMutationProbeDecision::Candidate(_)
    ));
    drop(result);
    request.request_digest = [99; 32];
    let wrong = Repository::new(vec![evidence(&["ALLOW"])]);
    assert!(matches!(
        permitted
            .evaluate(&UnifiedMutationProbe::new(&request).unwrap(), &wrong)
            .await,
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending { .. })
    ));
    fence.abort_after_confirmed_rollback(&lease).unwrap();
}

#[tokio::test]
async fn deny_audit_does_not_hide_a_fence_change() {
    let fence = ready_local_fence();
    let engine = engine().with_unified_local_fence(fence.clone());
    let sample = evidence(&["DENY"]);
    let repo = FenceDuringDenyAudit {
        inner: Repository::new(vec![sample.clone(), sample.clone(), sample]),
        fence,
    };
    assert!(matches!(
        engine.evaluate(&request(), &repo).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Changed,
            audit: Some(_),
            ..
        }
    ));
    assert_eq!(repo.inner.audit_calls.load(Ordering::SeqCst), 1);
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for Repository {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let mut evidence = self
            .reads
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(UnifiedPolicyRepositoryError)?;
        self.reads_requested
            .lock()
            .unwrap()
            .push(request.rule_version_read());
        let (selected, modes) = select_versions(evidence, request.rule_read_plan());
        self.per_set.lock().unwrap().push(modes);
        evidence = selected;
        evidence.capture_started_at = Instant::now();
        if let Some(observation) = &mut evidence.target_observation {
            observation.started_offset_ms = u64::try_from(nonce.elapsed().as_millis()).unwrap();
        }
        if self.mint_fixture_proof {
            fixture_proof(
                request,
                &mut evidence,
                self.fixed_nonce.unwrap_or(nonce),
                &SigningKey::from_bytes(&self.signing_seed),
            );
        }
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        self.audit_calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.audit_delay).await;
        if self.fail_audit {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(UnifiedDenyAuditReceipt {
            audit_id: intent.audit_id,
            request_digest: intent.request_digest,
            evidence_digest: intent.evidence_digest,
        })
    }
}

struct DelayedObservationRepository {
    inner: Repository,
    capture_count: AtomicUsize,
    delayed_capture: usize,
}

struct RetimedObservationRepository {
    inner: Repository,
    count: AtomicUsize,
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for RetimedObservationRepository {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let mut evidence = self.inner.capture(request, nonce).await?;
        if self.count.fetch_add(1, Ordering::SeqCst) == 1 {
            tokio::time::sleep(Duration::from_millis(1_150)).await;
            // Simulate an adapter reporting a later unsigned monotonic start.
            evidence.capture_started_at = Instant::now();
        }
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        self.inner.persist_deny(intent).await
    }
}

#[tokio::test]
async fn adapter_cannot_extend_authority_validity_by_retiming_its_observation() {
    let mut request = request();
    request.target_valid_until = Some(102);
    request.timeout = Duration::from_secs(4);
    let sample = evidence(&["ALLOW"]);
    let repo = RetimedObservationRepository {
        inner: Repository::new(vec![sample.clone(), sample]),
        count: AtomicUsize::new(0),
    };
    let decision = engine().evaluate(&request, &repo).await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Pending { .. }),
        "adapter retiming extended an expired observation: {decision:?}"
    );
}

struct DelayedSourceClockRepository {
    anchored: bool,
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for DelayedSourceClockRepository {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let mut sample = evidence(&["ALLOW"]);
        sample.capture_started_at = Instant::now();
        // The trusted clock is sampled after slow source work. Its integer
        // second advances from 100 to 101 during the delay.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        sample.observed_at = 101;
        if self.anchored {
            sample = sample
                .with_source_clock_offset_ms(u64::try_from(nonce.elapsed().as_millis()).unwrap())?;
        }
        fixture_proof(request, &mut sample, nonce, &signing_key());
        Ok(sample)
    }

    async fn persist_deny(
        &self,
        _: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        Err(UnifiedPolicyRepositoryError)
    }
}

#[tokio::test]
async fn signed_source_clock_offset_avoids_double_counting_a_slow_snapshot() {
    let mut request = request();
    request.target_valid_until = Some(103);
    request.timeout = Duration::from_secs(6);
    let conservative = engine()
        .evaluate(&request, &DelayedSourceClockRepository { anchored: false })
        .await;
    assert!(matches!(
        conservative,
        UnifiedPolicyDecision::Pending { .. }
    ));
    let anchored = engine()
        .evaluate(&request, &DelayedSourceClockRepository { anchored: true })
        .await;
    match anchored {
        UnifiedPolicyDecision::Allow { validity, .. } => {
            assert_eq!(validity.valid_until(), 103);
            assert!(validity
                .remaining()
                .is_some_and(|time| time <= Duration::from_secs(1)));
        }
        other => panic!("unexpected anchored decision: {other:?}"),
    }
}

struct RetimedSourceClockRepository;

#[async_trait::async_trait]
impl UnifiedPolicyRepository for RetimedSourceClockRepository {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let mut sample = evidence(&["ALLOW"])
            .with_source_clock_offset_ms(u64::try_from(nonce.elapsed().as_millis()).unwrap())?;
        sample.capture_started_at = Instant::now();
        fixture_proof(request, &mut sample, nonce, &signing_key());
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        // An unsigned adapter field cannot move the signed clock sample.
        sample.capture_started_at = Instant::now();
        Ok(sample)
    }

    async fn persist_deny(
        &self,
        _: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        Err(UnifiedPolicyRepositoryError)
    }
}

#[tokio::test]
async fn source_clock_offset_does_not_renew_an_expired_observation() {
    let mut request = request();
    request.target_valid_until = Some(102);
    request.timeout = Duration::from_secs(6);
    let decision = engine()
        .evaluate(&request, &RetimedSourceClockRepository)
        .await;
    assert!(
        matches!(decision, UnifiedPolicyDecision::Pending { .. }),
        "{decision:?}"
    );
}

#[test]
fn source_clock_offset_is_signed_and_cannot_be_future_or_unbounded() {
    let nonce = UnifiedCaptureNonce::from_bytes([21; 16]).unwrap();
    let mut sample = evidence(&["ALLOW"]).with_source_clock_offset_ms(0).unwrap();
    sample.capture_started_at = Instant::now();
    fixture_proof(&request(), &mut sample, nonce, &signing_key());
    assert!(check(
        &engine(),
        &request(),
        sample.clone(),
        nonce,
        nonce.started_at
    )
    .is_ok());
    std::thread::sleep(Duration::from_millis(5));
    let mut changed = sample.clone();
    changed.source_clock_offset_ms = Some(1);
    assert!(matches!(
        check(&engine(), &request(), changed, nonce, nonce.started_at),
        Err(UnifiedPendingReason::Incomplete)
    ));
    let future_offset = u64::try_from(nonce.elapsed().as_millis()).unwrap() + 100;
    let mut future = evidence(&["ALLOW"])
        .with_source_clock_offset_ms(future_offset)
        .unwrap();
    future.capture_started_at = Instant::now();
    fixture_proof(&request(), &mut future, nonce, &signing_key());
    assert!(matches!(
        check(&engine(), &request(), future, nonce, nonce.started_at),
        Err(UnifiedPendingReason::Incomplete)
    ));
    assert!(evidence(&["ALLOW"])
        .with_source_clock_offset_ms(30_001)
        .is_err());
}

struct DelayBeforeSecondCapture {
    inner: Repository,
    count: AtomicUsize,
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for DelayBeforeSecondCapture {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        if self.count.fetch_add(1, Ordering::SeqCst) == 1 {
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
        self.inner.capture(request, nonce).await
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        self.inner.persist_deny(intent).await
    }
}

#[tokio::test]
async fn owner_observations_are_required_signed_and_refreshed_per_capture() {
    let (mut request, sample) = owner_bound_fixture("ALLOW");
    request.timeout = Duration::from_secs(4);
    let missing = Repository::new(vec![sample.clone()]);
    assert!(matches!(
        engine().evaluate(&request, &missing).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete,
            ..
        }
    ));
    assert!(sample
        .clone()
        .with_fresh_target_observation(101, 0, 5_001)
        .is_err());
    assert!(sample
        .clone()
        .with_fresh_target_observation(100, 0, 100)
        .is_err());
    assert!(sample
        .clone()
        .with_fresh_target_observation(105, 30_001, 100)
        .is_err());

    let nonce = UnifiedCaptureNonce::from_bytes([1; 16]).unwrap();
    let mut signed = sample
        .clone()
        .with_fresh_target_observation(105, 0, 1_000)
        .unwrap();
    fixture_proof(&request, &mut signed, nonce, &signing_key());
    assert!(check(
        &engine(),
        &request,
        signed.clone(),
        nonce,
        sample.capture_started_at
    )
    .is_ok());
    let mut future = sample
        .clone()
        .with_fresh_target_observation(105, 100, 1_000)
        .unwrap();
    fixture_proof(&request, &mut future, nonce, &signing_key());
    assert!(matches!(
        check(
            &engine(),
            &request,
            future,
            nonce,
            sample.capture_started_at
        ),
        Err(UnifiedPendingReason::Incomplete)
    ));
    for field in 0..3 {
        let mut tampered = signed.clone();
        let observation = tampered.target_observation.as_mut().unwrap();
        match field {
            0 => observation.valid_until += 1,
            1 => observation.started_offset_ms += 1,
            2 => observation.valid_for_ms += 1,
            _ => unreachable!(),
        }
        let engine_start = sample
            .capture_started_at
            .checked_sub(Duration::from_millis(10))
            .unwrap();
        assert!(matches!(
            check(&engine(), &request, tampered, nonce, engine_start),
            Err(UnifiedPendingReason::Incomplete)
        ));
    }
    let (mut downgraded, _) = owner_bound_fixture("ALLOW");
    downgraded.require_fresh_target_observation = false;
    assert!(matches!(
        check(
            &engine(),
            &downgraded,
            signed,
            nonce,
            sample.capture_started_at
        ),
        Err(UnifiedPendingReason::Incomplete)
    ));

    let first = sample
        .clone()
        .with_fresh_target_observation(105, 0, 500)
        .unwrap();
    let second = sample
        .clone()
        .with_fresh_target_observation(106, 0, 1_500)
        .unwrap();
    let repo = DelayBeforeSecondCapture {
        inner: Repository::new(vec![first, second]),
        count: AtomicUsize::new(0),
    };
    let decision = engine().evaluate(&request, &repo).await;
    assert!(matches!(
        decision,
        UnifiedPolicyDecision::Allow { ref validity, .. }
            if validity.valid_until() == 106
                && validity.remaining().is_some_and(|v| v <= Duration::from_millis(1_500))
    ));

    let sample = sample.with_fresh_target_observation(105, 0, 500).unwrap();
    let repo = DelayedObservationRepository {
        inner: Repository::new(vec![sample.clone(), sample]),
        capture_count: AtomicUsize::new(0),
        delayed_capture: 1,
    };
    assert!(matches!(
        engine().evaluate(&request, &repo).await,
        UnifiedPolicyDecision::Pending { .. }
    ));

    let (mut deny_request, deny) = owner_bound_fixture("DENY");
    deny_request.timeout = Duration::from_secs(4);
    let deny = deny.with_fresh_target_observation(105, 0, 500).unwrap();
    let repo = DelayedObservationRepository {
        inner: Repository::new(vec![deny.clone(), deny.clone(), deny]),
        capture_count: AtomicUsize::new(0),
        delayed_capture: 2,
    };
    assert!(matches!(
        engine().evaluate(&deny_request, &repo).await,
        UnifiedPolicyDecision::Pending { audit: Some(_), .. }
    ));
    assert_eq!(repo.inner.audit_calls.load(Ordering::SeqCst), 1);
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for DelayedObservationRepository {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let evidence = self.inner.capture(request, nonce).await?;
        if self.capture_count.fetch_add(1, Ordering::SeqCst) == self.delayed_capture {
            tokio::time::sleep(Duration::from_millis(1_150)).await;
        }
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        self.inner.persist_deny(intent).await
    }
}

#[tokio::test]
async fn delayed_final_observation_cannot_return_an_expired_allow_or_deny() {
    let mut request = request();
    request.target_valid_until = Some(101);
    request.timeout = Duration::from_secs(4);
    for (effect, delayed_capture, expected_audit) in [("ALLOW", 1, false), ("DENY", 2, true)] {
        let sample = evidence(&[effect]);
        let repository = DelayedObservationRepository {
            inner: Repository::new(vec![sample.clone(), sample.clone(), sample]),
            capture_count: AtomicUsize::new(0),
            delayed_capture,
        };
        let decision = engine().evaluate(&request, &repository).await;
        assert!(
            matches!(decision, UnifiedPolicyDecision::Pending { ref audit, .. } if audit.is_some() == expected_audit),
            "{effect} returned after its observed validity boundary: {decision:?}"
        );
    }
}

#[tokio::test]
async fn final_allow_conservatively_includes_every_time_boundary() {
    use astral_types::unified_authorization::ValidityWindow;

    for boundary in [
        "session",
        "token",
        "identity",
        "card",
        "target",
        "binding",
        "future_deny",
    ] {
        let mut request = request();
        let mut sample = if boundary == "future_deny" {
            evidence(&["ALLOW", "DENY"])
        } else {
            evidence(&["ALLOW"])
        };
        let soon = Some(ValidityWindow {
            from: None,
            until: Some(101),
        });
        match boundary {
            "session" | "token" => {
                let mut input = sample.dependencies.input().clone();
                input.session.valid_until = 101;
                if boundary == "token" {
                    input.session.token.token_expires_at = 101;
                }
                let sets = sample.dependencies.rule_sets().clone();
                sample.dependencies = CandidateDependencySnapshot::new(input, sets).unwrap();
            }
            "identity" => sample.identity_card.validity = soon,
            "card" => sample.user_card.validity = soon,
            "target" => request.target_valid_until = Some(101),
            "binding" => {
                let UnifiedLoadedRow::Loaded(row) = &mut sample.bindings[0] else {
                    unreachable!()
                };
                row.binding.validity = soon;
            }
            "future_deny" => {
                let UnifiedLoadedRow::Loaded(row) = &mut sample.bindings[1] else {
                    unreachable!()
                };
                row.binding.validity = Some(ValidityWindow {
                    from: Some(101),
                    until: None,
                });
            }
            _ => unreachable!(),
        }
        let repository = Repository::new(vec![sample.clone(), sample]);
        assert!(
            matches!(
                engine().evaluate(&request, &repository).await,
                UnifiedPolicyDecision::Pending {
                    reason: UnifiedPendingReason::Changed,
                    ..
                }
            ),
            "{boundary} must not outlive the conservative observation window"
        );
    }
}

#[tokio::test]
async fn delayed_mutation_recheck_cannot_reuse_expired_candidate() {
    let mut request = request();
    request.kind = UnifiedRequestKind::Mutation;
    request.target_valid_until = Some(102);
    request.timeout = Duration::from_secs(4);
    let sample = evidence(&["ALLOW"]);
    let probe = UnifiedMutationProbe::new(&request).unwrap();
    let repository = Repository::new(vec![sample.clone(), sample.clone()]);
    let UnifiedMutationProbeDecision::Candidate(candidate) =
        engine().evaluate(&probe, &repository).await
    else {
        panic!("fresh candidate required")
    };
    let recheck = UnifiedMutationRecheck::new(&request, &candidate).unwrap();
    let repository = DelayedObservationRepository {
        inner: Repository::new(vec![sample]),
        capture_count: AtomicUsize::new(0),
        delayed_capture: 0,
    };
    assert_eq!(
        engine().evaluate(&recheck, &repository).await,
        UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Changed)
    );
    assert!(!candidate.matches_request_at(&request, 100));
}

#[tokio::test]
async fn only_complete_unchanged_coverage_can_allow() {
    let first = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![first.clone(), first.clone()]);
    assert!(matches!(
        engine().evaluate(&request(), &repo).await,
        UnifiedPolicyDecision::Allow {
            owner_scope: OwnerScope::SelfUser,
            tenant_scope: TenantScope::SelfTenant,
            validity,
        } if validity.valid_until() == 1_000 && validity.remaining().is_some()
    ));
    let mut unknown = Repository::new(vec![first.clone()]);
    unknown.mint_fixture_proof = false;
    assert!(matches!(
        engine().evaluate(&request(), &unknown).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete,
            audit: None
        }
    ));
    let mut changed = first.clone();
    changed.publication_heads[0].commitment_hash[0] ^= 1;
    let repo = Repository::new(vec![first, changed]);
    assert!(matches!(
        engine().evaluate(&request(), &repo).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Changed,
            ..
        }
    ));
}

#[tokio::test]
async fn signed_inactive_or_expired_identity_cannot_allow() {
    let mut cases = Vec::new();
    let mut user = evidence(&["ALLOW"]);
    user.user.state = LifecycleState::Disabled;
    cases.push(user);
    let mut tenant = evidence(&["ALLOW"]);
    tenant.tenant.state = LifecycleState::Disabled;
    cases.push(tenant);
    let mut identity = evidence(&["ALLOW"]);
    identity.identity_card.state = LifecycleState::Revoked;
    cases.push(identity);
    let mut expired = evidence(&["ALLOW"]);
    expired.identity_card.validity = Some(astral_types::unified_authorization::ValidityWindow {
        from: None,
        until: Some(expired.observed_at),
    });
    cases.push(expired);
    for value in cases {
        let repo = Repository::new(vec![value]);
        assert!(matches!(
            engine().evaluate(&request(), &repo).await,
            UnifiedPolicyDecision::Pending {
                reason: UnifiedPendingReason::Incomplete,
                ..
            }
        ));
    }
}

#[tokio::test]
async fn mutation_never_allows_without_a_same_transaction_guard() {
    let facts = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![facts.clone(), facts]);
    let mut request = request();
    request.kind = UnifiedRequestKind::Mutation;
    assert!(matches!(
        engine().evaluate(&request, &repo).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::CommitGuardUnavailable,
            audit: None
        }
    ));
}

#[tokio::test]
async fn mutation_probe_only_returns_a_bound_expiring_candidate() {
    assert!(UnifiedMutationProbe::new(&request()).is_err());
    let mut request = request();
    request.kind = UnifiedRequestKind::Mutation;
    let mut facts = evidence(&["ALLOW"]);
    facts.identity_card.validity = Some(astral_types::unified_authorization::ValidityWindow {
        from: None,
        until: Some(125),
    });
    let repo = Repository::new(vec![facts.clone(), facts.clone()]);
    let probe = UnifiedMutationProbe::new(&request).unwrap();
    let UnifiedMutationProbeDecision::Candidate(candidate) = engine().evaluate(&probe, &repo).await
    else {
        panic!("complete matching facts should yield a non-authorizing candidate");
    };
    assert_eq!(candidate.request_digest(), request.request_digest());
    assert_ne!(candidate.evidence_digest(), &[0; 32]);
    assert_eq!(candidate.observed_at(), 100);
    assert_eq!(candidate.valid_until(), 125);
    assert_eq!(candidate.owner_scope(), OwnerScope::SelfUser);
    assert_eq!(candidate.tenant_scope(), TenantScope::SelfTenant);
    assert!(candidate.matches_request_at(&request, 124));
    assert!(!candidate.matches_request_at(&request, 125));
    assert!(!candidate.matches_request_at(&request, 99));
    let mut other = self::request();
    other.kind = UnifiedRequestKind::Mutation;
    other.request_digest[0] ^= 1;
    assert!(!candidate.matches_request_at(&other, 124));
    other.request_digest = *request.request_digest();
    other.resource = "different".into();
    assert!(!candidate.matches_request_at(&other, 124));

    let mut unsigned = Repository::new(vec![facts.clone()]);
    unsigned.mint_fixture_proof = false;
    assert!(matches!(
        engine().evaluate(&probe, &unsigned).await,
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete,
            ..
        })
    ));
    let mut changed = facts.clone();
    changed.publication_heads[0].commitment_hash[0] ^= 1;
    let repo = Repository::new(vec![facts, changed]);
    assert!(matches!(
        engine().evaluate(&probe, &repo).await,
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Changed,
            ..
        })
    ));
}

#[tokio::test]
async fn mutation_probe_preserves_deny_precedence_and_audit() {
    let mut request = request();
    request.kind = UnifiedRequestKind::Mutation;
    let facts = evidence(&["ALLOW", "DENY"]);
    let repo = Repository::new(vec![facts.clone(), facts.clone(), facts]);
    let probe = UnifiedMutationProbe::new(&request).unwrap();
    assert!(matches!(
        engine().evaluate(&probe, &repo).await,
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Deny {
            reason: UnifiedDenyReason::MatchingDeny,
            ..
        })
    ));
    assert_eq!(repo.audit_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn metadata_recheck_never_promotes_headers_to_initial_authority() {
    let facts = evidence(&["ALLOW"]);
    let header = metadata_only(facts.clone());
    let repo = Repository::new(vec![header.clone()]);
    assert!(matches!(
        engine().evaluate(&request(), &repo).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete,
            ..
        }
    ));
    assert_eq!(
        *repo.reads_requested.lock().unwrap(),
        [RuleVersionRead::Full]
    );

    for field in ["version", "timestamp", "hash", "missing", "set"] {
        let mut changed = header.clone();
        let UnifiedLoadedRow::Loaded(binding) = &mut changed.bindings[0] else {
            unreachable!()
        };
        let value = binding.metadata.as_mut().unwrap();
        match field {
            "version" => value.version.push(1),
            "timestamp" => value.timestamp.push(1),
            "hash" => value.hash[0] ^= 1,
            "set" => value.rule_set_id = id(99),
            "missing" => binding.metadata = None,
            _ => unreachable!(),
        }
        let repo = Repository::new(vec![facts.clone(), changed, facts.clone()]);
        assert!(
            matches!(
                engine().evaluate(&request(), &repo).await,
                UnifiedPolicyDecision::Pending { .. }
            ),
            "{field}"
        );
        assert_eq!(
            *repo.reads_requested.lock().unwrap(),
            [RuleVersionRead::Full, RuleVersionRead::Metadata]
        );
        assert_eq!(repo.reads.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn decision_proof_matches_once_and_stops_at_future_deny_without_rematching() {
    let mut request = request();
    request.kind = UnifiedRequestKind::Mutation;
    let mut facts = evidence(&["ALLOW", "DENY"]);
    let UnifiedLoadedRow::Loaded(deny) = &mut facts.bindings[1] else {
        unreachable!()
    };
    deny.binding.validity = Some(astral_types::unified_authorization::ValidityWindow {
        from: Some(120),
        until: None,
    });
    let before = MATCH_CALLS.get();
    let repo = Repository::new(vec![facts.clone(), facts.clone()]);
    let probe = UnifiedMutationProbe::new(&request).unwrap();
    let UnifiedMutationProbeDecision::Candidate(candidate) = engine().evaluate(&probe, &repo).await
    else {
        panic!("expected a candidate before DENY starts")
    };
    assert_eq!(candidate.valid_until(), 120);
    assert_eq!(
        *repo.reads_requested.lock().unwrap(),
        [RuleVersionRead::Full, RuleVersionRead::Metadata]
    );
    let recheck = UnifiedMutationRecheck::new(&request, &candidate).unwrap();
    for (time, expected) in [
        (101, UnifiedMutationRecheckDecision::Unchanged),
        (
            99,
            UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Changed),
        ),
        (
            120,
            UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Changed),
        ),
    ] {
        facts.observed_at = time;
        let repo = Repository::new(vec![facts.clone()]);
        assert_eq!(engine().evaluate(&recheck, &repo).await, expected);
        assert_eq!(
            *repo.reads_requested.lock().unwrap(),
            [RuleVersionRead::Metadata]
        );
        assert!(repo.reads.lock().unwrap().is_empty());
    }
    assert_eq!(MATCH_CALLS.get() - before, 1);
}

#[tokio::test]
async fn decision_proof_rejects_changed_content_confirmation_and_new_deny() {
    let facts = evidence(&["ALLOW"]);
    let mut confirmation = facts.clone();
    let UnifiedLoadedRow::Loaded(row) = &mut confirmation.bindings[0] else {
        unreachable!()
    };
    row.binding_confirmations.as_mut().unwrap()[0].confirmed_at = b"2".to_vec();
    for changed in [
        confirmation,
        evidence(&["DENY"]),
        evidence(&["ALLOW", "DENY"]),
    ] {
        let before = MATCH_CALLS.get();
        let repo = Repository::new(vec![facts.clone(), changed]);
        assert!(matches!(
            engine().evaluate(&request(), &repo).await,
            UnifiedPolicyDecision::Pending {
                reason: UnifiedPendingReason::Changed,
                ..
            }
        ));
        assert_eq!(MATCH_CALLS.get() - before, 1);
        assert_eq!(repo.audit_calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn mutation_recheck_rejects_changed_unsigned_or_expired_state() {
    let mut request = request();
    request.kind = UnifiedRequestKind::Mutation;
    let mut facts = evidence(&["ALLOW"]);
    facts.identity_card.validity = Some(astral_types::unified_authorization::ValidityWindow {
        from: None,
        until: Some(125),
    });
    let probe = UnifiedMutationProbe::new(&request).unwrap();
    let repo = Repository::new(vec![facts.clone(), facts.clone()]);
    let UnifiedMutationProbeDecision::Candidate(candidate) = engine().evaluate(&probe, &repo).await
    else {
        panic!("candidate required")
    };
    let recheck = UnifiedMutationRecheck::new(&request, &candidate).unwrap();
    let repo = Repository::new(vec![facts.clone()]);
    assert_eq!(
        engine().evaluate(&recheck, &repo).await,
        UnifiedMutationRecheckDecision::Unchanged
    );
    let mut changed = facts.clone();
    changed.publication_heads[0].commitment_hash[0] ^= 1;
    let repo = Repository::new(vec![changed]);
    assert_eq!(
        engine().evaluate(&recheck, &repo).await,
        UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Changed)
    );
    let mut unsigned = Repository::new(vec![facts.clone()]);
    unsigned.mint_fixture_proof = false;
    assert_eq!(
        engine().evaluate(&recheck, &unsigned).await,
        UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Incomplete)
    );
    let mut expired = facts;
    expired.observed_at = 125;
    let repo = Repository::new(vec![expired]);
    assert_eq!(
        engine().evaluate(&recheck, &repo).await,
        UnifiedMutationRecheckDecision::Pending(UnifiedPendingReason::Incomplete)
    );
}

#[tokio::test]
async fn deny_from_any_branch_requires_durable_audit_and_post_audit_recheck() {
    let before = MATCH_CALLS.get();
    let facts = evidence(&["ALLOW", "DENY"]);
    let repo = Repository::new(vec![facts.clone(), facts.clone(), facts]);
    assert!(matches!(
        engine().evaluate(&request(), &repo).await,
        UnifiedPolicyDecision::Deny {
            reason: UnifiedDenyReason::MatchingDeny,
            audit_id,
            validity,
        } if audit_id == id(90) && validity.remaining().is_some()
    ));
    assert_eq!(repo.audit_calls.load(Ordering::SeqCst), 1);
    assert!(repo.reads.lock().unwrap().is_empty());
    assert_eq!(
        *repo.reads_requested.lock().unwrap(),
        [
            RuleVersionRead::Full,
            RuleVersionRead::Metadata,
            RuleVersionRead::Metadata
        ]
    );
    assert_eq!(MATCH_CALLS.get() - before, 1);
}

#[tokio::test]
async fn missing_allow_is_audited_but_unknown_audit_never_returns_deny() {
    let facts = evidence(&["ALLOW"]);
    let mut request = request();
    request.action = "write".into();
    let repo = Repository::new(vec![facts.clone(), facts.clone(), facts.clone()]);
    assert!(matches!(
        engine().evaluate(&request, &repo).await,
        UnifiedPolicyDecision::Deny {
            reason: UnifiedDenyReason::NoMatchingAllow,
            ..
        }
    ));
    let mut repo = Repository::new(vec![facts.clone(), facts]);
    repo.fail_audit = true;
    match engine().evaluate(&request, &repo).await {
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::AuditUnknown,
            audit: Some(intent),
        } => {
            assert_eq!(intent.audit_id, id(90));
            assert_eq!(intent.reason, UnifiedDenyReason::NoMatchingAllow);
            assert_eq!(intent.request_digest, [5; 32]);
        }
        _ => panic!("audit failure must preserve its reconciliation identity"),
    }
}

#[tokio::test]
async fn changes_after_audit_and_timed_out_audit_return_pending_with_intent() {
    let facts = evidence(&["DENY"]);
    let mut changed = facts.clone();
    changed.publication_heads[0].commitment_hash[0] ^= 1;
    let repo = Repository::new(vec![facts.clone(), facts.clone(), changed]);
    assert!(matches!(
        engine().evaluate(&request(), &repo).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Changed,
            audit: Some(_)
        }
    ));
    let mut repo = Repository::new(vec![facts.clone(), facts]);
    repo.audit_delay = Duration::from_millis(100);
    let mut request = request();
    request.timeout = Duration::from_millis(10);
    assert!(matches!(
        engine().evaluate(&request, &repo).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::AuditUnknown,
            audit: Some(_)
        }
    ));
}

#[test]
fn proof_cannot_be_reused_for_another_observation() {
    let mut facts = evidence(&["ALLOW"]);
    let engine_started = facts.capture_started_at;
    let nonce = UnifiedCaptureNonce::from_bytes([1; 16]).unwrap();
    fixture_proof(&request(), &mut facts, nonce, &signing_key());
    assert!(check(&engine(), &request(), facts.clone(), nonce, engine_started).is_ok());
    let mut other_time = facts.clone();
    other_time.observed_at += 1;
    assert!(matches!(
        check(&engine(), &request(), other_time, nonce, engine_started),
        Err(UnifiedPendingReason::Incomplete)
    ));
    let mut different_rules = facts.clone();
    different_rules.bindings[0] = binding(10, "DENY");
    assert!(matches!(
        check(
            &engine(),
            &request(),
            different_rules,
            nonce,
            engine_started
        ),
        Err(UnifiedPendingReason::Incomplete)
    ));
    let mut different_kind = request();
    different_kind.kind = UnifiedRequestKind::Mutation;
    assert!(matches!(
        check(
            &engine(),
            &different_kind,
            facts.clone(),
            nonce,
            engine_started
        ),
        Err(UnifiedPendingReason::Incomplete)
    ));
    let mut different_request = request();
    different_request.action = "write".into();
    assert!(matches!(
        check(
            &engine(),
            &different_request,
            facts.clone(),
            nonce,
            engine_started
        ),
        Err(UnifiedPendingReason::Incomplete)
    ));
    let other_nonce = UnifiedCaptureNonce::from_bytes([2; 16]).unwrap();
    assert!(matches!(
        check(&engine(), &request(), facts, other_nonce, engine_started),
        Err(UnifiedPendingReason::Incomplete)
    ));
}

#[tokio::test]
async fn unpinned_signers_and_replayed_challenges_cannot_authorize() {
    let facts = evidence(&["ALLOW"]);
    let mut wrong_key = Repository::new(vec![facts.clone()]);
    wrong_key.signing_seed = [43; 32];
    assert!(matches!(
        engine().evaluate(&request(), &wrong_key).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete,
            ..
        }
    ));
    let mut replay = Repository::new(vec![facts.clone()]);
    // This byte sequence cannot be a UUID v4 challenge generated by the engine.
    replay.fixed_nonce = Some(UnifiedCaptureNonce::from_bytes([1; 16]).unwrap());
    assert!(matches!(
        engine().evaluate(&request(), &replay).await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete,
            ..
        }
    ));
    let unconfigured = Repository::new(vec![facts]);
    assert!(matches!(
        PolicyEngine::new()
            .evaluate(&request(), &unconfigured)
            .await,
        UnifiedPolicyDecision::Pending {
            reason: UnifiedPendingReason::Incomplete,
            ..
        }
    ));
    assert!(UnifiedCaptureNonce::from_bytes([0; 16]).is_err());
    assert!(PolicyEngine::new_with_unified_authority([0; 32]).is_err());
}

#[tokio::test]
async fn locked_read_matches_once_and_requires_fresh_target_at_each_checkpoint() {
    let (request, sample) = owner_bound_fixture("ALLOW");
    let probe = UnifiedLockedReadProbe::new(&request).unwrap();
    let facts = sample
        .clone()
        .with_fresh_target_observation(104, 0, 4000)
        .unwrap();
    let before = MATCH_CALLS.get();
    let repo = Repository::new(vec![facts.clone(), facts.clone(), facts.clone(), sample]);
    let read = engine().evaluate(&probe, &repo).await.unwrap();
    let original = read.validity().clone();
    assert_eq!(engine().evaluate(&read, &repo).await, Ok(()));
    assert_eq!(read.validity(), &original);
    assert!(engine().evaluate(&read, &repo).await.is_err());
    assert_eq!(
        *repo.reads_requested.lock().unwrap(),
        [
            RuleVersionRead::Full,
            RuleVersionRead::Metadata,
            RuleVersionRead::Metadata,
            RuleVersionRead::Metadata,
        ]
    );
    assert_eq!(MATCH_CALLS.get() - before, 1);
}

#[tokio::test]
async fn locked_read_rejects_new_version_unsigned_or_expired_evidence() {
    let request = request();
    let probe = UnifiedLockedReadProbe::new(&request).unwrap();
    let facts = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![facts.clone(), facts.clone()]);
    let read = engine().evaluate(&probe, &repo).await.unwrap();
    let mut changed = metadata_only(facts.clone());
    let UnifiedLoadedRow::Loaded(binding) = &mut changed.bindings[0] else {
        unreachable!()
    };
    binding.metadata.as_mut().unwrap().version.push(1);
    let mut unsigned = Repository::new(vec![facts.clone()]);
    unsigned.mint_fixture_proof = false;
    let mut expired = facts;
    expired.observed_at = read.validity().valid_until;
    for repo in [
        Repository::new(vec![changed]),
        unsigned,
        Repository::new(vec![expired]),
    ] {
        assert!(engine().evaluate(&read, &repo).await.is_err());
        assert_eq!(
            *repo.reads_requested.lock().unwrap(),
            [RuleVersionRead::Metadata]
        );
    }
}

#[tokio::test]
async fn locked_read_retains_original_fence_and_cannot_authorize_mutations_or_denials() {
    use crate::unified_request_fence::LocalFenceScope;
    let mut mutation = request();
    mutation.kind = UnifiedRequestKind::Mutation;
    assert!(UnifiedLockedReadProbe::new(&mutation).is_err());
    let request = request();
    let probe = UnifiedLockedReadProbe::new(&request).unwrap();
    let deny = evidence(&["DENY"]);
    let repo = Repository::new(vec![deny.clone(), deny.clone(), deny]);
    assert!(
        matches!(engine().evaluate(&probe, &repo).await, Err(decision) if matches!(*decision, UnifiedPolicyDecision::Deny { .. }))
    );
    let fence = ready_local_fence();
    let engine = engine().with_unified_local_fence(fence.clone());
    let facts = evidence(&["ALLOW"]);
    let repo = Repository::new(vec![facts.clone(), facts.clone(), facts]);
    let read = engine.evaluate(&probe, &repo).await.unwrap();
    fence
        .begin(
            id(91),
            [42; 32],
            &[LocalFenceScope::Card {
                tenant: id(4),
                card: id(3),
            }],
        )
        .unwrap();
    fence
        .finish_after_external_reconciliation(id(91), [42; 32])
        .unwrap();
    assert_eq!(
        engine.evaluate(&read, &repo).await,
        Err(UnifiedPendingReason::Changed)
    );
    assert_eq!(repo.reads.lock().unwrap().len(), 1);
}

mod indexed;
