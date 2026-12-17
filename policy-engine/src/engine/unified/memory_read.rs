//! One deployment-owned read scope. A publisher must authenticate the
//! complete committed image, writer epoch, witness and external read lease.
//! Local fence continuity alone never establishes those facts.
use super::*;
use crate::unified_request_fence::{LeaseDeadline, MemoryCheckpoint, MemoryStamp};
use crate::unified_rules::CandidateTokenSession;
use arc_swap::ArcSwap;
use ed25519_dalek::{Signer, SigningKey};
use std::sync::Weak;
use std::time::{SystemTime, UNIX_EPOCH};

type Error = UnifiedPolicyRepositoryError;
type Slot = ArcSwap<Generation>;

#[derive(Default)]
struct Generation {
    epoch: u64,
    revision: u64,
    image: Option<Image>,
}

struct Image {
    verified_by: [u8; 32],
    scope: UnifiedPolicyRequest,
    metadata: UnifiedPolicyEvidence,
    fact_digest: [u8; 32],
    stamp: MemoryStamp,
    deadline: ArcSwap<LeaseDeadline>,
    clock: (Instant, Duration),
}

fn wall() -> Option<Duration> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok()
}

impl Image {
    fn resident(&self, index: &UnifiedRuleIndex) -> bool {
        self.metadata.publication_heads.iter().all(|head| {
            head.scope.kind == PublicationScopeKind::CardBindings || index.resident(head)
        })
    }

    fn now(&self) -> Option<i64> {
        let elapsed = self.clock.0.elapsed();
        let time = wall()?;
        if time < self.clock.1
            || time.abs_diff(self.clock.1.checked_add(elapsed)?) > Duration::from_millis(100)
        {
            return None;
        }
        i64::try_from(time.as_secs())
            .ok()
            .filter(|v| *v >= self.metadata.observed_at)
    }

    fn matches(&self, request: &UnifiedPolicyRequest, token: CandidateTokenSession) -> bool {
        self.metadata.dependencies.input().session.token == token && self.matches_scope(request)
    }

    fn matches_scope(&self, request: &UnifiedPolicyRequest) -> bool {
        let scope = &self.scope;
        request.kind == UnifiedRequestKind::Read
            && request.identity == scope.identity
            && request.resource == scope.resource
            && request.action == scope.action
            && request.target == scope.target
            && request.target_dependency == scope.target_dependency
            && request.additional_read_set == scope.additional_read_set
            && request.target_valid_until == scope.target_valid_until
            && !request.require_fresh_target_observation
    }
}

/// A single bounded slot, never a global cache. Do not expose its writer to
/// request handlers or message transports. Eviction must drop the slot owner.
pub struct UnifiedMemoryReadSlot {
    slot: Arc<Slot>,
    fence: Arc<LocalRequestFence>,
    signer: Arc<SigningKey>,
    index: Arc<UnifiedRuleIndex>,
}

/// Single-use optimistic publisher. Start before acquiring the complete
/// verified image. A concurrent publisher or invalidation wins over stale work.
pub struct UnifiedMemoryInstall<'a> {
    owner: &'a UnifiedMemoryReadSlot,
    prior: Weak<Generation>,
    checkpoint: MemoryCheckpoint,
    challenge: UnifiedCaptureNonce,
    epoch: u64,
    revision: u64,
    deadline: Instant,
}

impl UnifiedMemoryReadSlot {
    pub fn new(
        fence: Arc<LocalRequestFence>,
        signer: Arc<SigningKey>,
        index: Arc<UnifiedRuleIndex>,
    ) -> Self {
        Self {
            slot: Arc::new(ArcSwap::from_pointee(Generation::default())),
            fence,
            signer,
            index,
        }
    }

    /// Only full verified baselines may cross a writer epoch. Within an epoch
    /// require the exact successor. A duplicate does not extend the deadline.
    pub fn begin_install(
        &self,
        epoch: u64,
        revision: u64,
        deadline: Instant,
    ) -> Result<UnifiedMemoryInstall<'_>, Error> {
        let started = Instant::now();
        let prior = self.slot.load_full();
        if epoch == 0
            || revision == 0
            || epoch < prior.epoch
            || (epoch == prior.epoch && prior.revision.checked_add(1) != Some(revision))
            || deadline <= started
            || deadline.duration_since(started) > MAX_TIMEOUT
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let checkpoint = self
            .fence
            .memory_checkpoint()
            .ok_or(UnifiedPolicyRepositoryError)?;
        Ok(UnifiedMemoryInstall {
            owner: self,
            prior: Arc::downgrade(&prior),
            checkpoint,
            challenge: UnifiedCaptureNonce {
                bytes: *uuid::Uuid::new_v4().as_bytes(),
                started_at: started,
            },
            epoch,
            revision,
            deadline,
        })
    }

    /// A narrow scheduling hint for coalescing misses during publication.
    /// Does not retain the old image or its active reader group.
    pub fn pending_publication(&self) -> Option<crate::unified_request_fence::PendingPublication> {
        let current = self.slot.load();
        self.fence
            .pending_publication(&current.image.as_ref()?.stamp)
    }

    /// For bounded background refresh and eviction only. A deadline alone
    /// must never be used as an authorization decision.
    pub fn refresh_deadline(&self) -> Option<Instant> {
        let current = self.slot.load();
        let image = current.image.as_ref()?;
        self.fence.memory_service_deadline(&image.stamp)?;
        let deadline = image.deadline.load().current();
        let now = image.now()?;
        let session = &image.metadata.dependencies.input().session;
        (Instant::now() < deadline
            && now < session.valid_until
            && now < session.token.token_expires_at
            && image.resident(&self.index))
        .then_some(deadline)
    }

    /// Caller is the trusted partition publisher. It must have independently
    /// reverified the exact writer, membership, session and witnessed prefix.
    /// Advancing a deadline does not replace the image or prolong any response
    /// that started under its old limit. A gap always requires a new baseline.
    pub fn renew_verified(
        &self,
        epoch: u64,
        revision: u64,
        previous: Instant,
        until: Instant,
    ) -> Result<Instant, Error> {
        let current = self.slot.load_full();
        let image = current.image.as_ref().ok_or(UnifiedPolicyRepositoryError)?;
        let old = image.deadline.load_full();
        let now = Instant::now();
        if current.epoch != epoch
            || current.revision != revision
            || old.confirmed() != Some(previous)
            || previous <= now
            || until <= previous
            || until.duration_since(now) > MAX_TIMEOUT
            || self.refresh_deadline() != Some(previous)
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let service = self
            .fence
            .memory_service_deadline(&image.stamp)
            .ok_or(UnifiedPolicyRepositoryError)?;
        let deadline = until.min(service);
        if deadline <= previous || Instant::now() >= previous {
            return Err(UnifiedPolicyRepositoryError);
        }
        let lease = Arc::new(LeaseDeadline::pending(previous));
        let prior = image.deadline.compare_and_swap(&old, lease.clone());
        if !Arc::ptr_eq(&prior, &old) || !Arc::ptr_eq(&self.slot.load(), &current) {
            return Err(UnifiedPolicyRepositoryError);
        }
        if self.fence.memory_service_deadline(&image.stamp).is_none() || !lease.confirm(deadline) {
            self.slot.compare_and_swap(
                &current,
                Arc::new(Generation {
                    epoch,
                    revision,
                    image: None,
                }),
            );
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(deadline)
    }

    /// Withdraw the image immediately, retaining its high-water mark.
    pub fn invalidate(&self) {
        self.slot.rcu(|prior| {
            Arc::new(Generation {
                epoch: prior.epoch,
                revision: prior.revision,
                image: None,
            })
        });
    }

    fn guard(&self, generation: &Arc<Generation>, image: &Image) -> ReadGuard {
        ReadGuard {
            deadline: image.deadline.load().current(),
            slot: Arc::downgrade(&self.slot),
            generation: Arc::downgrade(generation),
            fence: Arc::downgrade(&self.fence),
            index: Arc::downgrade(&self.index),
        }
    }

    /// The authenticated transport supplies the exact session and request.
    /// Only durable denial audit is delegated. No read miss calls the adapter.
    pub async fn evaluate_read<R: UnifiedPolicyRepository>(
        &self,
        engine: &PolicyEngine,
        request: &UnifiedPolicyRequest,
        token: CandidateTokenSession,
        audit: &R,
    ) -> UnifiedPolicyDecision {
        let generation = self.slot.load_full();
        let Some(image) = generation.image.as_ref() else {
            return pending(UnifiedPendingReason::Unavailable, None);
        };
        let guard = self.guard(&generation, image);
        let deadline = guard.deadline;
        if !guard.owned_by(engine, image) || !guard.current() || !image.matches(request, token) {
            return pending(UnifiedPendingReason::Changed, None);
        }
        let reader = Reader::new(&guard, audit, request, image);
        drop(generation);
        let mut decision = engine.evaluate(request, &reader).await;
        match &mut decision {
            UnifiedPolicyDecision::Allow { validity, .. }
            | UnifiedPolicyDecision::Deny { validity, .. } => {
                validity.deadline = validity.deadline.min(deadline);
                validity.memory = Some(guard);
                if validity.remaining().is_none() {
                    return pending(UnifiedPendingReason::Changed, None);
                }
            }
            UnifiedPolicyDecision::Pending { .. } => {}
        }
        decision
    }
}

impl UnifiedMemoryInstall<'_> {
    /// Intersect the pre-load deadline with the observation that closed the
    /// capture. A faster second observation may never extend this install.
    pub fn limit_deadline(&mut self, observed: Instant) {
        self.deadline = self.deadline.min(observed);
    }

    /// The caller owns the distributed proof. Accept only a new full capture,
    /// never a signed observation from a different challenge.
    pub fn publish(
        self,
        scope: &UnifiedPolicyRequest,
        mut facts: UnifiedPolicyEvidence,
    ) -> Result<(), Error> {
        let input = facts.dependencies.input();
        if scope.kind != UnifiedRequestKind::Read
            || scope.require_fresh_target_observation
            || facts.capture_started_at < self.challenge.started_at
            || facts.capture_started_at > Instant::now()
            || facts.target_observation.is_some()
            || facts.source_clock_offset_ms.is_some()
            || !matches!(facts.coverage, UnifiedEvidenceCoverage::Unknown)
            || facts.bindings.len() > MAX_BINDINGS
            || facts.publication_heads.len() > MAX_BINDINGS + 1
            || input.identity != scope.identity
            || input.target != scope.target_dependency
            || input.request_digest != scope.request_digest
            || facts.authority_digest == [0; 32]
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        // The authority and verifier both order heads by scope. Do this once
        // before sealing the scope list. The verifier still rejects duplicates.
        facts.publication_heads.sort_unstable_by_key(scope_key);
        let stamp = self
            .owner
            .fence
            .seal_memory(self.checkpoint, &read_scopes(scope, &facts))
            .ok_or(UnifiedPolicyRepositoryError)?;
        // Validate the signed snapshot through the ordinary verifier. Cold
        // versions enter the shared rule index once. Warm captures supply only
        // metadata and must resolve to the very same verified publication.
        let engine =
            PolicyEngine::new_with_unified_authority(self.owner.signer.verifying_key().to_bytes())
                .map_err(|_| UnifiedPolicyRepositoryError)?
                .with_unified_rule_index(self.owner.index.clone());
        let message = unified_authority_attestation_message(scope, &facts, self.challenge)?;
        let proof =
            UnifiedAuthorityProof::from_signature(self.owner.signer.sign(&message).to_bytes());
        check_capture(
            &engine,
            scope,
            facts.clone().with_authority_proof(proof),
            self.challenge,
            self.challenge.started_at,
            None,
        )
        .map_err(|_| UnifiedPolicyRepositoryError)?;
        for row in &mut facts.bindings {
            let UnifiedLoadedRow::Loaded(binding) = row else {
                return Err(UnifiedPolicyRepositoryError);
            };
            if let Some(version) = binding.version.take() {
                binding.metadata = Some(RuleSetVersionMetadata {
                    rule_set_id: binding.binding.rule_set_id,
                    version: version.version().to_vec(),
                    timestamp: version.timestamp().to_vec(),
                    hash: *version.hash(),
                });
            }
        }
        let clock = (Instant::now(), wall().ok_or(UnifiedPolicyRepositoryError)?);
        let deadline = self.deadline.min(stamp.deadline);
        let image = Image {
            // The full installation just passed check_capture using this
            // exact pinned key and a fresh Ed25519 challenge.
            verified_by: self.owner.signer.verifying_key().to_bytes(),
            scope: scope.clone(),
            fact_digest: fact_commitment::hash(&facts),
            metadata: facts,
            stamp,
            deadline: ArcSwap::from_pointee(LeaseDeadline::initial(deadline)),
            clock,
        };
        if image
            .now()
            .is_none_or(|v| v.abs_diff(image.metadata.observed_at) > 1)
            || Instant::now() >= deadline
            || self
                .owner
                .fence
                .memory_service_deadline(&image.stamp)
                .is_none()
            || !image.resident(&self.owner.index)
        {
            return Err(UnifiedPolicyRepositoryError);
        }
        let next = Arc::new(Generation {
            epoch: self.epoch,
            revision: self.revision,
            image: Some(image),
        });
        let prior = self.prior.upgrade().ok_or(UnifiedPolicyRepositoryError)?;
        let old = self.owner.slot.compare_and_swap(&prior, next);
        if !Arc::ptr_eq(&old, &prior) {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(super) struct ReadGuard {
    deadline: Instant,
    slot: Weak<Slot>,
    generation: Weak<Generation>,
    fence: Weak<LocalRequestFence>,
    index: Weak<UnifiedRuleIndex>,
}
impl PartialEq for ReadGuard {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline
            && self.slot.ptr_eq(&other.slot)
            && self.generation.ptr_eq(&other.generation)
            && self.index.ptr_eq(&other.index)
            && self.fence.ptr_eq(&other.fence)
    }
}
impl Eq for ReadGuard {}
impl ReadGuard {
    #[cfg(test)]
    pub(super) async fn capture_for_test(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
        audit: &impl UnifiedPolicyRepository,
    ) -> Result<UnifiedPolicyEvidence, Error> {
        let generation = self
            .generation
            .upgrade()
            .ok_or(UnifiedPolicyRepositoryError)?;
        let image = generation
            .image
            .as_ref()
            .ok_or(UnifiedPolicyRepositoryError)?;
        let reader = Reader::new(self, audit, request, image);
        drop(generation);
        reader.capture(request, nonce).await
    }

    fn owned_by(&self, engine: &PolicyEngine, image: &Image) -> bool {
        engine.unified_owned_fence.is_none()
            && engine
                .unified_authority_key
                .as_ref()
                .is_some_and(|key| key.as_bytes() == &image.verified_by)
            && engine
                .unified_local_fence
                .as_ref()
                .is_some_and(|f| std::ptr::eq(self.fence.as_ptr(), Arc::as_ptr(f)))
            && engine
                .unified_rule_index
                .as_ref()
                .is_some_and(|i| std::ptr::eq(self.index.as_ptr(), Arc::as_ptr(i)))
    }

    pub(super) fn current(&self) -> bool {
        let (Some(slot), Some(generation), Some(fence), Some(index)) = (
            self.slot.upgrade(),
            self.generation.upgrade(),
            self.fence.upgrade(),
            self.index.upgrade(),
        ) else {
            return false;
        };
        generation.image.as_ref().is_some_and(|image| {
            fence.memory_service_deadline(&image.stamp).is_some()
                && image.now().is_some()
                && image.resident(&index)
                && Instant::now() < self.deadline
        }) && Arc::ptr_eq(&slot.load(), &generation)
    }
}

/// This private capability cannot be constructed from bytes, a cache key or
/// a caller assertion. Its weak references must still identify the signed
/// installation in this engine. Both observations bind their own challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ResidentProof {
    message: [u8; 32],
    guard: ReadGuard,
}

impl ResidentProof {
    pub(super) fn observe(
        &self,
        fence: &LocalRequestFence,
        scopes: &[LocalFenceScope],
    ) -> Result<LocalFenceObservation, crate::unified_request_fence::LocalFenceError> {
        use crate::unified_request_fence::LocalFenceError::Changed;
        let generation = self.guard.generation.upgrade().ok_or(Changed)?;
        let image = generation.image.as_ref().ok_or(Changed)?;
        let observed = fence.observe_memory(&image.stamp, scopes)?;
        self.guard.current().then_some(observed).ok_or(Changed)
    }

    pub(super) fn verifies(
        &self,
        engine: &PolicyEngine,
        request: &UnifiedPolicyRequest,
        token: CandidateTokenSession,
        message: &[u8; 32],
    ) -> bool {
        if self.message != *message || !self.guard.current() {
            return false;
        }
        self.guard.generation.upgrade().is_some_and(|generation| {
            generation.image.as_ref().is_some_and(|image| {
                self.guard.owned_by(engine, image) && image.matches(request, token)
            })
        })
    }
}

struct Reader<'a, R> {
    guard: &'a ReadGuard,
    audit: &'a R,
    request_digest: [u8; 32],
    prefix: Sha256,
}

impl<'a, R> Reader<'a, R> {
    fn new(
        guard: &'a ReadGuard,
        audit: &'a R,
        request: &UnifiedPolicyRequest,
        image: &Image,
    ) -> Self {
        let request_digest = request.request_digest;
        let inputs = DecisionInputs {
            facts: image.fact_digest,
            dependencies: image
                .metadata
                .dependencies
                .commitment_for_request(&request_digest),
        };
        Self {
            guard,
            audit,
            request_digest,
            prefix: authority_prefix(request, &image.metadata, &inputs),
        }
    }
}

#[async_trait::async_trait]
impl<R: UnifiedPolicyRepository> UnifiedPolicyRepository for Reader<'_, R> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, Error> {
        let started = Instant::now();
        if !self.guard.current() {
            return Err(UnifiedPolicyRepositoryError);
        }
        let generation = self
            .guard
            .generation
            .upgrade()
            .ok_or(UnifiedPolicyRepositoryError)?;
        let image = generation
            .image
            .as_ref()
            .ok_or(UnifiedPolicyRepositoryError)?;
        if request.request_digest != self.request_digest || !image.matches_scope(request) {
            return Err(UnifiedPolicyRepositoryError);
        }
        let mut evidence = image.metadata.clone();
        evidence.observed_at = image.now().ok_or(UnifiedPolicyRepositoryError)?;
        evidence.capture_started_at = started;
        // The metadata is already an owned copy. Bind the new digest once
        // without rebuilding the validated per-rule dependency map.
        evidence.dependencies = evidence.dependencies.for_request(request.request_digest);
        // Only immutable inputs of this request were prepared. Bind a fresh
        // observation and challenge every time, including after denial audit.
        // check_capture independently hashes all actual fields on every read.
        let binding = finish_authority_binding(
            self.prefix.clone(),
            &evidence,
            evidence.publication_heads.iter(),
        );
        let message = attestation_message(binding, nonce);
        let proof = UnifiedAuthorityProof(ProofOrigin::Resident(ResidentProof {
            message,
            guard: self.guard.clone(),
        }));
        if !self.guard.current() {
            return Err(UnifiedPolicyRepositoryError);
        }
        Ok(evidence.with_authority_proof(proof))
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, Error> {
        if !self.guard.current() {
            return Err(UnifiedPolicyRepositoryError);
        }
        self.audit.persist_deny(intent).await
    }
}
