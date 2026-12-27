//! Shared final observation for actions on the same locked writer.
//! Each action still needs a fresh engine recheck, complete owner-provided
//! coverage, and its original locks. This cannot authorize or commit a write.
use super::{
    pending, request_scope, sealed, CandidateDependencySnapshot, CaptureOrigin, DecisionInputs,
    EvaluationResult, GroupFailure, PolicyEngine, PolicyInput, RequiredActions, RuleVersionRead,
    UnifiedAuthorityProof, UnifiedCaptureNonce, UnifiedMutationCandidate, UnifiedPendingReason,
    UnifiedPolicyDecision, UnifiedPolicyEvidence, UnifiedPolicyRepository,
    UnifiedPolicyRepositoryError as Error, UnifiedPolicyRequest, UnifiedRequestKind,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use crate::unified_request_fence::{
    LocalDrainEvidence, LocalFenceEvaluationPermit, LocalRequestFence,
};
use astral_types::unified_authorization::FencePlan;

impl UnifiedMutationCandidate {
    /// Check a locked PREPARE before committing its notice. The new
    /// registrations never escape this check or authorize a source mutation.
    pub fn prepare_notice_current<'a>(
        actions: impl IntoIterator<Item = (&'a UnifiedPolicyRequest, &'a Self)>,
        fence: &LocalRequestFence,
        observed_at: i64,
    ) -> bool {
        let mut current = Vec::new();
        let mut seen = std::collections::BTreeMap::new();
        for (request, original) in actions {
            let mut candidate = original.clone();
            let Some(local) = candidate.local_fence.as_mut() else {
                return false;
            };
            if !std::ptr::eq(local.owner.as_ref(), fence) || local.owned_lease.is_some() {
                return false;
            }
            let new = seen.entry(Arc::as_ptr(local)).or_insert_with(|| {
                let mut refreshed = local.clone();
                Arc::make_mut(&mut refreshed).observation =
                    fence.observe_prepare(&local.observation).ok()?;
                Some(refreshed)
            });
            let Some(shared) = new else {
                return false;
            };
            *local = shared.clone();
            current.push((request, candidate));
        }
        Self::all_current_at(
            current
                .iter()
                .map(|(request, candidate)| (*request, candidate)),
            observed_at,
        )
    }

    /// Revalidate a frozen writer under a continuous service lease. Only
    /// temporary copies see the new observation. The phase, request, clock,
    /// candidate deadline and the original response proof remain unchanged.
    pub fn frozen_write_current<'a>(
        actions: impl IntoIterator<Item = (&'a UnifiedPolicyRequest, &'a Self)>,
        fence: &LocalRequestFence,
        prior: &LocalDrainEvidence,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        observed_at: Option<i64>,
    ) -> bool {
        let actions: Vec<_> = actions.into_iter().collect();
        let mut readers = Vec::with_capacity(actions.len());
        let mut slots = Vec::with_capacity(actions.len());
        let mut seen = std::collections::BTreeMap::new();
        let lease = permit.lease();
        for (_, candidate) in &actions {
            let Some(local) = &candidate.local_fence else {
                return false;
            };
            if !std::ptr::eq(local.owner.as_ref(), fence)
                || !local
                    .owned_lease
                    .as_ref()
                    .is_some_and(|l| Arc::ptr_eq(l, &lease))
            {
                return false;
            }
            slots.push(*seen.entry(Arc::as_ptr(local)).or_insert_with(|| {
                readers.push(local.observation.clone());
                readers.len() - 1
            }));
        }
        let Ok(live) = fence.observe_owned_write(prior, plan, permit, &mut readers) else {
            return false;
        };
        let mut current = Vec::with_capacity(actions.len());
        for ((request, original), slot) in actions.into_iter().zip(slots) {
            let reader = &readers[slot];
            let mut candidate = original.clone();
            let Some(local) = candidate.local_fence.as_mut() else {
                return false;
            };
            Arc::make_mut(local).observation = reader.clone();
            if candidate.remaining().is_none() {
                return false;
            }
            current.push((request, candidate));
        }
        observed_at.is_none_or(|now| {
            Self::all_current_at(
                current
                    .iter()
                    .map(|(request, candidate)| (*request, candidate)),
                now,
            )
        }) && fence
            .recheck_drain_for_owned_commit(
                &live,
                plan,
                permit,
                &readers.iter().collect::<Vec<_>>(),
            )
            .is_ok()
    }

    /// Validate all planned actions at the same authoritative time. Keep the
    /// original candidates alive: the shortest local lease bounds the group.
    pub fn all_current_at<'a>(
        actions: impl IntoIterator<Item = (&'a UnifiedPolicyRequest, &'a Self)>,
        observed_at: i64,
    ) -> bool {
        let mut ids = BTreeSet::new();
        let mut first: Option<&Self> = None;
        let mut deadline = None;
        for (request, candidate) in actions {
            if candidate.group.is_some_and(|(id, i, _)| {
                i != ids.len() || first.is_some_and(|f| f.group.map(|x| x.0) != Some(id))
            }) || first.is_some_and(|f| f.group.is_some() != candidate.group.is_some())
                || !request_scope::owns(candidate.phase.as_ref())
                || !ids.insert(request.audit_id())
                || !candidate.matches_request_at(request, observed_at)
            {
                return false;
            }
            if let Some(origin) = first {
                if origin.phase != candidate.phase
                    || origin.proof.authority_key != candidate.proof.authority_key
                    || !origin.dependencies.same_actor_view(&candidate.dependencies)
                    || !match (&origin.local_fence, &candidate.local_fence) {
                        (None, None) => true,
                        (Some(a), Some(b)) => {
                            Arc::ptr_eq(&a.owner, &b.owner)
                                && match (&a.owned_lease, &b.owned_lease) {
                                    (None, None) => true,
                                    (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                                    _ => false,
                                }
                        }
                        _ => false,
                    }
                {
                    return false;
                }
            } else {
                first = Some(candidate);
            }
            let limit = candidate
                .local_fence
                .as_ref()
                .map_or(candidate.deadline, |f| f.cap_deadline(candidate.deadline));
            deadline = Some(deadline.map_or(limit, |old: std::time::Instant| old.min(limit)));
        }
        first
            .and_then(|f| f.group)
            .is_none_or(|(_, _, n)| n == ids.len())
            && deadline.is_some_and(|limit| std::time::Instant::now() < limit)
    }
}

type Rejection = Box<UnifiedPolicyDecision>;
type Draft = (UnifiedPolicyRequest, Box<UnifiedMutationCandidate>);
fn reject(reason: UnifiedPendingReason) -> Rejection {
    Box::new(pending(reason))
}
fn incomplete() -> Rejection {
    reject(UnifiedPendingReason::Incomplete)
}

/// One authority observation, with one exact tenant path for each ordered action.
/// The outer None represents an unresolved target. It never produces an allow.
pub struct UnifiedGroupEvidence {
    actor: UnifiedPolicyEvidence,
    paths: Vec<Option<Option<[u8; 32]>>>,
}
type PreparedGroup = ([u8; 32], Vec<Option<Binding>>, [u8; 32]);
struct Binding {
    dependencies: CandidateDependencySnapshot,
    inputs: DecisionInputs,
    digest: [u8; 32],
}
impl UnifiedGroupEvidence {
    pub fn new(actor: UnifiedPolicyEvidence, paths: Vec<Option<Option<[u8; 32]>>>) -> Self {
        Self { actor, paths }
    }
    pub fn signature_message(
        &self,
        requests: &[UnifiedPolicyRequest],
        nonce: UnifiedCaptureNonce,
    ) -> Result<[u8; 32], Error> {
        Ok(self.prepare(requests, nonce)?.0)
    }
    fn prepare(
        &self,
        requests: &[UnifiedPolicyRequest],
        nonce: UnifiedCaptureNonce,
    ) -> Result<PreparedGroup, Error> {
        if requests.is_empty()
            || requests.len() != self.paths.len()
            || self.actor.replica_registration.is_some()
            || self.actor.target_observation.is_some()
        {
            return Err(Error);
        }
        let mut heads = std::collections::BTreeMap::new();
        for h in &self.actor.publication_heads {
            if heads.insert(super::scope_key(h), h.clone()).is_some() {
                return Err(Error);
            }
        }
        let facts = super::fact_commitment::hash(&self.actor);
        let actor_prefix = self.actor.dependencies.actor_commitment();
        let head_digest = super::publication_digest(&heads);
        let mut clock = Sha256::new();
        clock.update(b"astrallight/unified-authorization/group-observation/1\0");
        clock.update(head_digest);
        let observation = super::finish_authority_binding(clock, &self.actor, std::iter::empty());
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/ordered-mutation/1\0");
        hash.update(nonce.as_bytes());
        hash.update((requests.len() as u64).to_be_bytes());
        let mut items = Vec::with_capacity(requests.len());
        for (r, path) in requests.iter().zip(&self.paths) {
            if r.kind != UnifiedRequestKind::Mutation
                || r.require_fresh_target_observation
                || r.identity != self.actor.dependencies.input().identity
            {
                return Err(Error);
            }
            hash.update(r.audit_id.as_bytes());
            hash.update(r.request_digest);
            let Some(path) = path else {
                hash.update([0]);
                items.push(None);
                continue;
            };
            let dependencies = self
                .actor
                .dependencies
                .for_action(r.request_digest, r.target_dependency.clone(), *path)
                .map_err(|_| Error)?;
            let inputs = DecisionInputs {
                facts,
                dependencies: dependencies.action_commitment(actor_prefix.clone()),
            };
            let mut action = super::authority_prefix(r, &self.actor, &inputs);
            action.update(observation);
            let digest: [u8; 32] = action.finalize().into();
            hash.update([1]);
            hash.update(digest);
            items.push(Some(Binding {
                dependencies,
                inputs,
                digest,
            }));
        }
        Ok((hash.finalize().into(), items, head_digest))
    }
}

/// Only the locked writer can supply complete, independently validated targets.
#[async_trait::async_trait]
pub trait UnifiedGroupRepository: UnifiedPolicyRepository {
    async fn capture_group(
        &self,
        requests: &[UnifiedPolicyRequest],
        nonce: UnifiedCaptureNonce,
    ) -> Result<(UnifiedGroupEvidence, UnifiedAuthorityProof), Error>;
}

/// One-shot ordered plan. Cancellation consumes the challenge as well.
pub struct UnifiedMutationPlan {
    requests: Vec<UnifiedPolicyRequest>,
    phase: Option<request_scope::PhaseGuard>,
    deadline: Instant,
    used: std::sync::atomic::AtomicBool,
}
impl UnifiedMutationPlan {
    pub fn new(requests: Vec<UnifiedPolicyRequest>) -> Result<Self, Rejection> {
        let Some(first) = requests.first() else {
            return Err(incomplete());
        };
        let mut ids = BTreeSet::new();
        let mut deadline = Instant::now() + super::MAX_TIMEOUT;
        for r in &requests {
            if r.kind != UnifiedRequestKind::Mutation
                || r.identity != first.identity
                || r.require_fresh_target_observation
                || *r.audit_id.as_bytes() == [0; 16]
                || !ids.insert(r.audit_id)
            {
                return Err(incomplete());
            }
            deadline = deadline.min(Instant::now() + r.timeout);
        }
        let phase = request_scope::guard(&mut deadline);
        Ok(Self {
            requests,
            phase,
            deadline,
            used: false.into(),
        })
    }
    async fn observe<R: UnifiedGroupRepository>(
        &self,
        engine: &PolicyEngine,
        repo: &R,
        prior: Option<&[&UnifiedMutationCandidate]>,
    ) -> Result<Observation, UnifiedPendingReason> {
        use UnifiedPendingReason::{Changed, Incomplete, Unavailable};
        if self.used.swap(true, std::sync::atomic::Ordering::AcqRel)
            || !request_scope::owns(self.phase.as_ref())
            || Instant::now() >= self.deadline
        {
            return Err(Changed);
        }
        let mut requests = self.requests.clone();
        for r in &mut requests {
            r.rule_read = if prior.is_some() {
                RuleVersionRead::Metadata.into()
            } else {
                RuleVersionRead::Full.into()
            };
        }
        let started = Instant::now();
        let nonce = UnifiedCaptureNonce {
            bytes: *uuid::Uuid::new_v4().as_bytes(),
            started_at: started,
        };
        let (mut evidence, proof) =
            tokio::time::timeout_at(self.deadline.into(), repo.capture_group(&requests, nonce))
                .await
                .map_err(|_| Unavailable)?
                .map_err(|_| Unavailable)?;
        let (message, bindings, head_digest) =
            evidence.prepare(&requests, nonce).map_err(|_| Incomplete)?;
        engine
            .unified_authority_key
            .as_ref()
            .ok_or(Incomplete)?
            .verify_strict(&message, &ed25519_dalek::Signature::from_bytes(&proof.0))
            .map_err(|_| Incomplete)?;
        let heads = super::validate_publication(engine, &evidence.actor, prior.is_some())?;
        if let Some(index) = &engine.unified_rule_index {
            index.check_local_heads(&heads)?;
        }
        request_scope::observe_group(
            engine
                .unified_authority_key
                .as_ref()
                .ok_or(Incomplete)?
                .to_bytes(),
            &evidence.actor,
        )?;
        let rows = std::mem::take(&mut evidence.actor.bindings);
        let mut facts = evidence.actor.clone();
        facts.bindings = rows;
        let prepared = if prior.is_none() {
            super::decision_proof::prepare_bindings(&facts)?
        } else {
            Vec::new()
        };
        // Only the candidate predicate is shared. Each object retains its
        // own path, revision, deadline, request commitment and audit identity.
        let mut matches = std::collections::BTreeMap::new();
        let mut checks = Vec::with_capacity(requests.len());
        for (i, (request, binding)) in requests.iter().zip(bindings).enumerate() {
            if Instant::now() >= self.deadline {
                return Err(Unavailable);
            }
            let Some(binding) = binding else {
                checks.push(None);
                continue;
            };
            let mut item = evidence.actor.clone();
            item.dependencies = binding.dependencies;

            let analysis = if prior.is_none() {
                let key = (
                    &request.resource,
                    &request.action,
                    request.target,
                    &request.exclusions,
                    request.target_valid_until,
                );
                match *matches.entry(key).or_insert_with(|| {
                    super::decision_proof::analyze_prepared(request, &item, &prepared)
                }) {
                    Ok(value) => Some(value),
                    Err(Incomplete) => {
                        checks.push(None);
                        continue;
                    }
                    Err(reason) => return Err(reason),
                }
            } else {
                None
            };
            let checked = super::check_capture(
                engine,
                request,
                item,
                nonce,
                started,
                prior.map(|p| &p[i].proof),
                CaptureOrigin::Group {
                    binding: binding.digest,
                    inputs: binding.inputs,
                    heads: &heads,
                    head_digest,
                    analysis,
                },
            );
            match checked {
                Ok(value) => checks.push(Some(value)),
                Err(Incomplete) if prior.is_none() => checks.push(None),
                Err(reason) => return Err(reason),
            }
        }
        Ok(Observation {
            checks,
            message,
            now: evidence.actor.observed_at,
        })
    }
}

struct Observation {
    checks: Vec<Option<super::Checked>>,
    message: [u8; 32],
    now: i64,
}
impl<R: UnifiedGroupRepository> PolicyInput<R> for UnifiedMutationPlan {
    type Decision = Result<Vec<Draft>, Rejection>;
}
#[async_trait::async_trait]
impl<R: UnifiedGroupRepository> sealed::Evaluator<R> for UnifiedMutationPlan {
    type Output = Result<Vec<Draft>, Rejection>;
    async fn evaluate_by_engine(&self, engine: &PolicyEngine, repo: &R) -> Self::Output {
        let observation = self
            .observe(engine, repo, None)
            .await
            .inspect_err(request_scope::invalidate_on_change)
            .map_err(reject)?;
        let mut actions = RequiredActions::new(self.requests.len());
        let mut fence = None;
        for (i, (r, checked)) in self.requests.iter().zip(observation.checks).enumerate() {
            let Some(checked) = checked else {
                actions.pending(incomplete());
                continue;
            };
            if r.additional_read_scope.is_some()
                || engine
                    .unified_owned_request_digests
                    .as_ref()
                    .is_some_and(|ds| !ds.contains(r.request_digest()))
            {
                return Err(reject(UnifiedPendingReason::Changed));
            }
            if fence.is_none() {
                fence = Some(super::local_fence_observation(engine, r, &checked).map_err(reject)?);
            }
            match super::finish_observation(
                engine,
                r,
                repo,
                true,
                self.deadline.into(),
                checked,
                fence.clone().flatten(),
            )
            .await
            {
                EvaluationResult::Candidate(mut c) => {
                    c.group = Some((observation.message, i, self.requests.len()));
                    actions.candidate((r.clone(), c))
                }
                EvaluationResult::Decision(d @ UnifiedPolicyDecision::Pending { .. }) => {
                    actions.pending(Box::new(d))
                }
                EvaluationResult::Decision(d) => return Err(Box::new(d)),
                EvaluationResult::Read(_) => return Err(incomplete()),
            }
        }
        let drafts = actions.finish().map_err(|failure| match failure {
            GroupFailure::Denied(d) | GroupFailure::Pending(d) => d,
            GroupFailure::Incomplete => incomplete(),
        })?;
        if !UnifiedMutationCandidate::all_current_at(
            drafts.iter().map(|(r, c)| (r, c.as_ref())),
            observation.now,
        ) {
            return Err(reject(UnifiedPendingReason::Changed));
        }
        Ok(drafts)
    }
}

pub struct UnifiedGroupRecheck<'a> {
    plan: UnifiedMutationPlan,
    prior: Vec<&'a UnifiedMutationCandidate>,
}
impl<'a> UnifiedGroupRecheck<'a> {
    pub fn new(
        items: impl IntoIterator<Item = (&'a UnifiedPolicyRequest, &'a UnifiedMutationCandidate)>,
    ) -> Result<Self, super::UnifiedPolicyRequestError> {
        let (requests, prior): (Vec<_>, Vec<_>) =
            items.into_iter().map(|(r, c)| (r.clone(), c)).unzip();
        let err = super::UnifiedPolicyRequestError;
        let group = prior.first().and_then(|c| c.group).ok_or(err)?.0;
        for (i, (r, c)) in requests.iter().zip(&prior).enumerate() {
            if c.group != Some((group, i, prior.len()))
                || !c.matches_request_at(r, c.observed_at)
                || !request_scope::owns(c.phase.as_ref())
            {
                return Err(err);
            }
        }
        Ok(Self {
            plan: UnifiedMutationPlan::new(requests).map_err(|_| err)?,
            prior,
        })
    }
}
impl<R: UnifiedGroupRepository> PolicyInput<R> for UnifiedGroupRecheck<'_> {
    type Decision = Result<i64, UnifiedPendingReason>;
}
#[async_trait::async_trait]
impl<R: UnifiedGroupRepository> sealed::Evaluator<R> for UnifiedGroupRecheck<'_> {
    type Output = Result<i64, UnifiedPendingReason>;
    async fn evaluate_by_engine(&self, engine: &PolicyEngine, repo: &R) -> Self::Output {
        let obs = self
            .plan
            .observe(engine, repo, Some(&self.prior))
            .await
            .inspect_err(request_scope::invalidate_on_change)?;
        for ((r, c), checked) in self.plan.requests.iter().zip(&self.prior).zip(obs.checks) {
            let current = checked.ok_or(UnifiedPendingReason::Incomplete)?;
            if current.engine_capture_started_at <= c.evaluated_at
                || current.proof.analysis.outcome != super::CandidateOutcome::PossibleAllow
                || current.proof.analysis.owner_scope != Some(c.owner_scope)
                || current.proof.analysis.tenant_scope != Some(c.tenant_scope)
                || super::decision_validity(r, &current).is_none()
                || !super::local_fence_unchanged(engine, c.local_fence.as_ref())
            {
                return Err(UnifiedPendingReason::Changed);
            }
        }
        if !UnifiedMutationCandidate::all_current_at(
            self.plan.requests.iter().zip(self.prior.iter().copied()),
            obs.now,
        ) {
            return Err(UnifiedPendingReason::Changed);
        }
        Ok(obs.now)
    }
}
