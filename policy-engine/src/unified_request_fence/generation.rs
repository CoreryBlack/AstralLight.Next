//! The local installation callback and the replicated activation have separate
//! effects. The latter owns the only capability able to remove a generation hold.
use super::{
    AuthorizationId, LocalFenceError as Error, LocalFenceScope, LocalRequestFence, OperationState,
};
use std::{sync::Arc, time::Instant};

#[derive(Clone)]
pub struct GenerationOwner {
    fence: Arc<LocalRequestFence>,
    generation: u64,
}
impl LocalRequestFence {
    /// Record the verified admission only for this exact drained attempt.
    /// A duplicate may never change the signed content after FENCED.
    pub fn record_prepared(
        &self,
        drain: &super::LocalSessionDrainEvidence,
        binding: [u8; 32],
    ) -> Result<(), Error> {
        if binding == [0; 32] || !Arc::ptr_eq(&self.owner, &drain.owner) {
            return Err(Error::Invalid);
        }
        self.transform(|s| {
            let op = drain.operation;
            let item = s.operations.get(&op).ok_or(Error::Changed)?;
            if s.isolated
                || item.state != OperationState::Active
                || item.digest != drain.plan_digest
                || drain.attempt != item.attempt
                || s.node_generation != drain.node_generation
            {
                return Err(Error::Changed);
            }
            if let Some((attempt, old)) = s.prepared.get(&op) {
                if *attempt == item.attempt && *old != binding {
                    return Err(Error::Conflict);
                }
            }
            s.prepared.insert(op, (item.attempt, binding));
            if s.holds.contains_key(&op) {
                s.changed_sources.insert(op);
            }
            Ok(())
        })?;
        self.source_ready.notify_one();
        Ok(())
    }
    pub fn prepared(&self, op: AuthorizationId, digest: [u8; 32]) -> Option<[u8; 32]> {
        let s = self.snapshot.load();
        let o = s.operations.get(&op)?;
        let (attempt, binding) = s.prepared.get(&op)?;
        (!s.isolated && o.digest == digest && o.attempt == *attempt).then_some(*binding)
    }

    /// A session publication has to match both the signed PREPARE and the
    /// original drain at the closing CAS. The distributed hold remains.
    pub fn finish_published_session(
        &self,
        plan: &super::LocalSessionFencePlan,
        drain: &super::LocalSessionDrainEvidence,
        binding: [u8; 32],
    ) -> Result<(), Error> {
        self.close_operation(
            plan.operation(),
            *plan.digest(),
            Some(drain.attempt),
            OperationState::Completed,
            || {
                self.confirm_session_delivery_drain(drain, plan)?;
                if self.prepared(plan.operation(), *plan.digest()) != Some(binding) {
                    return Err(Error::Changed);
                }
                Ok(())
            },
        )
    }

    /// Move the isolated recovery proof into the live service generation once.
    /// The callback returns the current trusted-clock horizon or None when
    /// eligibility is lost. Its implementation must be nonblocking and local.
    pub fn bind_generation(
        self: &Arc<Self>,
        horizon: Arc<dyn Fn() -> Option<Instant> + Send + Sync>,
    ) -> Result<GenerationOwner, Error> {
        let generation = self.transform(|s| {
            if !self.require_generation
                || s.isolated
                || !self.qualified(s)
                || s.qualification.is_some()
                || s.active().next().is_some()
                || !horizon().is_some_and(|end| end > Instant::now())
            {
                return Err(Error::Blocked);
            }
            s.qualification = Some(horizon.clone());
            s.recovery_deadline = None;
            s.owner_generation = s.owner_generation.checked_add(1).ok_or(Error::Capacity)?;
            Ok(s.owner_generation)
        })?;
        Ok(GenerationOwner {
            fence: self.clone(),
            generation,
        })
    }
}
/// One-use evidence of a pause. Cancellation leaves delivery closed. A
/// disconnected owner can never use this to rejoin or exit isolation.
#[must_use]
pub struct DeliveryPause {
    owner: GenerationOwner,
    epoch: u64,
}
impl DeliveryPause {
    pub(super) fn belongs_to(&self, owner: &GenerationOwner) -> bool {
        Arc::ptr_eq(owner.fence(), self.owner.fence()) && owner.generation == self.owner.generation
    }
    pub fn resume(self) -> Result<(), Error> {
        self.resume_with(|state| {
            if state.view.is_some() {
                Err(Error::Changed)
            } else {
                Ok(())
            }
        })
    }
    pub(super) fn resume_with(
        self,
        mut refresh: impl FnMut(&mut super::State) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.owner.fence.transform(|state| {
            if !self.owner.current(state) || state.delivery_epoch != self.epoch {
                return Err(Error::Changed);
            }
            state.delivery_epoch = state.delivery_epoch.checked_add(1).ok_or(Error::Capacity)?;
            refresh(state)
        })
    }
}
impl GenerationOwner {
    /// Suspend every output at the same linearization point as a Cut.
    /// Retain the installed graph, the boot and all independent restrictions.
    pub fn pause_delivery(&self) -> Result<DeliveryPause, Error> {
        let _cut = self.fence.cut()?;
        let epoch = self.fence.transform(|state| {
            if !self.current(state) || state.delivery_epoch & 1 != 0 {
                return Err(Error::Changed);
            }
            state.delivery_epoch = state.delivery_epoch.checked_add(1).ok_or(Error::Capacity)?;
            Ok(state.delivery_epoch)
        })?;
        Ok(DeliveryPause {
            owner: self.clone(),
            epoch,
        })
    }
    pub fn delivery_open(&self) -> bool {
        let state = self.fence.snapshot.load();
        self.current(&state) && state.delivery_epoch & 1 == 0
    }
    /// The origin's prepared evidence lives only with its exact hold. It
    /// cannot advance the replicated state or remove any restriction.
    pub fn stage_installation(
        &self,
        op: AuthorizationId,
        proposal: [u8; 32],
        proof: [u8; 32],
    ) -> Result<(), Error> {
        self.fence.transform(|s| {
            if !self.current(s) || proof == [0; 32] {
                return Err(Error::Blocked);
            }
            let slot = s.holds.get_mut(&op).ok_or(Error::Changed)?;
            if slot.proposal != Some(proposal) || slot.installation.is_some_and(|v| v != proof) {
                return Err(Error::Conflict);
            }
            slot.installation = Some(proof);
            s.changed_sources.insert(op);
            Ok(())
        })?;
        self.fence.source_ready.notify_one();
        Ok(())
    }
    pub fn installation(&self, op: AuthorizationId, proposal: [u8; 32]) -> Option<[u8; 32]> {
        let s = self.fence.snapshot.load();
        s.holds
            .get(&op)
            .filter(|h| h.proposal == Some(proposal))?
            .installation
    }
    pub async fn source_changed(&self) -> Result<impl Iterator<Item = AuthorizationId>, Error> {
        self.fence.source_ready.notified().await;
        // No await after taking the notification. An update concurrent
        // with the swap is either returned here or has its own wakeup.
        self.fence
            .transform(|s| Ok(std::mem::take(&mut s.changed_sources).into_iter()))
    }
    pub fn fence(&self) -> &Arc<LocalRequestFence> {
        &self.fence
    }
    /// Includes local T0 cuts which are still awaiting a log position.
    pub fn hold_count(&self) -> usize {
        self.fence.snapshot.load().holds.len()
    }
    pub fn cut_time(&self, op: AuthorizationId, digest: [u8; 32]) -> Result<Instant, Error> {
        let s = self.fence.snapshot.load();
        let hold = s.holds.get(&op).ok_or(Error::Changed)?;
        if hold.digest != digest {
            return Err(Error::Conflict);
        }
        Ok(hold.cut)
    }
    /// Mark only the SQL participant as applied. The exact committed OPEN
    /// must still own this cut in the closing CAS. Closing a local attempt
    /// must not remove any scope before the replicated activation.
    pub fn finish_published_governance(
        &self,
        plan: &super::FencePlan,
        drain: &super::LocalDrainEvidence,
        proposal: [u8; 32],
    ) -> Result<(), Error> {
        self.fence.close_operation(
            plan.batch_id(),
            *plan.batch_digest(),
            Some(drain.attempt),
            OperationState::Completed,
            || {
                let state = self.fence.snapshot.load();
                if !self.current(&state)
                    || state.holds.get(&plan.batch_id()).is_none_or(|h| {
                        h.digest != *plan.batch_digest() || h.proposal != Some(proposal)
                    })
                {
                    return Err(Error::Changed);
                }
                self.fence.recheck_drain_evidence(drain, plan)
            },
        )
    }
    pub(super) fn current(&self, s: &super::State) -> bool {
        !s.isolated
            && s.qualification.is_some()
            && s.owner_generation == self.generation
            && self.fence.qualified(s)
    }
    pub fn hold(
        &self,
        op: AuthorizationId,
        digest: [u8; 32],
        scopes: &[LocalFenceScope],
    ) -> Result<(), Error> {
        self.hold_bound(op, digest, scopes, None)
    }
    /// Early authenticated notices and the committed OPEN must bind the
    /// very same proposal. The payload digest alone does not identify the
    /// issuing instance, dependencies, actor, epoch or base.
    pub fn hold_proposal(
        &self,
        op: AuthorizationId,
        digest: [u8; 32],
        scopes: &[LocalFenceScope],
        proposal: [u8; 32],
    ) -> Result<(), Error> {
        self.hold_bound(op, digest, scopes, Some(proposal))
    }
    fn hold_bound(
        &self,
        op: AuthorizationId,
        digest: [u8; 32],
        scopes: &[LocalFenceScope],
        proposal: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        {
            let state = self.fence.snapshot.load();
            if !self.current(&state) {
                return Err(Error::Blocked);
            }
            if state.holds.get(&op).is_some_and(|h| {
                h.digest == digest && proposal.is_none_or(|p| h.proposal == Some(p))
            }) && state
                .operations
                .get(&op)
                .is_some_and(|o| o.scopes == scopes)
            {
                return Ok(());
            }
        }
        self.fence
            .begin_checked(op, digest, scopes, Some((self, &[])), proposal)
            .map(|_| ())
    }
    /// Check the actual preflight observations and install the generation
    /// hold in the SAME compare-exchange. A reader that saw G17 cannot
    /// silently reacquire G19 as its approval after a concurrent Cut.
    pub fn hold_observed(
        &self,
        op: AuthorizationId,
        digest: [u8; 32],
        scopes: &[LocalFenceScope],
        observations: &[&super::LocalFenceObservation],
    ) -> Result<(), Error> {
        if observations.is_empty() {
            return Err(Error::Invalid);
        }
        self.fence
            .begin_checked(op, digest, scopes, Some((self, observations)), None)
            .map(|_| ())
    }
    /// Called only for the exact replicated ACTIVATE/ABORT. Keep all other
    /// concurrent restrictions, including those on the same scope.
    pub fn conclude(
        &self,
        op: AuthorizationId,
        digest: [u8; 32],
        activate: bool,
    ) -> Result<(), Error> {
        let _cut = self.fence.cut()?;
        self.fence.transform(|s| {
            if s.view.is_some() {
                return Err(Error::Changed);
            }
            self.end_in(s, op, digest, activate)
        })
    }
    pub(super) fn end_in(
        &self,
        s: &mut super::State,
        op: AuthorizationId,
        digest: [u8; 32],
        activate: bool,
    ) -> Result<(), Error> {
        if !self.current(s) || s.holds.remove(&op).is_none_or(|h| h.digest != digest) {
            return Err(Error::Changed);
        }
        s.prepared.remove(&op);
        s.changed_sources.remove(&op);
        let operation = s.operations.get_mut(&op).ok_or(Error::Changed)?;
        let outcome = if activate {
            OperationState::Completed
        } else {
            OperationState::RolledBack
        };
        if operation.digest != digest
            || (operation.state != OperationState::Active && operation.state != outcome)
        {
            return Err(Error::Conflict);
        }
        operation.state = outcome;
        for scope in &operation.scopes {
            let entry = s.scopes.get_mut(scope).ok_or(Error::Changed)?;
            if !entry.operations.remove(&op) {
                return Err(Error::Changed);
            }
            entry.generation = entry.generation.checked_add(1).ok_or(Error::Capacity)?;
        }
        Ok(())
    }
    /// A position proof is a pending observation. It excludes exactly the
    /// nominated operation and does not itself delay the operation's drain.
    pub fn observe(
        &self,
        op: AuthorizationId,
        digest: [u8; 32],
        dependencies: &[LocalFenceScope],
    ) -> Result<super::LocalFenceObservation, Error> {
        let snapshot = self.fence.snapshot.load();
        if !self.current(&snapshot) || snapshot.holds.get(&op).is_none_or(|h| h.digest != digest) {
            return Err(Error::Changed);
        }
        let attempt = snapshot.operations.get(&op).ok_or(Error::Changed)?.attempt;
        let owned = super::OwnedFenceStamp {
            operation: op,
            digest,
            attempt,
        };
        self.fence.observe_inner(dependencies, Some(owned), true)
    }
    /// Attach an extra, deny-only observation to a policy-approved review.
    /// It can only cover one target, never the viewer's policy dependencies.
    pub(crate) fn review_target(
        &self,
        rule_set: AuthorizationId,
        expected: &[(AuthorizationId, [u8; 32])],
    ) -> Result<super::LocalFenceObservation, Error> {
        let scope = LocalFenceScope::GlobalRuleSet { rule_set };
        let s = self.fence.snapshot.load();
        if !self.current(&s)
            || expected.is_empty()
            || expected.len() > self.fence.max_operations
            || expected.windows(2).any(|w| w[0].0 >= w[1].0)
            || expected.iter().any(|(id, d)| {
                s.holds.get(id).is_none_or(|h| h.digest != *d)
                    || s.operations
                        .get(id)
                        .is_none_or(|item| item.scopes != [scope] || item.digest != *d)
            })
        {
            return Err(Error::Changed);
        }
        let exact = expected.iter().map(|(id, _)| *id).collect();
        let observation =
            self.fence
                .register_observation(&[scope], None, true, Some(Arc::new(exact)))?;
        if observation.dependencies()
            != [(
                scope,
                s.scopes.get(&scope).ok_or(Error::Changed)?.generation,
            )]
        {
            return Err(Error::Changed);
        }
        Ok(observation)
    }
    pub fn drained(&self) -> bool {
        let s = self.fence.snapshot.load();
        s.isolated
            && s.effects.pending.is_empty()
            && s.holds.is_empty()
            && s.active().next().is_none()
            && s.operations
                .values()
                .all(|o| o.state != OperationState::Active)
    }
}
