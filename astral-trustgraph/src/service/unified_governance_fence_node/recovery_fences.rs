//! Separate signed observations for a recovering node's restored fences.
//! They never replace the original commit acknowledgements or admit a node.

use super::*;
use astral_db::unified_governance_fence::{
    read_recovered_preparing_acks_in_transaction, read_recovery_set_in_transaction,
    relock_unchanged_active_fence_snapshot, stage_recovered_preparing_acks_in_transaction,
    stage_recovery_set_in_transaction, ActiveFencePhase, ActiveFenceSnapshotStamp,
    LockedActiveFenceSnapshot, RecoveredPreparingAcksReceipt, RecoveryFenceSetReceipt,
};
use astral_types::unified_authorization::{
    fence_recovery_claims_digest, FenceRecoveryMaterial, FenceRecoveryPhase,
    FenceRecoverySetMaterial, SignedFenceRecovery, SignedFenceRecoverySet,
};
use policy_engine::unified_request_fence::{LocalRecoveryCheckpoint, LocalRecoveryDrainEvidence};

struct RecoveredFence {
    plan: FencePlan,
    evidence: LocalRecoveryDrainEvidence,
    signed: SignedFenceRecovery,
    preparing_ack: Option<SignedFenceAck>,
}

/// Only valid for this node owner while the exact local and locked durable
/// recovery boundaries remain unchanged. It does not release isolation.
pub struct RecoveredNodeFenceSet {
    owner: Arc<()>,
    checkpoint: LocalRecoveryCheckpoint,
    stamp: ActiveFenceSnapshotStamp,
    fences: Vec<RecoveredFence>,
    signed_set: SignedFenceRecoverySet,
    write_started: AtomicBool,
    rebind_started: AtomicBool,
    deadline: Instant,
}

impl RecoveredNodeFenceSet {
    pub fn signed_set(&self) -> &SignedFenceRecoverySet {
        &self.signed_set
    }
    pub fn signed(&self) -> impl Iterator<Item = &SignedFenceRecovery> {
        self.fences.iter().map(|item| &item.signed)
    }

    /// Signed prospective acknowledgements for PREPARING only. They require
    /// a future READY transition to retain this exact database incarnation
    /// generation while the local fence advances exactly once. They are not
    /// durable FENCED receipts and cannot be used while the node is isolated.
    pub fn preparing_acknowledgements(&self) -> impl Iterator<Item = &SignedFenceAck> {
        self.fences
            .iter()
            .filter_map(|item| item.preparing_ack.as_ref())
    }
}

impl GovernanceFenceNode {
    pub(crate) fn owns_recovery_fence(&self, fence: &LocalRequestFence) -> bool {
        std::ptr::eq(self.fence.as_ref(), fence)
    }

    /// Read the exact durable set while the caller holds the same complete
    /// active snapshot, and retain no admission authority from the receipt.
    pub(crate) async fn read_recovered_fences_locked(
        &self,
        observed: &RecoveredNodeFenceSet,
        snapshot: &mut LockedActiveFenceSnapshot<'_, '_>,
        timeout: Duration,
    ) -> Result<
        (
            RecoveryFenceSetReceipt,
            Option<RecoveredPreparingAcksReceipt>,
        ),
        GovernanceFenceNodeError,
    > {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Invalid)?;
        if !self.recovered_fences_are_current(observed, snapshot) {
            return Err(Error::Unknown);
        }
        let claims: Vec<_> = observed
            .fences
            .iter()
            .map(|item| item.signed.clone())
            .collect();
        let receipt = read_recovery_set_in_transaction(
            snapshot,
            &self.database,
            &observed.signed_set,
            &claims,
            &self.verifier,
            timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let acks: Vec<_> = observed.preparing_acknowledgements().cloned().collect();
        let expected_preparing = snapshot
            .plans()
            .iter()
            .filter(|item| item.phase() == ActiveFencePhase::Preparing)
            .count();
        if acks.len() != expected_preparing {
            return Err(Error::Unknown);
        }
        let preparing_receipt = if acks.is_empty() {
            None
        } else {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|value| !value.is_zero())
                .ok_or(Error::Unknown)?;
            Some(
                read_recovered_preparing_acks_in_transaction(
                    snapshot,
                    &self.database,
                    &observed.signed_set,
                    &claims,
                    &acks,
                    &self.verifier,
                    remaining,
                )
                .await
                .map_err(|_| Error::Unknown)?,
            )
        };
        if !self.recovered_fences_are_current(observed, snapshot) {
            return Err(Error::Unknown);
        }
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        Ok((receipt, preparing_receipt))
    }

    /// The recovery owner must first restore every plan while isolated. This
    /// method requires the same still-locked writer snapshot, drains all old
    /// tracked requests, and signs each plan in a distinct recovery domain.
    pub fn observe_recovered_fences(
        &self,
        snapshot: &LockedActiveFenceSnapshot<'_, '_>,
        operation_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<RecoveredNodeFenceSet, GovernanceFenceNodeError> {
        let started = Instant::now();
        let result = self.observe_recovered_fences_inner(snapshot, operation_id, timeout);
        report("recovery_fences_observe", started, result.is_ok());
        result
    }

    fn observe_recovered_fences_inner(
        &self,
        snapshot: &LockedActiveFenceSnapshot<'_, '_>,
        operation_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<RecoveredNodeFenceSet, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Invalid)?;
        if snapshot.membership() != &self.membership
            || snapshot.governance_key() != &self.governance.pinned_key()
        {
            return Err(Error::Invalid);
        }
        let member = snapshot
            .nodes()
            .iter()
            .find(|node| node.node_id() == self.node)
            .ok_or(Error::Invalid)?;
        if member.state() != FenceNodeState::Recovering
            || member.incarnation_id() != Some(self.incarnation)
            || member.generation() != self.runtime_generation().get()
        {
            return Err(Error::Invalid);
        }
        let checkpoint = self
            .fence
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        let local_plans: Vec<_> = snapshot
            .plans()
            .iter()
            .map(|item| LocalGovernanceFencePlan::from_fence_plan(item.plan()))
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Unknown)?;
        if self
            .fence
            .recovery_active_plans_match(&checkpoint, &local_plans)
            != Ok(true)
        {
            return Err(Error::Unknown);
        }
        if !self
            .fence
            .recovery_requests_drained(&checkpoint)
            .map_err(|_| Error::Unknown)?
        {
            return Err(Error::Unknown);
        }
        let mut fences = Vec::with_capacity(snapshot.plans().len());
        for recovered in snapshot.plans() {
            if Instant::now() >= deadline {
                return Err(Error::Unknown);
            }
            let plan = recovered.plan().clone();
            let evidence = self
                .fence
                .recovery_drain_evidence(&checkpoint, &plan)
                .map_err(|_| Error::Unknown)?;
            let material = FenceRecoveryMaterial {
                fence: FenceAckMaterial {
                    cluster_id: self.membership.cluster_id(),
                    database_fingerprint: self.database.fingerprint(),
                    membership_generation: self.membership.generation(),
                    membership_digest: *self.membership.digest(),
                    node_id: self.node,
                    incarnation_id: self.incarnation,
                    node_generation: self.runtime_generation(),
                    batch_id: plan.batch_id(),
                    batch_digest: *plan.batch_digest(),
                    plan_digest: *plan.digest(),
                    phase: FenceAckPhase::Fenced,
                    evidence_digest: *evidence.digest(),
                },
                request_digest: *recovered.request_digest(),
                cluster_revision: snapshot.revision(),
                phase: match recovered.phase() {
                    ActiveFencePhase::Preparing => FenceRecoveryPhase::Preparing,
                    ActiveFencePhase::Committed => FenceRecoveryPhase::Committed,
                    ActiveFencePhase::Published => FenceRecoveryPhase::Published,
                },
                next_live_digest: (recovered.phase() == ActiveFencePhase::Preparing)
                    .then_some(*evidence.next_live_digest()),
            };
            let message = material
                .signature_message(&plan)
                .map_err(|_| Error::Invalid)?;
            let signed = SignedFenceRecovery {
                material,
                signature: self.signer.sign(&message).to_bytes(),
            };
            self.verifier
                .verify_recovery(&plan, &signed)
                .map_err(|_| Error::Unknown)?;
            let preparing_ack = if let Some(next_digest) = signed.material.next_live_digest {
                let mut ack_material = signed.material.fence.clone();
                ack_material.evidence_digest = next_digest;
                let message = ack_material
                    .signature_message(&plan)
                    .map_err(|_| Error::Unknown)?;
                let ack = SignedFenceAck {
                    material: ack_material,
                    signature: self.signer.sign(&message).to_bytes(),
                };
                self.verifier
                    .verify(&plan, &ack)
                    .map_err(|_| Error::Unknown)?;
                Some(ack)
            } else {
                None
            };
            fences.push(RecoveredFence {
                plan,
                evidence,
                signed,
                preparing_ack,
            });
        }
        let claims: Vec<_> = fences
            .iter()
            .map(|item| (&item.plan, &item.signed))
            .collect();
        let material = FenceRecoverySetMaterial {
            operation_id,
            cluster_id: self.membership.cluster_id(),
            database_fingerprint: self.database.fingerprint(),
            membership_generation: self.membership.generation(),
            membership_digest: *self.membership.digest(),
            node_id: self.node,
            incarnation_id: self.incarnation,
            node_generation: self.runtime_generation(),
            cluster_revision: snapshot.revision(),
            claim_count: u32::try_from(fences.len()).map_err(|_| Error::Invalid)?,
            claims_digest: fence_recovery_claims_digest(&claims).map_err(|_| Error::Invalid)?,
        };
        let message = material
            .signature_message(&self.membership)
            .map_err(|_| Error::Invalid)?;
        let signed_set = SignedFenceRecoverySet {
            material,
            signature: self.signer.sign(&message).to_bytes(),
        };
        self.verifier
            .verify_recovery_set(&signed_set)
            .map_err(|_| Error::Unknown)?;
        let observed = RecoveredNodeFenceSet {
            owner: Arc::clone(&self.owner),
            checkpoint,
            stamp: snapshot.stamp(),
            fences,
            signed_set,
            write_started: AtomicBool::new(false),
            rebind_started: AtomicBool::new(false),
            deadline,
        };
        if !self.recovered_fences_are_current(&observed, snapshot) {
            return Err(Error::Unknown);
        }
        Ok(observed)
    }

    /// Recheck while an independently re-locked, unchanged boundary is held.
    pub fn recovered_fences_are_current(
        &self,
        observed: &RecoveredNodeFenceSet,
        snapshot: &LockedActiveFenceSnapshot<'_, '_>,
    ) -> bool {
        Arc::ptr_eq(&self.owner, &observed.owner)
            && Instant::now() < observed.deadline
            && snapshot.stamp() == observed.stamp
            && self
                .verifier
                .verify_recovery_set(&observed.signed_set)
                .is_ok()
            && observed.signed_set.material.claim_count as usize == observed.fences.len()
            && fence_recovery_claims_digest(
                &observed
                    .fences
                    .iter()
                    .map(|item| (&item.plan, &item.signed))
                    .collect::<Vec<_>>(),
            )
            .is_ok_and(|digest| digest == observed.signed_set.material.claims_digest)
            && self.fence.recovery_requests_drained(&observed.checkpoint) == Ok(true)
            && observed
                .fences
                .iter()
                .map(|item| LocalGovernanceFencePlan::from_fence_plan(&item.plan))
                .collect::<Result<Vec<_>, _>>()
                .is_ok_and(|plans| {
                    self.fence
                        .recovery_active_plans_match(&observed.checkpoint, &plans)
                        == Ok(true)
                })
            && observed.fences.iter().all(|item| {
                let prospective_valid =
                    match (&item.preparing_ack, item.signed.material.next_live_digest) {
                        (Some(ack), Some(digest)) => {
                            let mut expected = item.signed.material.fence.clone();
                            expected.evidence_digest = digest;
                            digest == *item.evidence.next_live_digest()
                                && ack.material == expected
                                && self.verifier.verify(&item.plan, ack).is_ok()
                        }
                        (None, None) => true,
                        _ => false,
                    };
                prospective_valid
                    && self
                        .verifier
                        .verify_recovery(&item.plan, &item.signed)
                        .is_ok()
                    && self
                        .fence
                        .recheck_recovery_drain_evidence(
                            &observed.checkpoint,
                            &item.plan,
                            &item.evidence,
                        )
                        .is_ok()
            })
            && Instant::now() < observed.deadline
            && self.fence.recovery_requests_drained(&observed.checkpoint) == Ok(true)
    }

    /// Commit this exact signed set at most once, then read it back using a
    /// fresh connection. Cancellation or a lost COMMIT response is UNKNOWN;
    /// callers retain the same observed identity for read-only reconciliation.
    pub async fn persist_recovered_fences(
        &self,
        observed: &RecoveredNodeFenceSet,
        timeout: Duration,
    ) -> Result<RecoveryFenceSetReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        if !Arc::ptr_eq(&self.owner, &observed.owner)
            || observed
                .write_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(Error::Unknown);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let staged = async {
                let mut snapshot = relock_unchanged_active_fence_snapshot(
                    &mut tx,
                    &self.database,
                    &observed.stamp,
                    &self.verifier,
                    &self.governance,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                if !self.recovered_fences_are_current(observed, &snapshot) {
                    return Err(Error::Unknown);
                }
                let claims: Vec<_> = observed
                    .fences
                    .iter()
                    .map(|item| item.signed.clone())
                    .collect();
                stage_recovery_set_in_transaction(
                    &mut snapshot,
                    &self.database,
                    &observed.signed_set,
                    &claims,
                    &self.verifier,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                if !self.recovered_fences_are_current(observed, &snapshot) {
                    return Err(Error::Unknown);
                }
                Ok(())
            }
            .await;
            if staged.is_err() {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            let committed = tx.commit().await;
            drop(connection);
            let receipt = self
                .reconcile_recovered_fences_inner(observed, timeout)
                .await?;
            if committed.is_err() {
                metrics::counter!("astral_unified_recovery_set_commit_ambiguous_total")
                    .increment(1);
            }
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        report("recovery_fences_persist", started, result.is_ok());
        result
    }

    /// Read only: this proves the exact signed historical set on the pinned
    /// writer while its durable boundary is unchanged. It does not prove the
    /// process-local evidence remains current or permit node admission.
    pub async fn reconcile_recovered_fences(
        &self,
        observed: &RecoveredNodeFenceSet,
        timeout: Duration,
    ) -> Result<RecoveryFenceSetReceipt, GovernanceFenceNodeError> {
        validate_timeout(timeout)?;
        if !Arc::ptr_eq(&self.owner, &observed.owner) {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(
            timeout,
            self.reconcile_recovered_fences_inner(observed, timeout),
        )
        .await
        .unwrap_or(Err(GovernanceFenceNodeError::Unknown));
        report("recovery_fences_reconcile", started, result.is_ok());
        result
    }

    async fn reconcile_recovered_fences_inner(
        &self,
        observed: &RecoveredNodeFenceSet,
        timeout: Duration,
    ) -> Result<RecoveryFenceSetReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let result = async {
            let mut snapshot = relock_unchanged_active_fence_snapshot(
                &mut tx,
                &self.database,
                &observed.stamp,
                &self.verifier,
                &self.governance,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let claims: Vec<_> = observed
                .fences
                .iter()
                .map(|item| item.signed.clone())
                .collect();
            read_recovery_set_in_transaction(
                &mut snapshot,
                &self.database,
                &observed.signed_set,
                &claims,
                &self.verifier,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)
        }
        .await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        result
    }

    /// Commit the exact PREPARING rebindings once, while this node remains
    /// isolated. A separate read reconciles the same signatures after COMMIT.
    pub async fn persist_recovered_preparing_acks(
        &self,
        observed: &RecoveredNodeFenceSet,
        timeout: Duration,
    ) -> Result<RecoveredPreparingAcksReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        if !Arc::ptr_eq(&self.owner, &observed.owner)
            || observed.preparing_acknowledgements().next().is_none()
            || observed
                .rebind_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(Error::Unknown);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let staged = async {
                let mut snapshot = relock_unchanged_active_fence_snapshot(
                    &mut tx,
                    &self.database,
                    &observed.stamp,
                    &self.verifier,
                    &self.governance,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                if !self.recovered_fences_are_current(observed, &snapshot) {
                    return Err(Error::Unknown);
                }
                let claims: Vec<_> = observed.signed().cloned().collect();
                let acks: Vec<_> = observed.preparing_acknowledgements().cloned().collect();
                stage_recovered_preparing_acks_in_transaction(
                    &mut snapshot,
                    &self.database,
                    &observed.signed_set,
                    &claims,
                    &acks,
                    &self.verifier,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                if !self.recovered_fences_are_current(observed, &snapshot) {
                    return Err(Error::Unknown);
                }
                Ok(())
            }
            .await;
            if staged.is_err() {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            let committed = tx.commit().await;
            drop(connection);
            let receipt = self
                .reconcile_recovered_preparing_acks_inner(observed, timeout)
                .await?;
            if committed.is_err() {
                metrics::counter!("astral_unified_recovered_preparing_ack_commit_ambiguous_total")
                    .increment(1);
            }
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        report("recovery_preparing_acks_persist", started, result.is_ok());
        result
    }

    /// Read only: proves historical rows for the same signed operation while
    /// the pinned durable snapshot is unchanged. It does not establish READY.
    pub async fn reconcile_recovered_preparing_acks(
        &self,
        observed: &RecoveredNodeFenceSet,
        timeout: Duration,
    ) -> Result<RecoveredPreparingAcksReceipt, GovernanceFenceNodeError> {
        validate_timeout(timeout)?;
        if !Arc::ptr_eq(&self.owner, &observed.owner) {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(
            timeout,
            self.reconcile_recovered_preparing_acks_inner(observed, timeout),
        )
        .await
        .unwrap_or(Err(GovernanceFenceNodeError::Unknown));
        report("recovery_preparing_acks_reconcile", started, result.is_ok());
        result
    }

    async fn reconcile_recovered_preparing_acks_inner(
        &self,
        observed: &RecoveredNodeFenceSet,
        timeout: Duration,
    ) -> Result<RecoveredPreparingAcksReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let result = async {
            let mut snapshot = relock_unchanged_active_fence_snapshot(
                &mut tx,
                &self.database,
                &observed.stamp,
                &self.verifier,
                &self.governance,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let claims: Vec<_> = observed.signed().cloned().collect();
            let acks: Vec<_> = observed.preparing_acknowledgements().cloned().collect();
            read_recovered_preparing_acks_in_transaction(
                &mut snapshot,
                &self.database,
                &observed.signed_set,
                &claims,
                &acks,
                &self.verifier,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)
        }
        .await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        result
    }
}

impl GovernanceFenceNode {
    /// Clear local isolation only after the exact RECOVERING -> READY member
    /// transition has been durably committed and independently reconciled.
    /// The method rechecks every restored drain observation against the same
    /// checkpoint before advancing the local fence generation exactly once.
    pub fn release_recovered_fences(
        &self,
        observed: &RecoveredNodeFenceSet,
        completed: &super::member_transition::PreparedNodeMemberTransition,
    ) -> Result<
        policy_engine::unified_request_fence::LocalServiceLeaseEpoch,
        GovernanceFenceNodeError,
    > {
        use GovernanceFenceNodeError as Error;
        let Some(digest) = completed.reconciled_digest() else {
            return Err(Error::Unknown);
        };
        let material = &completed.signed().material;
        let next_generation = material.next_generation().map_err(|_| Error::Unknown)?;
        if !Arc::ptr_eq(&self.owner, &observed.owner)
            || !Arc::ptr_eq(&self.owner, &completed.owner_for_check())
            || material.kind
                != astral_types::unified_authorization::FenceMemberTransitionKind::FinishRecovery
            || material.cluster_id != self.membership.cluster_id()
            || material.database_fingerprint != self.database.fingerprint()
            || material.membership_generation != self.membership.generation()
            || material.membership_digest != *self.membership.digest()
            || material.node_id != self.node
            || material.expected_node_generation != self.runtime_generation().get()
            || material.expected_incarnation != Some(self.incarnation)
            || material.next_incarnation != self.incarnation
            || material.operation_id != observed.signed_set().material.operation_id
            || self
                .verifier
                .verify_member_transition(completed.signed())
                .is_err()
            || !self
                .fence
                .recovery_checkpoint_is_current(&completed.checkpoint_for_check())
            || !self
                .fence
                .recovery_requests_drained(&completed.checkpoint_for_check())
                .unwrap_or(false)
        {
            return Err(Error::Unknown);
        }
        for item in &observed.fences {
            if self
                .fence
                .recheck_recovery_drain_evidence(
                    &completed.checkpoint_for_check(),
                    &item.plan,
                    &item.evidence,
                )
                .is_err()
            {
                return Err(Error::Unknown);
            }
        }
        let checkpoint = completed.checkpoint_for_check();
        let local = checkpoint
            .next_local_generation()
            .map_err(|_| Error::Unknown)?;
        let epoch = self
            .fence
            .record_recovery_completed(&checkpoint, local, digest)
            .map_err(|_| Error::Unknown)?;
        self.advance_runtime_generation(next_generation)
            .inspect_err(|_| {
                let _ = self.fence.isolate();
            })?;
        Ok(epoch)
    }
}
