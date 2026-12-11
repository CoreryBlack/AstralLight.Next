//! Bind a node's isolated content observation to two locked barrier snapshots.
//!
//! This remains an observation: it never changes durable membership or clears
//! isolation, and it cannot prove complete writer or deployment coverage.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_db::{
    unified_content_mirror::{
        capture_content_snapshot_with_signed_dynamic_publications,
        compare_publication_checked_content, ContentMatchObservation, ContentMirror,
        ContentMirrorLimits, ContentObservation, ContentPublicationBudget,
    },
    unified_governance_fence::{
        lock_active_fence_snapshot, recover_committed_fence_ledger_in_transaction,
        recover_published_fence_ledger_in_transaction, relock_unchanged_active_fence_snapshot,
        relock_unchanged_preparing_fence_snapshot, ActiveFencePhase, ActiveFenceSnapshotStamp,
        FenceNodeState, LockedActiveFenceSnapshot, LockedPreparingFenceSnapshot,
        PreparingFenceSnapshotStamp,
    },
};
use astral_types::unified_authorization::AuthorizationId;
use policy_engine::unified_request_fence::{LocalRecoveryCheckpoint, LocalRequestFence};
use sqlx::{MySql, Transaction};

use super::governance_published::{
    recover_prepare_context_in_transaction, verify_notice_in_transaction,
};
use super::{UnifiedBootstrapSelfAuthority, UnifiedGovernanceReconcileError as Error};
use crate::service::unified_governance_fence_node::{
    GovernanceFenceNode, GovernanceFenceNodeError, GovernanceFenceNodeOwnership,
    GovernanceFenceNodeWorker, GovernanceFenceOwnershipObservation, NodeSubscriptionObservation,
    RecoveredNodeFenceSet,
};
use astral_db::unified_governance_fence::{RecoveredPreparingAcksReceipt, RecoveryFenceSetReceipt};
use astral_mq::unified_governance_fence::GovernanceFenceNoticePhase;
use uuid::Uuid;

/// Captured while the first verified barrier transaction remains locked.
pub struct FencedRecoveryBoundary {
    stamp: RecoveryStamp,
    checkpoint: LocalRecoveryCheckpoint,
    authority_instance: AuthorizationId,
    node_id: AuthorizationId,
    incarnation_id: AuthorizationId,
    node_generation: u64,
    deadline: Instant,
}

enum RecoveryStamp {
    Preparing(PreparingFenceSnapshotStamp),
    Active(ActiveFenceSnapshotStamp),
}

/// Created only by capturing and comparing content after a boundary exists.
pub struct FencedRecoveryComparison {
    boundary: FencedRecoveryBoundary,
    content: ContentMatchObservation,
    capture_started_at: Instant,
}

/// Holds the second set of database locks and borrows the exact local owners.
/// It is not a node-admission proof; the database can still be modified by
/// writers that do not participate in the cluster revision protocol.
pub struct LockedRecoveryComparison<'a, 'db> {
    snapshot: RecoverySnapshot<'a, 'db>,
    comparison: &'a FencedRecoveryComparison,
    mirror: &'a ContentMirror,
    fence: &'a LocalRequestFence,
    authority: &'a UnifiedBootstrapSelfAuthority,
    relock_started_at: Instant,
}

/// Both observations held under the same writer locks. This is still only a
/// candidate: omitted content families and writer/ingress coverage are not
/// proved, and dropping this value never changes membership or isolation.
pub struct LockedCandidateNodeRecovery<'c, 'a, 'db> {
    comparison: &'c LockedRecoveryComparison<'a, 'db>,
    node: &'c GovernanceFenceNode,
    observed: &'c RecoveredNodeFenceSet,
    receipt: RecoveryFenceSetReceipt,
    preparing_receipt: Option<RecoveredPreparingAcksReceipt>,
    content_commitment: [u8; 32],
    advanced_count: usize,
}

impl LockedCandidateNodeRecovery<'_, '_, '_> {
    pub fn operation_id(&self) -> AuthorizationId {
        self.receipt.operation_id()
    }
    pub fn content_commitment(&self) -> &[u8; 32] {
        &self.content_commitment
    }
    pub fn preparing_ack_count(&self) -> usize {
        self.preparing_receipt
            .as_ref()
            .map_or(0, |receipt| receipt.count())
    }
    pub fn advanced_count(&self) -> usize {
        self.advanced_count
    }

    pub fn is_current(&self) -> bool {
        self.comparison.is_current()
            && self.comparison.content_commitment() == Some(self.content_commitment)
            && self.comparison.active_snapshot().is_some_and(|snapshot| {
                let expected = snapshot
                    .plans()
                    .iter()
                    .filter(|item| {
                        item.phase()
                            == astral_db::unified_governance_fence::ActiveFencePhase::Preparing
                    })
                    .count();
                self.preparing_ack_count() == expected
                    && self.advanced_count
                        == snapshot
                            .plans()
                            .iter()
                            .filter(|item| item.phase() != ActiveFencePhase::Preparing)
                            .count()
                    && self.preparing_receipt.as_ref().is_none_or(|receipt| {
                        receipt.operation_id() == self.receipt.operation_id()
                            && receipt.node_id() == self.observed.signed_set().material.node_id
                    })
                    && self
                        .node
                        .recovered_fences_are_current(self.observed, snapshot)
            })
    }

    /// Test-only unowned candidate lease while both locked observations remain
    /// current. It does not set READY or clear isolation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_candidate_service_lease(&self, valid_for: Duration) -> Result<(), Error> {
        self.install_candidate_service_lease_inner(valid_for)
    }

    fn install_candidate_service_lease_inner(&self, valid_for: Duration) -> Result<(), Error> {
        if !self.is_current() {
            return Err(Error::Unknown);
        }
        self.comparison
            .install_candidate_service_lease_inner(valid_for)?;
        if !self.is_current() {
            let _ = self.comparison.fence.isolate();
            return Err(Error::Unknown);
        }
        Ok(())
    }

    /// Bind the candidate deadline to a prior session-ownership observation.
    /// The observation is acquired before the recovery transaction locks, and
    /// the capture started before that observation, so a successor's full
    /// previous-owner wait also covers this deadline. This does not mark READY
    /// or prove complete content, writers, in-flight effects or failover.
    pub fn install_owned_candidate_service_lease(
        &self,
        ownership: &GovernanceFenceOwnershipObservation,
        valid_for: Duration,
    ) -> Result<(), Error> {
        if self.comparison.comparison.capture_started_at > ownership.observed_at()
            || ownership.completed_at() > self.comparison.relock_started_at
            || !ownership.is_current_for(self.node)
            || !self.is_current()
        {
            return Err(Error::Unknown);
        }
        self.install_candidate_service_lease_inner(valid_for)?;
        if !ownership.is_current_for(self.node) || !self.is_current() {
            let _ = self.comparison.fence.isolate();
            return Err(Error::Unknown);
        }
        Ok(())
    }

    /// Prepare the durable completion transition while the same exact recovery
    /// locks and content commitment remain current. It is not service.
    pub fn prepare_recovery_completion(
        &mut self,
        observed: &RecoveredNodeFenceSet,
    ) -> Result<crate::service::unified_governance_fence_node::PreparedNodeMemberTransition, Error>
    {
        if !self.is_current()
            || !self.node.recovered_fences_are_current(
                observed,
                self.comparison.active_snapshot().ok_or(Error::Conflict)?,
            )
        {
            return Err(Error::Unknown);
        }
        let checkpoint = self
            .comparison
            .fence
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        let content_commitment = *self.content_commitment();
        match &self.comparison.snapshot {
            RecoverySnapshot::Active(snapshot) => self.node.prepare_recovery_completion(
                snapshot,
                observed,
                &checkpoint,
                &content_commitment,
            ),
            RecoverySnapshot::Preparing(_) => Err(
                crate::service::unified_governance_fence_node::GovernanceFenceNodeError::Unknown,
            ),
        }
        .map_err(|_| Error::Unknown)
    }
}

enum RecoverySnapshot<'a, 'db> {
    Preparing(LockedPreparingFenceSnapshot<'a, 'db>),
    Active(LockedActiveFenceSnapshot<'a, 'db>),
}
impl RecoverySnapshot<'_, '_> {
    fn matches(&self, expected: &RecoveryStamp) -> bool {
        match (self, expected) {
            (Self::Preparing(snapshot), RecoveryStamp::Preparing(stamp)) => {
                snapshot.stamp() == *stamp
            }
            (Self::Active(snapshot), RecoveryStamp::Active(stamp)) => snapshot.stamp() == *stamp,
            _ => false,
        }
    }
}

/// Reconstruct historical committed facts while retaining the exact active
/// snapshot locks. A valid ledger or publication is not a node admission.
async fn verify_advanced_recovery(
    authority: &UnifiedBootstrapSelfAuthority,
    snapshot: &mut LockedActiveFenceSnapshot<'_, '_>,
    deadline: Instant,
) -> Result<usize, Error> {
    let verifier = authority
        .governance_fence_verifier
        .as_ref()
        .ok_or(Error::Conflict)?;
    let governance = authority
        .governance_admission_verifier()
        .map_err(|_| Error::Unknown)?;
    if !verifier.matches_membership(snapshot.membership())
        || snapshot.governance_key() != &governance.pinned_key()
    {
        return Err(Error::Conflict);
    }
    let plans: Vec<_> = snapshot
        .plans()
        .iter()
        .filter(|item| item.phase() != ActiveFencePhase::Preparing)
        .map(|item| (item.phase(), item.plan().clone(), *item.request_digest()))
        .collect();
    for (phase, plan, request_digest) in &plans {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(Error::Unknown)?;
        let tx = snapshot.transaction();
        match phase {
            ActiveFencePhase::Committed => {
                let ledger = recover_committed_fence_ledger_in_transaction(
                    tx,
                    &authority.database,
                    plan,
                    request_digest,
                    verifier,
                    &governance,
                    remaining,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                recover_prepare_context_in_transaction(tx, plan, ledger.created_at())
                    .await
                    .map_err(|_| Error::Unknown)?;
            }
            ActiveFencePhase::Published => {
                let ledger = recover_published_fence_ledger_in_transaction(
                    tx,
                    &authority.database,
                    plan,
                    request_digest,
                    verifier,
                    &governance,
                    remaining,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let context = recover_prepare_context_in_transaction(tx, plan, ledger.created_at())
                    .await
                    .map_err(|_| Error::Unknown)?;
                verify_notice_in_transaction(
                    tx,
                    plan,
                    GovernanceFenceNoticePhase::Published,
                    3,
                    &context,
                    ledger.published_at(),
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let events: Vec<_> = ledger
                    .ledger()
                    .capture()
                    .items
                    .iter()
                    .map(|item| &item.event)
                    .collect();
                authority
                    .verify_governance_publication_events(tx, &events, &governance)
                    .await
                    .map_err(|_| Error::Unknown)?;
            }
            ActiveFencePhase::Preparing => return Err(Error::Unknown),
        }
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
    }
    snapshot
        .recheck_writer(&authority.database)
        .await
        .map_err(|_| Error::Unknown)?;
    if Instant::now() >= deadline {
        return Err(Error::Unknown);
    }
    Ok(plans.len())
}

impl<'a, 'db> LockedRecoveryComparison<'a, 'db> {
    fn active_snapshot(&self) -> Option<&LockedActiveFenceSnapshot<'a, 'db>> {
        match &self.snapshot {
            RecoverySnapshot::Active(snapshot) => Some(snapshot),
            _ => None,
        }
    }

    fn content_commitment(&self) -> Option<[u8; 32]> {
        self.comparison.content.commitment(self.mirror)
    }

    /// Bind a verified durable recovery set and a content comparison to the
    /// same node, local fence, incarnation and still-locked active snapshot.
    /// The returned borrow retains these locks and cannot admit the node.
    pub async fn verify_candidate_node_recovery<'c>(
        &'c mut self,
        node: &'c GovernanceFenceNode,
        observed: &'c RecoveredNodeFenceSet,
        timeout: Duration,
    ) -> Result<LockedCandidateNodeRecovery<'c, 'a, 'db>, Error> {
        let started = Instant::now();
        let boundary = &self.comparison.boundary;
        let material = &observed.signed_set().material;
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || !node.owns_recovery_fence(self.fence)
            || material.node_id != boundary.node_id
            || material.incarnation_id != boundary.incarnation_id
            || material.node_generation.get() != boundary.node_generation
            || !self.is_current()
        {
            return Err(Error::Conflict);
        }
        let content_commitment = self.content_commitment().ok_or(Error::Unknown)?;
        let remaining = boundary
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(Error::Unknown)?
            .min(timeout);
        let (receipt, preparing_receipt) = match &mut self.snapshot {
            RecoverySnapshot::Active(snapshot) => node
                .read_recovered_fences_locked(observed, snapshot, remaining)
                .await
                .map_err(|_| Error::Unknown)?,
            RecoverySnapshot::Preparing(_) => return Err(Error::Conflict),
        };
        let advanced_deadline = started
            .checked_add(timeout)
            .ok_or(Error::Conflict)?
            .min(self.comparison.boundary.deadline);
        let advanced_count = match &mut self.snapshot {
            RecoverySnapshot::Active(snapshot) => tokio::time::timeout_at(
                tokio::time::Instant::from_std(advanced_deadline),
                verify_advanced_recovery(self.authority, snapshot, advanced_deadline),
            )
            .await
            .map_err(|_| Error::Unknown)??,
            RecoverySnapshot::Preparing(_) => return Err(Error::Conflict),
        };
        if !self.is_current() || self.content_commitment() != Some(content_commitment) {
            return Err(Error::Unknown);
        }
        metrics::histogram!("astral_unified_candidate_node_recovery_verify_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_candidate_node_recovery_verify_total").increment(1);
        Ok(LockedCandidateNodeRecovery {
            comparison: self,
            node,
            observed,
            receipt,
            preparing_receipt,
            content_commitment,
            advanced_count,
        })
    }
    pub fn is_current(&self) -> bool {
        Instant::now() < self.comparison.boundary.deadline
            && self
                .fence
                .recovery_checkpoint_is_current(&self.comparison.boundary.checkpoint)
            && self
                .fence
                .recovery_requests_drained(&self.comparison.boundary.checkpoint)
                .unwrap_or(false)
            && self.comparison.content.is_current(self.mirror)
            && self.snapshot.matches(&self.comparison.boundary.stamp)
            && Instant::now() < self.comparison.boundary.deadline
            && self
                .fence
                .recovery_checkpoint_is_current(&self.comparison.boundary.checkpoint)
            && self
                .fence
                .recovery_requests_drained(&self.comparison.boundary.checkpoint)
                .unwrap_or(false)
            && self.comparison.content.is_current(self.mirror)
    }

    /// Test-only unowned candidate deadline. It never changes durable
    /// membership or clears isolation and is not an admission capability.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_candidate_service_lease(&self, valid_for: Duration) -> Result<(), Error> {
        self.install_candidate_service_lease_inner(valid_for)
    }

    fn install_candidate_service_lease_inner(&self, valid_for: Duration) -> Result<(), Error> {
        let started = Instant::now();
        if !self.is_current() {
            return Err(Error::Unknown);
        }
        self.fence
            .install_recovery_service_lease(
                &self.comparison.boundary.checkpoint,
                self.comparison.capture_started_at,
                valid_for,
            )
            .map_err(|_| Error::Unknown)?;
        if !self.is_current() {
            // The candidate was installed, so invalidate its checkpoint even
            // if content or the lock boundary changed concurrently.
            let _ = self.fence.isolate();
            return Err(Error::Unknown);
        }
        metrics::histogram!("astral_unified_recovery_candidate_lease_install_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_recovery_candidate_lease_install_total").increment(1);
        Ok(())
    }
}

impl UnifiedBootstrapSelfAuthority {
    fn recovery_mirror_matches(&self, mirror: &ContentMirror) -> bool {
        self.candidate_content_mirror
            .as_ref()
            .is_some_and(|configured| std::ptr::eq(configured.as_ref(), mirror))
    }

    /// Restore the observed deny-only plans and bind the exact recovering node
    /// incarnation. `node_id` and `incarnation_id` must come from deployment
    /// ownership, not from an unauthenticated request. The caller must end the
    /// first transaction before starting the independent content capture.
    pub fn begin_fenced_content_recovery(
        &self,
        snapshot: &LockedPreparingFenceSnapshot<'_, '_>,
        node_id: AuthorizationId,
        incarnation_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<FencedRecoveryBoundary, Error> {
        if self.candidate_content_mirror.is_none()
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || node_id.as_bytes() == &[0; 16]
            || incarnation_id.as_bytes() == &[0; 16]
        {
            return Err(Error::Conflict);
        }
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Conflict)?;
        let node = snapshot
            .nodes()
            .iter()
            .find(|node| node.node_id() == node_id)
            .ok_or(Error::Conflict)?;
        if node.state() != FenceNodeState::Recovering
            || node.incarnation_id() != Some(incarnation_id)
        {
            return Err(Error::Conflict);
        }
        self.restore_local_preparing_fences(snapshot)?;
        let checkpoint = self
            .local_request_fence
            .as_ref()
            .ok_or(Error::Conflict)?
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        Ok(FencedRecoveryBoundary {
            stamp: RecoveryStamp::Preparing(snapshot.stamp()),
            checkpoint,
            authority_instance: self.instance_id,
            node_id,
            incarnation_id,
            node_generation: node.generation(),
            deadline,
        })
    }

    /// Restore all known active plans under the first locked recovery boundary.
    /// Advanced phases remain deny-only until their outcomes and local content
    /// are independently verified; this operation does not release isolation.
    pub fn begin_active_fenced_content_recovery(
        &self,
        snapshot: &LockedActiveFenceSnapshot<'_, '_>,
        node_id: AuthorizationId,
        incarnation_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<FencedRecoveryBoundary, Error> {
        if self.candidate_content_mirror.is_none()
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || node_id.as_bytes() == &[0; 16]
            || incarnation_id.as_bytes() == &[0; 16]
        {
            return Err(Error::Conflict);
        }
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Conflict)?;
        let node = snapshot
            .nodes()
            .iter()
            .find(|node| node.node_id() == node_id)
            .ok_or(Error::Conflict)?;
        if node.state() != FenceNodeState::Recovering
            || node.incarnation_id() != Some(incarnation_id)
        {
            return Err(Error::Conflict);
        }
        self.restore_local_active_fences(snapshot)?;
        let checkpoint = self
            .local_request_fence
            .as_ref()
            .ok_or(Error::Conflict)?
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        Ok(FencedRecoveryBoundary {
            stamp: RecoveryStamp::Active(snapshot.stamp()),
            checkpoint,
            authority_instance: self.instance_id,
            node_id,
            incarnation_id,
            node_generation: node.generation(),
            deadline,
        })
    }

    /// Load a bounded database image into the local candidate root while the
    /// node is isolated. This is only a first capture: callers must perform a
    /// separate content comparison and re-lock the original barrier boundary.
    /// The candidate root is not yet the policy engine's authority.
    pub async fn load_active_recovery_content(
        &self,
        boundary: &FencedRecoveryBoundary,
        mirror: &ContentMirror,
        limits: ContentMirrorLimits,
        publication_budget: ContentPublicationBudget,
    ) -> Result<ContentObservation, Error> {
        if !self.recovery_mirror_matches(mirror)
            || boundary.authority_instance != self.instance_id
            || !matches!(&boundary.stamp, RecoveryStamp::Active(_))
        {
            return Err(Error::Conflict);
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        if !fence.recovery_checkpoint_is_current(&boundary.checkpoint) {
            return Err(Error::Unknown);
        }
        let remaining = boundary
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or(Error::Unknown)?;
        let expected = mirror.observe();
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let anchors: Vec<_> = self.anchors.values().cloned().collect();
        let candidate = capture_content_snapshot_with_signed_dynamic_publications(
            &self.pool,
            &self.database,
            limits,
            remaining,
            &anchors,
            &verifier,
            publication_budget,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        if Instant::now() >= boundary.deadline
            || !fence.recovery_checkpoint_is_current(&boundary.checkpoint)
            || !mirror.is_current(&expected)
        {
            return Err(Error::Unknown);
        }
        let image = candidate
            .into_snapshot()
            .into_image()
            .map_err(|_| Error::Unknown)?;
        let published = mirror
            .publish(&expected, image)
            .map_err(|_| Error::Unknown)?;
        if Instant::now() >= boundary.deadline
            || !fence.recovery_checkpoint_is_current(&boundary.checkpoint)
            || !mirror.is_current(&published)
        {
            // A race or timeout after CAS must never be interpreted as a
            // successful recovery; invalidate any competing local release.
            let _ = fence.isolate();
            return Err(Error::Unknown);
        }
        Ok(published)
    }

    /// Capture from the configured writer and compare every represented byte.
    /// Static anchors come from configuration; additional dynamic anchors must
    /// verify against the configured authority key within the same snapshot.
    pub async fn compare_fenced_recovery_content(
        &self,
        boundary: FencedRecoveryBoundary,
        mirror: &ContentMirror,
        limits: ContentMirrorLimits,
        publication_budget: ContentPublicationBudget,
    ) -> Result<FencedRecoveryComparison, Error> {
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        if !self.recovery_mirror_matches(mirror)
            || boundary.authority_instance != self.instance_id
            || !fence.recovery_checkpoint_is_current(&boundary.checkpoint)
        {
            return Err(Error::Conflict);
        }
        if !fence
            .recovery_requests_drained(&boundary.checkpoint)
            .map_err(|_| Error::Unknown)?
        {
            return Err(Error::Unknown);
        }
        let remaining = boundary
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or(Error::Unknown)?;
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let anchors: Vec<_> = self.anchors.values().cloned().collect();
        let capture_started_at = Instant::now();
        let snapshot = capture_content_snapshot_with_signed_dynamic_publications(
            &self.pool,
            &self.database,
            limits,
            remaining,
            &anchors,
            &verifier,
            publication_budget,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let remaining = boundary
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or(Error::Unknown)?;
        let content = compare_publication_checked_content(mirror, &snapshot, remaining)
            .map_err(|_| Error::Unknown)?;
        if !fence.recovery_checkpoint_is_current(&boundary.checkpoint)
            || !fence
                .recovery_requests_drained(&boundary.checkpoint)
                .unwrap_or(false)
            || !content.is_current(mirror)
        {
            return Err(Error::Unknown);
        }
        Ok(FencedRecoveryComparison {
            boundary,
            content,
            capture_started_at,
        })
    }

    /// Reacquire and retain all barrier locks around the final local check.
    /// On failure or cancellation, the caller must roll back and discard the
    /// transaction connection. No node state is modified by this method.
    pub async fn lock_unchanged_fenced_recovery<'a, 'db>(
        &'a self,
        tx: &'a mut Transaction<'db, MySql>,
        mirror: &'a ContentMirror,
        comparison: &'a FencedRecoveryComparison,
    ) -> Result<LockedRecoveryComparison<'a, 'db>, Error> {
        let relock_started_at = Instant::now();
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if !self.recovery_mirror_matches(mirror)
            || comparison.boundary.authority_instance != self.instance_id
            || !fence.recovery_checkpoint_is_current(&comparison.boundary.checkpoint)
            || !comparison.content.is_current(mirror)
        {
            return Err(Error::Conflict);
        }
        let remaining = comparison
            .boundary
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or(Error::Unknown)?;
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let snapshot = match &comparison.boundary.stamp {
            RecoveryStamp::Preparing(stamp) => RecoverySnapshot::Preparing(
                relock_unchanged_preparing_fence_snapshot(
                    tx,
                    &self.database,
                    stamp,
                    verifier,
                    &governance,
                    remaining,
                )
                .await
                .map_err(|_| Error::Unknown)?,
            ),
            RecoveryStamp::Active(stamp) => RecoverySnapshot::Active(
                relock_unchanged_active_fence_snapshot(
                    tx,
                    &self.database,
                    stamp,
                    verifier,
                    &governance,
                    remaining,
                )
                .await
                .map_err(|_| Error::Unknown)?,
            ),
        };
        let result = LockedRecoveryComparison {
            snapshot,
            comparison,
            mirror,
            fence,
            authority: self,
            relock_started_at,
        };
        if !result.is_current() {
            return Err(Error::Unknown);
        }
        Ok(result)
    }
}

fn recovery_content_limits() -> ContentMirrorLimits {
    ContentMirrorLimits::new(100_000, 256 * 1024 * 1024, Duration::from_secs(5))
        .expect("recovery content limits are valid")
}

fn recovery_publication_budget() -> ContentPublicationBudget {
    ContentPublicationBudget::new(4096, 100_000, 100_000, 65_536, 1_000_000, 64 * 1024 * 1024)
        .expect("recovery publication budget is valid")
}

fn recovery_error(value: GovernanceFenceNodeError) -> Error {
    let _ = value;
    Error::Unknown
}

impl UnifiedBootstrapSelfAuthority {
    /// Own this node, prove its full active-set/content recovery, transition
    /// the pinned member to READY, and release only this verified local fence.
    /// A failure or cancellation leaves the fence isolated; an uncertain commit
    /// is never replayed by the next startup.
    pub async fn recover_owned_session_fence_node(
        &self,
        node: &Arc<GovernanceFenceNode>,
        worker: &GovernanceFenceNodeWorker,
    ) -> Result<Arc<GovernanceFenceNodeOwnership>, Error> {
        let started = Instant::now();
        let deadline = started
            .checked_add(Duration::from_secs(90))
            .ok_or(Error::Unknown)?;
        if *worker.observation().borrow() != NodeSubscriptionObservation::WaitingRecovery {
            return Err(Error::Conflict);
        }
        let ownership = Arc::new(
            GovernanceFenceNodeOwnership::acquire(node, Duration::from_secs(10))
                .await
                .map_err(recovery_error)?,
        );
        let ownership_observation = ownership
            .observe(node, Duration::from_secs(1))
            .await
            .map_err(recovery_error)?;
        let operation_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let active = lock_active_fence_snapshot(
            &mut tx,
            &self.database,
            node.membership(),
            self.governance_fence_verifier
                .as_ref()
                .ok_or(Error::Conflict)?,
            &self
                .governance_admission_verifier()
                .map_err(|_| Error::Unknown)?,
            Duration::from_secs(30),
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let boundary = self
            .begin_active_fenced_content_recovery(
                &active,
                node.node_id(),
                node.incarnation(),
                Duration::from_secs(30),
            )
            .map_err(|_| Error::Unknown)?;
        let observed = node
            .observe_recovered_fences(&active, operation_id, Duration::from_secs(30))
            .map_err(recovery_error)?;
        drop(active);
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        node.persist_recovered_fences(&observed, Duration::from_secs(30))
            .await
            .map_err(recovery_error)?;
        if observed.preparing_acknowledgements().next().is_some() {
            node.persist_recovered_preparing_acks(&observed, Duration::from_secs(30))
                .await
                .map_err(recovery_error)?;
        }
        self.load_active_recovery_content(
            &boundary,
            self.candidate_content_mirror
                .as_ref()
                .ok_or(Error::Conflict)?,
            recovery_content_limits(),
            recovery_publication_budget(),
        )
        .await?;
        let comparison = self
            .compare_fenced_recovery_content(
                boundary,
                self.candidate_content_mirror
                    .as_ref()
                    .ok_or(Error::Conflict)?,
                recovery_content_limits(),
                recovery_publication_budget(),
            )
            .await?;
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let mut locked = self
            .lock_unchanged_fenced_recovery(
                &mut tx,
                self.candidate_content_mirror
                    .as_ref()
                    .ok_or(Error::Conflict)?,
                &comparison,
            )
            .await?;
        let mut verified = locked
            .verify_candidate_node_recovery(node, &observed, Duration::from_secs(30))
            .await?;
        verified.install_owned_candidate_service_lease(
            &ownership_observation,
            Duration::from_secs(2),
        )?;
        let completion = verified.prepare_recovery_completion(&observed)?;
        drop(locked);
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        node.persist_member_transition(&completion, Duration::from_secs(30))
            .await
            .map_err(recovery_error)?;
        node.release_recovered_fences(&observed, &completion)
            .map_err(recovery_error)?;
        if Instant::now() >= deadline || !node.fence_requires_service_lease() {
            let _ = node.fence_isolate();
            return Err(Error::Unknown);
        }
        metrics::histogram!("astral_unified_session_fence_recovery_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_session_fence_recovery_total").increment(1);
        Ok(ownership)
    }
}
