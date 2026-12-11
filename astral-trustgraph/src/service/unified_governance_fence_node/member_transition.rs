//! Isolate locally before issuing a signed durable member transition.
//!
//! This never marks a node READY or proves exclusive process ownership.

use super::*;
use astral_db::unified_governance_fence::{
    reconcile_member_transition, stage_member_transition_in_transaction,
    FenceMemberTransitionError, MemberTransitionReceipt,
};
use astral_types::unified_authorization::{
    FenceMemberTransitionKind, FenceMemberTransitionMaterial, SignedFenceMemberTransition,
};
use policy_engine::unified_request_fence::LocalRecoveryCheckpoint;
use sqlx::Connection;

/// Retain this exact signed operation after UNKNOWN; do not blindly replay it.
pub struct PreparedNodeMemberTransition {
    owner: Arc<()>,
    checkpoint: LocalRecoveryCheckpoint,
    signed: SignedFenceMemberTransition,
    reconciled_digest: Option<[u8; 32]>,
    started: AtomicBool,
}
impl PreparedNodeMemberTransition {
    pub fn signed(&self) -> &SignedFenceMemberTransition {
        &self.signed
    }
    pub fn reconciled_digest(&self) -> Option<&[u8; 32]> {
        self.reconciled_digest.as_ref()
    }
    pub(crate) fn recovery_completion(
        owner: Arc<()>,
        checkpoint: LocalRecoveryCheckpoint,
        material: FenceMemberTransitionMaterial,
        signed: SignedFenceMemberTransition,
        completion_digest: [u8; 32],
    ) -> Result<Self, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if signed.material != material
            || material.kind != FenceMemberTransitionKind::FinishRecovery
            || completion_digest == [0; 32]
        {
            return Err(Error::Unknown);
        }
        Ok(Self {
            owner,
            checkpoint,
            signed,
            reconciled_digest: Some(completion_digest),
            started: AtomicBool::new(false),
        })
    }

    pub(crate) fn owner_for_check(&self) -> Arc<()> {
        Arc::clone(&self.owner)
    }
    pub(crate) fn checkpoint_for_check(&self) -> LocalRecoveryCheckpoint {
        self.checkpoint.clone()
    }
}

impl GovernanceFenceNode {
    /// Isolate this exact node before signing. The material's revision and
    /// previous database state must come from an independently locked writer
    /// observation; the signature alone cannot prove exclusive deployment ownership.
    pub fn prepare_member_transition(
        &self,
        material: FenceMemberTransitionMaterial,
    ) -> Result<PreparedNodeMemberTransition, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if material.node_id != self.node || material.validate_for(&self.membership).is_err() {
            return Err(Error::Invalid);
        }
        let matches_owner = match material.kind {
            FenceMemberTransitionKind::IsolateReady
            | FenceMemberTransitionKind::IsolateRecovering => {
                material.expected_incarnation == Some(self.incarnation)
                    && material.expected_node_generation == self.runtime_generation().get()
            }
            FenceMemberTransitionKind::BeginRecovery => {
                material.next_incarnation == self.incarnation
                    && material.next_generation().ok() == Some(self.runtime_generation().get())
            }
            FenceMemberTransitionKind::FinishRecovery => {
                material.expected_incarnation == Some(self.incarnation)
                    && material.next_incarnation == self.incarnation
                    && material.expected_node_generation == self.runtime_generation().get()
            }
        };
        if !matches_owner {
            return Err(Error::Invalid);
        }
        self.fence.isolate().map_err(|_| Error::Unknown)?;
        let checkpoint = self
            .fence
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        let message = material
            .signature_message(&self.membership)
            .map_err(|_| Error::Invalid)?;
        let signed = SignedFenceMemberTransition {
            material,
            signature: self.signer.sign(&message).to_bytes(),
        };
        self.verifier
            .verify_member_transition(&signed)
            .map_err(|_| Error::Unknown)?;
        if !self.fence.recovery_checkpoint_is_current(&checkpoint) {
            return Err(Error::Unknown);
        }
        Ok(PreparedNodeMemberTransition {
            owner: Arc::clone(&self.owner),
            checkpoint,
            signed,
            reconciled_digest: None,
            started: AtomicBool::new(false),
        })
    }

    fn prepare_observed_member_transition(
        &self,
        material: FenceMemberTransitionMaterial,
    ) -> Result<PreparedNodeMemberTransition, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if material.node_id != self.node
            || material.validate_for(&self.membership).is_err()
            || !matches!(
                material.kind,
                FenceMemberTransitionKind::IsolateReady
                    | FenceMemberTransitionKind::IsolateRecovering
            )
            || material.expected_incarnation.is_none()
            || material.next_incarnation != material.expected_incarnation.unwrap()
        {
            return Err(Error::Invalid);
        }
        self.fence.isolate().map_err(|_| Error::Unknown)?;
        let checkpoint = self
            .fence
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        let message = material
            .signature_message(&self.membership)
            .map_err(|_| Error::Invalid)?;
        let signed = SignedFenceMemberTransition {
            material,
            signature: self.signer.sign(&message).to_bytes(),
        };
        self.verifier
            .verify_member_transition(&signed)
            .map_err(|_| Error::Unknown)?;
        if !self.fence.recovery_checkpoint_is_current(&checkpoint) {
            return Err(Error::Unknown);
        }
        Ok(PreparedNodeMemberTransition {
            owner: Arc::clone(&self.owner),
            checkpoint,
            signed,
            reconciled_digest: None,
            started: AtomicBool::new(false),
        })
    }

    /// Bring the exact pinned incarnation/generation into RECOVERING. A fresh
    /// row begins directly; an older READY/RECOVERING/ISOLATED incarnation is
    /// isolated first when the deployment's pinned target is exactly two (or
    /// one, when already isolated) generations ahead. Any other relationship is
    /// a manifest drift and fails closed.
    pub async fn ensure_pinned_recovery(
        &self,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        // Concurrent cluster membership changes are safe to re-read: each
        // attempt rebuilds the signed transition from the new CAS base. A
        // durable unknown is never retried here.
        for attempt in 0..4 {
            match self.ensure_pinned_recovery_once(timeout).await {
                Ok(()) => return Ok(()),
                Err(GovernanceFenceNodeError::Conflict) if attempt < 3 => continue,
                Err(error) => return Err(error),
            }
        }
        Err(GovernanceFenceNodeError::Conflict)
    }

    async fn ensure_pinned_recovery_once(
        &self,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use astral_db::unified_governance_fence::FenceNodeState;
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        let member = {
            let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
            let member = {
                let locked = lock_fence_membership_in_transaction(
                    &mut tx,
                    &self.database,
                    &self.membership,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                locked
                    .nodes()
                    .iter()
                    .find(|node| node.node_id() == self.node)
                    .cloned()
            };
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            member.ok_or(Error::Unknown)?
        };
        // The pinned recovery state is already durable and owned by this
        // process incarnation.
        if member.state() == FenceNodeState::Recovering
            && member.incarnation_id() == Some(self.incarnation)
            && member.generation() == self.generation.get()
        {
            self.fence_isolate()?;
            return Ok(());
        }
        let pinned = self.generation.get();
        let existing = member.generation();
        let existing_incarnation = member.incarnation_id();
        if existing_incarnation == Some(self.incarnation) {
            return Err(Error::Unknown);
        }
        let base = FenceMemberTransitionMaterial {
            operation_id: AuthorizationId::from_bytes(*uuid::Uuid::new_v4().as_bytes()),
            cluster_id: self.membership.cluster_id(),
            database_fingerprint: self.database.fingerprint(),
            membership_generation: self.membership.generation(),
            membership_digest: *self.membership.digest(),
            node_id: self.node,
            expected_revision: self.current_membership_revision(timeout).await?,
            expected_node_generation: existing,
            expected_incarnation: existing_incarnation,
            next_incarnation: existing_incarnation.unwrap_or(self.incarnation),
            kind: FenceMemberTransitionKind::BeginRecovery,
        };
        let first = match member.state() {
            FenceNodeState::Isolated
                if (member.incarnation_id().is_none() && existing == 0)
                    || existing.checked_add(1) == Some(pinned) =>
            {
                let prepared = self.prepare_member_transition(FenceMemberTransitionMaterial {
                    kind: FenceMemberTransitionKind::BeginRecovery,
                    next_incarnation: self.incarnation,
                    ..base
                })?;
                self.persist_member_transition(&prepared, timeout).await?;
                // The pinned incarnation is already RECOVERING; startup now
                // hands the isolated fence to the recovery owner.
                return Ok(());
            }
            FenceNodeState::Ready if existing.checked_add(2) == Some(pinned) => self
                .prepare_observed_member_transition(FenceMemberTransitionMaterial {
                    kind: FenceMemberTransitionKind::IsolateReady,
                    ..base
                })?,
            FenceNodeState::Recovering if existing.checked_add(2) == Some(pinned) => self
                .prepare_observed_member_transition(FenceMemberTransitionMaterial {
                    kind: FenceMemberTransitionKind::IsolateRecovering,
                    ..base
                })?,
            _ => return Err(Error::Unknown),
        };
        let isolated = self.persist_member_transition(&first, timeout).await?;
        let begin = FenceMemberTransitionMaterial {
            operation_id: AuthorizationId::from_bytes(*uuid::Uuid::new_v4().as_bytes()),
            cluster_id: self.membership.cluster_id(),
            database_fingerprint: self.database.fingerprint(),
            membership_generation: self.membership.generation(),
            membership_digest: *self.membership.digest(),
            node_id: self.node,
            expected_revision: self.current_membership_revision(timeout).await?,
            expected_node_generation: isolated.generation(),
            expected_incarnation: existing_incarnation,
            next_incarnation: self.incarnation,
            kind: FenceMemberTransitionKind::BeginRecovery,
        };
        // BeginRecovery requires a new incarnation after isolation. The pinned
        // target must therefore be one generation ahead of the isolated row.
        if begin.next_incarnation != self.incarnation
            || begin.expected_incarnation != existing_incarnation
            || begin.next_generation().ok() != Some(pinned)
            || begin.expected_node_generation.checked_add(1) != Some(pinned)
        {
            return Err(Error::Unknown);
        }
        let prepared = self.prepare_member_transition(begin)?;
        self.persist_member_transition(&prepared, timeout).await?;
        Ok(())
    }

    async fn current_membership_revision(
        &self,
        timeout: Duration,
    ) -> Result<std::num::NonZeroU64, GovernanceFenceNodeError> {
        use astral_db::unified_governance_fence::lock_fence_membership_in_transaction;
        use GovernanceFenceNodeError as Error;
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let locked = lock_fence_membership_in_transaction(
            &mut tx,
            &self.database,
            &self.membership,
            timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let revision = locked.cluster_revision();
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(revision)
    }

    fn check_member_transition(
        &self,
        prepared: &PreparedNodeMemberTransition,
    ) -> Result<(), GovernanceFenceNodeError> {
        if !Arc::ptr_eq(&self.owner, &prepared.owner)
            || !self
                .fence
                .recovery_checkpoint_is_current(&prepared.checkpoint)
            || self
                .verifier
                .verify_member_transition(&prepared.signed)
                .is_err()
        {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        Ok(())
    }

    /// Stage and COMMIT at most once. A fresh read of the original signed
    /// operation is required after COMMIT, including a lost response. Isolation
    /// remains in place throughout, including on timeout or cancellation.
    pub async fn persist_member_transition(
        &self,
        prepared: &PreparedNodeMemberTransition,
        timeout: Duration,
    ) -> Result<MemberTransitionReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        self.check_member_transition(prepared)?;
        if prepared
            .started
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
            let staged = stage_member_transition_in_transaction(
                &mut tx,
                &self.database,
                &self.membership,
                &prepared.signed,
                &self.verifier,
                prepared.reconciled_digest.as_ref(),
                timeout,
            )
            .await;
            if let Err(error) = staged {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(match error {
                    FenceMemberTransitionError::Conflict => Error::Conflict,
                    FenceMemberTransitionError::Unknown => Error::Unknown,
                });
            }
            if self.check_member_transition(prepared).is_err() {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            let committed = tx.commit().await;
            drop(connection);
            // A COMMIT-time CAS loser is safe to rebuild from a fresh state.
            // Once COMMIT may have happened, a conflicting reconciliation is
            // not retryable evidence; startup must fail closed for ownership.
            let receipt = match self
                .reconcile_member_transition_inner(prepared, timeout)
                .await
            {
                Ok(receipt) => receipt,
                Err(Error::Conflict) => return Err(Error::Unknown),
                Err(error) => return Err(error),
            };
            if committed.is_err() {
                metrics::counter!("astral_unified_node_member_commit_ambiguous_total").increment(1);
            }
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        report("member_transition_persist", started, result.is_ok());
        result
    }

    /// Reconcile the exact original signed operation without writing or
    /// replaying it. This remains a deny-only fact and keeps isolation active.
    pub async fn reconcile_member_transition(
        &self,
        prepared: &PreparedNodeMemberTransition,
        timeout: Duration,
    ) -> Result<MemberTransitionReceipt, GovernanceFenceNodeError> {
        validate_timeout(timeout)?;
        self.check_member_transition(prepared)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            timeout,
            self.reconcile_member_transition_inner(prepared, timeout),
        )
        .await
        .unwrap_or(Err(GovernanceFenceNodeError::Unknown));
        report("member_transition_reconcile", started, result.is_ok());
        result
    }

    async fn reconcile_member_transition_inner(
        &self,
        prepared: &PreparedNodeMemberTransition,
        timeout: Duration,
    ) -> Result<MemberTransitionReceipt, GovernanceFenceNodeError> {
        self.check_member_transition(prepared)?;
        let receipt = reconcile_member_transition(
            &self.pool,
            &self.database,
            &self.membership,
            &prepared.signed,
            &self.verifier,
            prepared.reconciled_digest.as_ref(),
            timeout,
        )
        .await
        .map_err(|error| match error {
            FenceMemberTransitionError::Conflict => GovernanceFenceNodeError::Conflict,
            _ => GovernanceFenceNodeError::Unknown,
        })?;
        self.check_member_transition(prepared)?;
        Ok(receipt)
    }
}
