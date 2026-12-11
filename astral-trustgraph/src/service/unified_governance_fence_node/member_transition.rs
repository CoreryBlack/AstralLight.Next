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

    /// Register a newly pinned initial incarnation for recovery. This is only
    /// for the fresh ISOLATED generation-zero row created by the bootstrap
    /// owner; an existing serving incarnation must use its explicit transition.
    pub async fn ensure_initial_begin_recovery(
        &self,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use astral_db::unified_governance_fence::FenceNodeState;
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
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
        let Some(member) = member else {
            return Err(Error::Unknown);
        };
        if member.state() == FenceNodeState::Recovering
            && member.incarnation_id() == Some(self.incarnation)
            && member.generation() == self.generation.get()
        {
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            return Ok(());
        }
        if member.state() != FenceNodeState::Isolated
            || member.incarnation_id().is_some()
            || member.generation() != 0
        {
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            return Err(Error::Unknown);
        }
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        // Re-read the exact CAS base after releasing membership locks; the
        // signed transition rechecks it atomically before changing any row.
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let locked = lock_fence_membership_in_transaction(
            &mut tx,
            &self.database,
            &self.membership,
            timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let expected_revision = locked.cluster_revision();
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        let material = FenceMemberTransitionMaterial {
            operation_id: AuthorizationId::from_bytes(*uuid::Uuid::new_v4().as_bytes()),
            cluster_id: self.membership.cluster_id(),
            database_fingerprint: self.database.fingerprint(),
            membership_generation: self.membership.generation(),
            membership_digest: *self.membership.digest(),
            node_id: self.node,
            expected_revision,
            expected_node_generation: 0,
            expected_incarnation: None,
            next_incarnation: self.incarnation,
            kind: FenceMemberTransitionKind::BeginRecovery,
        };
        let prepared = self.prepare_member_transition(material)?;
        self.persist_member_transition(&prepared, timeout).await?;
        Ok(())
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
                    FenceMemberTransitionError::Conflict => Error::Invalid,
                    FenceMemberTransitionError::Unknown => Error::Unknown,
                });
            }
            if self.check_member_transition(prepared).is_err() {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            let committed = tx.commit().await;
            drop(connection);
            let receipt = self
                .reconcile_member_transition_inner(prepared, timeout)
                .await?;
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
        .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        self.check_member_transition(prepared)?;
        Ok(receipt)
    }
}
