//! Node-side PREPARE handling for a durable governance fence.
//!
//! It installs only the exact affected local scopes, waits outside database
//! locks, and signs one node drain observation. It does not establish complete
//! deployment coverage, node liveness or authorization to commit a batch.

use std::{
    num::NonZeroU64,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{
        lock_fence_membership_in_transaction, reconcile_fenced_ack,
        recover_preparing_plan_under_membership, stage_fenced_ack_in_transaction, FenceAckReceipt,
        FenceNodeState, GovernanceFenceVerifier,
    },
    UnifiedDatabaseAuthority,
};
use astral_mq::unified_governance_fence::{
    GovernanceFenceBrokerDelivery, GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice,
};
use astral_types::unified_authorization::{
    AuthorizationId, FenceAckMaterial, FenceAckPhase, FenceMembership, FencePlan, SignedFenceAck,
};
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::unified_request_fence::{
    LocalDrainEvidence, LocalFenceBegin, LocalFenceError, LocalFenceEvaluationPermit,
    LocalGovernanceFencePlan, LocalRequestFence,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySqlPool, Row};

mod advanced_prepare;
mod fenced_notice;
mod lifecycle;
mod member_transition;
mod ownership;
mod published;
mod recovery_completion;
mod recovery_fences;
mod replica;
mod session_content;
mod session_delivery;
mod session_prepare;
mod session_published;
pub use advanced_prepare::AdvancedPrepareObservation;
pub use lifecycle::{
    FullSessionWorkerConfig, GovernanceFenceNodeWorker, NodeSubscriptionObservation,
};
pub use member_transition::PreparedNodeMemberTransition;
pub use ownership::{GovernanceFenceNodeOwnership, GovernanceFenceOwnershipObservation};
pub use published::{PublishedNodeContent, PublishedNodeObservation};
pub use recovery_fences::RecoveredNodeFenceSet;
pub use session_content::SessionPublishedNodeContent;
pub use session_prepare::PreparedNodeSessionFence;
pub use session_published::SessionPublishedNodeObservation;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GovernanceFenceNodeError {
    #[error("invalid node configuration or notification")]
    Invalid,
    #[error("membership generation or state conflicts")]
    Conflict,
    #[error("node fence or acknowledgement outcome is unknown")]
    Unknown,
}

/// Deployment-owned node identity and signing key. Creating this value does
/// not mark the node ready or prove all request paths use the same fence.
pub struct GovernanceFenceNode {
    pool: MySqlPool,
    database: UnifiedDatabaseAuthority,
    membership: FenceMembership,
    verifier: GovernanceFenceVerifier,
    governance: UnifiedGovernanceAdmissionVerifier,
    node: AuthorizationId,
    incarnation: AuthorizationId,
    generation: NonZeroU64,
    runtime_generation: AtomicU64,
    signer: SigningKey,
    fence: Arc<LocalRequestFence>,
    owner: Arc<()>,
}

/// Independently configured identity and dependencies for one fence node.
pub struct GovernanceFenceNodeConfig {
    pub pool: MySqlPool,
    pub database: UnifiedDatabaseAuthority,
    pub membership: FenceMembership,
    pub node: AuthorizationId,
    pub incarnation: AuthorizationId,
    pub generation: NonZeroU64,
    pub signing_seed: [u8; 32],
    pub governance_key: [u8; 32],
    pub fence: Arc<LocalRequestFence>,
}

/// The caller must retain this exact signed identity across an uncertain
/// COMMIT. Dropping it never releases the installed local fence.
pub struct PreparedNodeFence {
    owner: Arc<()>,
    plan: FencePlan,
    signed: SignedFenceAck,
    evidence: LocalDrainEvidence,
    already_recorded: bool,
    write_started: AtomicBool,
}

// Retain the local observation through broker settlement. A durable FENCED
// row by itself cannot prove that this process still holds the same fence.
enum PrepareDeliveryProof {
    Prepared(Box<PreparedNodeFence>),
    Advanced(Box<AdvancedPrepareObservation>),
}

// Cancellation may drop the delivery future while a database commit or broker
// acknowledgement is in flight. Never leave that node serving in that case.
struct UnsettledDeliveryGuard<'a> {
    fence: &'a LocalRequestFence,
    deadline: Instant,
    generation: u64,
    acknowledged: bool,
}

impl<'a> UnsettledDeliveryGuard<'a> {
    fn begin(
        fence: &'a LocalRequestFence,
        timeout: Duration,
    ) -> Result<Self, GovernanceFenceNodeError> {
        let started = Instant::now();
        let result = (|| {
            validate_timeout(timeout)?;
            let deadline = started
                .checked_add(timeout)
                .ok_or(GovernanceFenceNodeError::Invalid)?;
            let generation = fence
                .delivery_generation()
                .map_err(|_| GovernanceFenceNodeError::Unknown)?;
            Ok(Self {
                fence,
                generation,
                deadline,
                acknowledged: false,
            })
        })();
        result.inspect_err(|_| {
            let _ = fence.isolate();
        })
    }

    fn is_current(&self) -> bool {
        Instant::now() < self.deadline && self.fence.delivery_generation() == Ok(self.generation)
    }

    /// A timely broker error and an elapsed timeout both leave ownership
    /// unsettled. The owner's final proof must still hold after the ACK.
    async fn acknowledge(
        mut self,
        ack: impl std::future::Future<Output = Result<(), astral_mq::MqError>>,
        verify: impl FnOnce() -> Result<(), GovernanceFenceNodeError>,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if !self.is_current() {
            return Err(Error::Unknown);
        }
        tokio::time::timeout_at(self.deadline.into(), ack)
            .await
            .map_err(|_| Error::Unknown)?
            .map_err(|_| Error::Unknown)?;
        verify()?;
        if !self.is_current() {
            return Err(Error::Unknown);
        }
        self.acknowledged = true;
        Ok(())
    }
}

impl Drop for UnsettledDeliveryGuard<'_> {
    fn drop(&mut self) {
        if !self.acknowledged {
            let _ = self.fence.isolate();
        }
    }
}
impl PreparedNodeFence {
    pub fn batch_id(&self) -> AuthorizationId {
        self.plan.batch_id()
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        self.plan.digest()
    }
}

impl GovernanceFenceNode {
    /// A normal service node must use a fence with bounded service deadlines.
    /// Ownership, ingress coverage and recovery remain separate requirements.
    pub fn new_owned(config: GovernanceFenceNodeConfig) -> Result<Self, GovernanceFenceNodeError> {
        if !config.fence.requires_generation() {
            return Err(GovernanceFenceNodeError::Invalid);
        }
        Self::new_inner(config)
    }

    /// Test-only construction permits a fence without a service deadline.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(config: GovernanceFenceNodeConfig) -> Result<Self, GovernanceFenceNodeError> {
        Self::new_inner(config)
    }

    fn new_inner(config: GovernanceFenceNodeConfig) -> Result<Self, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        let GovernanceFenceNodeConfig {
            pool,
            database,
            membership,
            node,
            incarnation,
            generation,
            signing_seed,
            governance_key,
            fence,
        } = config;
        if node.as_bytes() == &[0; 16]
            || incarnation.as_bytes() == &[0; 16]
            || generation.get() == u64::MAX
            || signing_seed == [0; 32]
        {
            return Err(Error::Invalid);
        }
        let signer = SigningKey::from_bytes(&signing_seed);
        let member = membership.member(node).ok_or(Error::Invalid)?;
        if member.verification_key() != &signer.verifying_key().to_bytes()
            || member.verification_key() == &governance_key
        {
            return Err(Error::Invalid);
        }
        let verifier = GovernanceFenceVerifier::new(database.fingerprint(), membership.clone())
            .map_err(|_| Error::Invalid)?;
        let governance = UnifiedGovernanceAdmissionVerifier::new(database.clone(), governance_key)
            .map_err(|_| Error::Invalid)?;
        Ok(Self {
            pool,
            database,
            membership,
            verifier,
            governance,
            node,
            incarnation,
            generation,
            runtime_generation: AtomicU64::new(generation.get()),
            signer,
            fence,
            owner: Arc::new(()),
        })
    }

    /// Verify canonical broker bytes against the independently pinned writer,
    /// recover the signed plan and exact outbox, and install its local fence.
    /// No database lock is held while waiting for existing requests to drain.
    pub async fn prepare_message(
        &self,
        bytes: &[u8],
        broker_message_id: Option<&str>,
        timeout: Duration,
    ) -> Result<PreparedNodeFence, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            let notice = UnifiedGovernanceFenceNotice::decode(bytes).map_err(|_| Error::Invalid)?;
            let payload = notice.payload();
            let message_id = notice.message_id().to_string();
            if broker_message_id != Some(message_id.as_str()) || payload.phase != GovernanceFenceNoticePhase::Prepare
                || payload.transition_generation != 1 || payload.cluster_id != self.membership.cluster_id()
                || payload.database_fingerprint != *self.membership.database_fingerprint()
                || payload.membership_generation != self.membership.generation().get()
                || payload.membership_digest != *self.membership.digest() { return Err(Error::Invalid); }
            let mut connection = astral_db::UnifiedConnection::acquire(&self.pool).await.map_err(|_| Error::Unknown)?;

            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let observed = async {
                let mut membership = lock_fence_membership_in_transaction(&mut tx, &self.database, &self.membership, timeout)
                    .await.map_err(|_| Error::Unknown)?;
                let node = membership.nodes().iter().find(|node| node.node_id() == self.node).ok_or(Error::Unknown)?;
                if node.state() != FenceNodeState::Ready || node.incarnation_id() != Some(self.incarnation)
                    || node.generation() != self.runtime_generation().get() { return Err(Error::Unknown); }
                let recovered = recover_preparing_plan_under_membership(&mut membership, payload.batch_id, &self.verifier, &self.governance, timeout)
                    .await.map_err(|_| Error::Unknown)?;
                let plan = recovered.plan().clone();
                if plan.batch_digest() != &payload.batch_digest || plan.digest() != &payload.plan_digest {
                    return Err(Error::Invalid);
                }
                let row = sqlx::query("SELECT o.message_id,o.wire_bytes,o.wire_sha256,CAST(o.notice_kind AS CHAR) AS notice_kind,CAST(p.participant_state AS CHAR) AS participant_state FROM unified_auth_gf_outbox o JOIN unified_auth_gf_participant p ON p.batch_id=o.batch_id AND p.node_id=? WHERE o.batch_id=? AND o.transition_generation=1 FOR UPDATE")
                    .bind(self.node.as_bytes().as_slice()).bind(plan.batch_id().as_bytes().as_slice())
                    .fetch_optional(&mut **membership.transaction()).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
                let stored_id: Vec<u8> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
                let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
                let digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
                let kind: String = row.try_get("notice_kind").map_err(|_| Error::Unknown)?;
                let participant: String = row.try_get("participant_state").map_err(|_| Error::Unknown)?;
                let actual_digest: [u8;32] = Sha256::digest(bytes).into();
                if stored_id.as_slice() != notice.message_id().as_bytes() || wire != bytes || digest.as_slice() != actual_digest.as_slice()
                    || kind != "PREPARE" || !matches!(participant.as_str(), "WAITING" | "FENCED") { return Err(Error::Unknown); }
                let local = LocalGovernanceFencePlan::from_fence_plan(&plan).map_err(|_| Error::Unknown)?;
                match self.fence.begin(local.operation(), *local.digest(), local.scopes()) {
                    Ok(LocalFenceBegin::Opened(_) | LocalFenceBegin::AlreadyOpen) => {},
                    Err(_) => { let _ = self.fence.isolate(); return Err(Error::Unknown); }
                }
                Ok::<_, Error>((plan, participant == "FENCED"))
            }.await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            connection.release();
            let (plan, already_recorded) = observed?;
            let evidence = loop {
                match self.fence.drain_active_plan(&plan) {
                    Ok(evidence) => break evidence,
                    Err(LocalFenceError::Blocked) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(_) => { let _ = self.fence.isolate(); return Err(Error::Unknown); }
                }
            };
            let material = FenceAckMaterial { cluster_id: self.membership.cluster_id(), database_fingerprint: self.database.fingerprint(),
                membership_generation: self.membership.generation(), membership_digest: *self.membership.digest(),
                node_id: self.node, incarnation_id: self.incarnation, node_generation: self.runtime_generation(),
                batch_id: plan.batch_id(), batch_digest: *plan.batch_digest(), plan_digest: *plan.digest(),
                phase: FenceAckPhase::Fenced, evidence_digest: *evidence.digest() };
            let signature = self.signer.sign(&material.signature_message(&plan).map_err(|_| Error::Unknown)?).to_bytes();
            let signed = SignedFenceAck { material, signature };
            self.fence.confirm_delivery_drain(&evidence, &plan).map_err(|_| Error::Unknown)?;
            Ok(PreparedNodeFence { owner: Arc::clone(&self.owner), plan, signed, evidence, already_recorded, write_started: AtomicBool::new(false) })
        }).await.unwrap_or(Err(Error::Unknown));
        report("prepare", started, result.is_ok());
        result
    }

    /// Stage once and reconcile independently. If COMMIT is unknown, retain
    /// `prepared` and call only `reconcile_ack`; never repeat the write.
    pub async fn persist_ack(
        &self,
        prepared: &PreparedNodeFence,
        timeout: Duration,
    ) -> Result<FenceAckReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        self.check_prepared(prepared)?;
        if !prepared.already_recorded
            && prepared
                .write_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(Error::Unknown);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            if !prepared.already_recorded {
                let mut connection = astral_db::UnifiedConnection::acquire(&self.pool)
                    .await
                    .map_err(|_| Error::Unknown)?;

                let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
                stage_fenced_ack_in_transaction(
                    &mut tx,
                    &self.database,
                    &prepared.plan,
                    &prepared.signed,
                    &self.verifier,
                    &self.governance,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                self.check_prepared(prepared)?;
                tx.commit().await.map_err(|_| Error::Unknown)?;
                connection.release();
            }
            self.reconcile_ack_inner(prepared, timeout).await
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        report("persist", started, result.is_ok());
        result
    }

    /// Read back the exact original signed acknowledgement. This does not
    /// re-stage it, acknowledge the broker, or release the local fence.
    pub async fn reconcile_ack(
        &self,
        prepared: &PreparedNodeFence,
        timeout: Duration,
    ) -> Result<FenceAckReceipt, GovernanceFenceNodeError> {
        validate_timeout(timeout)?;
        self.check_prepared(prepared)?;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, self.reconcile_ack_inner(prepared, timeout))
            .await
            .unwrap_or(Err(GovernanceFenceNodeError::Unknown));
        report("reconcile", started, result.is_ok());
        result
    }

    /// Reuse the exact locally active fence for coordinator policy checks
    /// only after the matching durable node acknowledgement was observed.
    /// The returned handle cannot close or release the local fence.
    pub fn evaluation_permit(
        &self,
        prepared: &PreparedNodeFence,
        receipt: &FenceAckReceipt,
    ) -> Result<LocalFenceEvaluationPermit, GovernanceFenceNodeError> {
        self.check_prepared(prepared)?;
        if receipt.batch_id() != prepared.plan.batch_id()
            || receipt.node_id() != self.node
            || receipt.incarnation_id() != self.incarnation
            || receipt.node_generation() != self.runtime_generation()
            || receipt.evidence_digest() != &prepared.signed.material.evidence_digest
        {
            return Err(GovernanceFenceNodeError::Invalid);
        }
        let permit = self
            .fence
            .evaluation_permit_for_plan(&prepared.plan)
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        self.check_prepared(prepared)?;
        Ok(permit)
    }

    async fn reconcile_ack_inner(
        &self,
        prepared: &PreparedNodeFence,
        timeout: Duration,
    ) -> Result<FenceAckReceipt, GovernanceFenceNodeError> {
        self.check_prepared(prepared)?;
        let receipt = reconcile_fenced_ack(
            &self.pool,
            &self.database,
            &prepared.plan,
            &prepared.signed,
            &self.verifier,
            &self.governance,
            timeout,
        )
        .await
        .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        self.check_prepared(prepared)?;
        Ok(receipt)
    }

    fn check_prepared(&self, prepared: &PreparedNodeFence) -> Result<(), GovernanceFenceNodeError> {
        if !Arc::ptr_eq(&self.owner, &prepared.owner) {
            return Err(GovernanceFenceNodeError::Invalid);
        }
        self.fence
            .confirm_delivery_drain(&prepared.evidence, &prepared.plan)
            .map_err(|_| GovernanceFenceNodeError::Unknown)
    }

    fn check_delivery_proof(
        &self,
        proof: &PrepareDeliveryProof,
    ) -> Result<(), GovernanceFenceNodeError> {
        match proof {
            PrepareDeliveryProof::Prepared(prepared) => self.check_prepared(prepared),
            PrepareDeliveryProof::Advanced(observed)
                if self.advanced_prepare_is_current(observed) =>
            {
                Ok(())
            }
            PrepareDeliveryProof::Advanced(_) => Err(GovernanceFenceNodeError::Unknown),
        }
    }

    /// ACK the broker only after durable acknowledgement reconciliation and a
    /// final local recheck. Unsupported canonical transitions remain unsettled:
    /// the consumer owner must isolate and close its channel so the broker can
    /// retain them for the recovery owner. An unknown ACK may already have
    /// reached the broker; the node isolates and must reconcile its durable
    /// fence state. Invalid notices are dead-lettered if time permits.
    pub async fn consume_prepare_delivery(
        &self,
        delivery: GovernanceFenceBrokerDelivery,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        let guard = UnsettledDeliveryGuard::begin(&self.fence, timeout)?;
        if is_deferred_transition(delivery.bytes()) {
            // A PUBLISHED/CANCELLED message is not a malformed PREPARE. It
            // cannot be acknowledged before local application and recovery.
            let _ = self.fence.isolate();
            return Err(GovernanceFenceNodeError::Unknown);
        }
        let deadline = guard.deadline;
        let result = tokio::time::timeout_at(deadline.into(), async {
            match self
                .prepare_message(delivery.bytes(), delivery.message_id(), timeout)
                .await
            {
                Ok(prepared) => {
                    self.persist_ack(&prepared, timeout).await?;
                    self.check_prepared(&prepared)?;
                    Ok(PrepareDeliveryProof::Prepared(Box::new(prepared)))
                }
                Err(GovernanceFenceNodeError::Unknown) => {
                    // A duplicate PREPARE can arrive after COMMITTED/PUBLISHED.
                    // It is safe to settle only when the same local drain and
                    // durable signed FENCED acknowledgement still match.
                    let advanced = self
                        .observe_advanced_prepare_message(
                            delivery.bytes(),
                            delivery.message_id(),
                            timeout,
                        )
                        .await?;
                    if !self.advanced_prepare_is_current(&advanced) {
                        return Err(GovernanceFenceNodeError::Unknown);
                    }
                    Ok(PrepareDeliveryProof::Advanced(Box::new(advanced)))
                }
                Err(error) => Err(error),
            }
        })
        .await
        .unwrap_or(Err(GovernanceFenceNodeError::Unknown));
        match result {
            Ok(proof) => {
                self.check_delivery_proof(&proof)?;
                guard
                    .acknowledge(delivery.ack(), || self.check_delivery_proof(&proof))
                    .await
            }
            Err(error) => {
                let _ = self.fence.isolate();
                if error == GovernanceFenceNodeError::Invalid {
                    if let Some(remaining) = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|v| !v.is_zero())
                    {
                        let _ = tokio::time::timeout(remaining, delivery.nack(false)).await;
                    }
                }
                Err(error)
            }
        }
    }
}

fn is_deferred_transition(bytes: &[u8]) -> bool {
    UnifiedGovernanceFenceNotice::decode(bytes)
        .is_ok_and(|notice| notice.payload().phase != GovernanceFenceNoticePhase::Prepare)
}

fn validate_timeout(timeout: Duration) -> Result<(), GovernanceFenceNodeError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        Err(GovernanceFenceNodeError::Invalid)
    } else {
        Ok(())
    }
}
fn report(operation: &'static str, started: Instant, ok: bool) {
    if !ok {
        tracing::error!(
            operation,
            elapsed_ms = started.elapsed().as_millis(),
            "governance delivery proof unavailable"
        );
    }
    metrics::histogram!("astral_unified_governance_node_fence_seconds", "operation" => operation)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_node_fence_total", "operation" => operation, "outcome" => if ok { "verified" } else { "unknown" }).increment(1);
}

#[cfg(test)]
mod tests;
