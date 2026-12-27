//! Node-side installation, drain and durable acknowledgement of a session fence.
//!
//! The delivery owner records the signed admission after FENCED readback.
//! This never authorizes a source write or releases an installed fence.
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use astral_db::{
    unified_governance_fence::{ExpectedSessionFenceAck, FenceNodeState, SessionFenceVerifier},
    unified_session_barrier::{
        lock_combined_recovery_fences, reconcile_session_fenced_ack, stage_session_fenced_ack,
        ActiveSessionBarrierPhase, SessionFencedAckReceipt,
    },
};
use astral_mq::unified_session_barrier::{SessionBarrierNoticePhase, UnifiedSessionBarrierNotice};
use astral_types::unified_authorization::{
    AuthorizationId, SessionFenceAckMaterial, SessionFenceAckPhase, SignedSessionFenceAck,
    SignedSessionFencePlan,
};
use ed25519_dalek::Signer;
use policy_engine::unified_request_fence::{
    LocalFenceBegin, LocalFenceError, LocalSessionDrainEvidence, LocalSessionFencePlan,
};
use sha2::{Digest, Sha256};
use sqlx::Row;

use super::{validate_timeout, GovernanceFenceNode, GovernanceFenceNodeError};

/// Local drain evidence and its exact signed identity remain held throughout
/// persistence and reconciliation. Dropping this value does not release the
/// local scope fence or count as a durable acknowledgement.
pub struct PreparedNodeSessionFence {
    binding: [u8; 32],
    owner: Arc<()>,
    plan: SignedSessionFencePlan,
    local: LocalSessionFencePlan,
    signed: SignedSessionFenceAck,
    evidence: LocalSessionDrainEvidence,
    already_recorded: bool,
    write_started: AtomicBool,
}

impl PreparedNodeSessionFence {
    pub fn operation_id(&self) -> AuthorizationId {
        self.plan.material.operation_id()
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.signed.material.plan_digest
    }
}

impl GovernanceFenceNode {
    /// Check the exact durable PREPARE and pinned membership, install its
    /// local scopes while rows remain locked, then wait for drain only after
    /// rolling the database transaction back. Caller must keep node ownership
    /// and current admission and handle cancellation/transport settlement.
    pub async fn prepare_session_message(
        &self,
        verifier: &SessionFenceVerifier,
        bytes: &[u8],
        broker_message_id: Option<&str>,
        timeout: Duration,
    ) -> Result<PreparedNodeSessionFence, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        if !verifier.matches_membership(&self.membership)
            || verifier.matches_identity_key(&self.signer.verifying_key().to_bytes())
        {
            return Err(Error::Invalid);
        }
        tokio::time::timeout(timeout, async {
            let notice = UnifiedSessionBarrierNotice::decode(bytes).map_err(|_| Error::Invalid)?;
            let payload = notice.payload();
            let message_id = notice.message_id().to_string();
            if broker_message_id != Some(message_id.as_str())
                || payload.phase != SessionBarrierNoticePhase::Prepare || payload.transition_generation != 1
                || payload.cluster_id != self.membership.cluster_id()
                || payload.database_fingerprint != self.database.fingerprint()
                || payload.membership_generation != self.membership.generation().get()
                || payload.membership_digest != *self.membership.digest()
            { return Err(Error::Invalid); }
            let mut connection = astral_db::UnifiedConnection::acquire(&self.pool).await.map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let notice_read = astral_generation::Phase::start("session_notice", payload.operation_id);
            let observed = async {
                // Read-only observation. Acknowledgement still takes fresh
                // exclusive locks and verifies the durable history.
                let (item, current_revision, node) = astral_db::unified_session_barrier::lock_session_notice(
                    &mut tx, &self.database, &self.membership, verifier, payload.operation_id, self.node,
                ).await.map_err(|_|Error::Unknown)?;
                if node.state()!=FenceNodeState::Ready||node.incarnation_id()!=Some(self.incarnation)
                    ||node.generation()!=self.runtime_generation().get(){return Err(Error::Unknown)}
                if !matches!(item.phase(), ActiveSessionBarrierPhase::Preparing | ActiveSessionBarrierPhase::Fenced)
                    || item.cluster_revision().get() != payload.cluster_revision
                    || item.signed_plan().material.digest().map_err(|_| Error::Unknown)? != payload.plan_digest
                { return Err(Error::Unknown); }
                let plan = item.signed_plan().clone();
                let row = sqlx::query("SELECT o.message_id,LEFT(o.wire_bytes,8193) AS wire_bytes,o.wire_sha256,CAST(o.notice_kind AS CHAR) AS notice_kind,CAST(p.participant_state AS CHAR) AS participant_state,p.incarnation_id,p.node_generation,p.fenced_revision,p.fenced_evidence,p.fenced_signature FROM unified_auth_sf_outbox o JOIN unified_auth_sf_participant p ON p.operation_id=o.operation_id AND p.node_id=? WHERE o.operation_id=? AND o.transition_generation=1 FOR SHARE")
                    .bind(self.node.as_bytes().as_slice()).bind(payload.operation_id.as_bytes().as_slice())
                    .fetch_optional(&mut *tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
                let stored_id: Vec<u8> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
                let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
                let digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
                let kind: String = row.try_get("notice_kind").map_err(|_| Error::Unknown)?;
                let participant: String = row.try_get("participant_state").map_err(|_| Error::Unknown)?;
                let actual_digest: [u8; 32] = Sha256::digest(bytes).into();
                if stored_id.as_slice() != notice.message_id().as_bytes() || wire != bytes
                    || digest.as_slice() != actual_digest || kind != "PREPARE"
                    || !matches!(participant.as_str(), "WAITING" | "FENCED")
                { return Err(Error::Unknown); }
                let recorded = if participant == "FENCED" {
                    let incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
                    let generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
                    let revision: u64 = row.try_get("fenced_revision").map_err(|_| Error::Unknown)?;
                    let evidence: [u8; 32] = row.try_get::<Vec<u8>, _>("fenced_evidence").map_err(|_| Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
                    let signature: [u8; 64] = row.try_get::<Vec<u8>, _>("fenced_signature").map_err(|_| Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
                    let revision = std::num::NonZeroU64::new(revision).filter(|value| *value <= current_revision).ok_or(Error::Unknown)?;
                    if incarnation.as_slice() != self.incarnation.as_bytes() || generation != self.runtime_generation().get() { return Err(Error::Unknown); }
                    Some(SignedSessionFenceAck { material: SessionFenceAckMaterial {
                        cluster_id: self.membership.cluster_id(), membership_generation: self.membership.generation(),
                        membership_digest: *self.membership.digest(), cluster_revision: revision,
                        node_id: self.node, incarnation_id: self.incarnation, node_generation: self.runtime_generation(),
                        operation_id: payload.operation_id, plan_digest: payload.plan_digest,
                        phase: SessionFenceAckPhase::Fenced, evidence_digest: evidence,
                    }, signature })
                } else { None };
                let local = LocalSessionFencePlan::from_material(&plan.material).map_err(|_| Error::Unknown)?;
                match self.fence.begin(local.operation(), *local.digest(), local.scopes()) {
                    Ok(LocalFenceBegin::Opened(_) | LocalFenceBegin::AlreadyOpen) => {},
                    Err(_) => { let _ = self.fence.isolate(); return Err(Error::Unknown); }
                }
                Ok::<_, Error>((plan, local, current_revision, recorded, item.signed_admission().clone()))
            }.await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            connection.release();
            let (plan, local, current_revision, recorded, admission) = observed?;
            notice_read.finish();
            let binding = astral_generation::Lifecycle::signed(&plan, &admission, &local)
                .map_err(|_| Error::Unknown)?.evidence;
            let evidence = loop {
                match self.fence.drain_active_session_plan(&local) {
                    Ok(evidence) => break evidence,
                    Err(LocalFenceError::Blocked) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(_) => { let _ = self.fence.isolate(); return Err(Error::Unknown); }
                }
            };
            let already_recorded = recorded.is_some();
            let signed = match recorded {
                Some(signed) => {
                    if signed.material.evidence_digest != *evidence.digest() { let _ = self.fence.isolate(); return Err(Error::Unknown); }
                    signed
                }
                None => {
                    let material = SessionFenceAckMaterial { cluster_id: self.membership.cluster_id(),
                        membership_generation: self.membership.generation(), membership_digest: *self.membership.digest(),
                        cluster_revision: current_revision, node_id: self.node, incarnation_id: self.incarnation,
                        node_generation: self.runtime_generation(), operation_id: plan.material.operation_id(),
                        plan_digest: plan.material.digest().map_err(|_| Error::Unknown)?,
                        phase: SessionFenceAckPhase::Fenced, evidence_digest: *evidence.digest() };
                    let message = material.signature_message(&plan.material, self.membership.cluster_id(),
                        self.membership.generation(), self.membership.digest(), current_revision, self.node)
                        .map_err(|_| Error::Unknown)?;
                    SignedSessionFenceAck { material, signature: self.signer.sign(&message).to_bytes() }
                }
            };
            verifier.verify_ack(&plan, &signed, &ExpectedSessionFenceAck {
                cluster_revision: signed.material.cluster_revision, node_id: self.node,
                incarnation_id: self.incarnation, node_generation: self.runtime_generation(), phase: SessionFenceAckPhase::Fenced,
            }).map_err(|_| Error::Unknown)?;
            self.fence.confirm_session_delivery_drain(&evidence, &local).map_err(|_| Error::Unknown)?;
            Ok(PreparedNodeSessionFence { owner: Arc::clone(&self.owner), plan, local, signed, evidence, binding,
                already_recorded, write_started: AtomicBool::new(false) })
        }).await.unwrap_or(Err(Error::Unknown))
    }

    /// Stage the node ACK at most once, then reread it from a separate
    /// connection. Unknown commit must use the read-only reconciliation path.
    pub async fn persist_session_ack(
        &self,
        prepared: &PreparedNodeSessionFence,
        verifier: &SessionFenceVerifier,
        timeout: Duration,
    ) -> Result<SessionFencedAckReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        self.check_session_prepared(prepared, verifier)?;
        if !prepared.already_recorded
            && prepared
                .write_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(Error::Unknown);
        }
        tokio::time::timeout(timeout, async {
            if !prepared.already_recorded {
                let mut connection = astral_db::UnifiedConnection::acquire(&self.pool)
                    .await
                    .map_err(|_| Error::Unknown)?;
                let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
                let write =
                    astral_generation::Phase::start("session_ack_write", prepared.operation_id());
                let combined = lock_combined_recovery_fences(
                    &mut tx,
                    &self.database,
                    &self.membership,
                    &self.verifier,
                    &self.governance,
                    verifier,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                stage_session_fenced_ack(
                    combined.into_session_snapshot(),
                    &self.database,
                    verifier,
                    &prepared.signed,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                self.check_session_prepared(prepared, verifier)?;
                tx.commit().await.map_err(|_| Error::Unknown)?;
                connection.release();
                write.finish();
            }
            self.reconcile_session_ack(prepared, verifier, timeout)
                .await
        })
        .await
        .unwrap_or(Err(Error::Unknown))
    }

    /// The last verified read is the common handoff for the broker consumer,
    /// the in-process owner and recovery of an uncertain commit. The local
    /// binding does not release the drain or count as a cluster decision.
    pub async fn reconcile_session_ack(
        &self,
        prepared: &PreparedNodeSessionFence,
        verifier: &SessionFenceVerifier,
        timeout: Duration,
    ) -> Result<SessionFencedAckReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        self.check_session_prepared(prepared, verifier)?;
        let proof =
            astral_generation::Phase::start("session_ack_readback", prepared.operation_id());
        let receipt = reconcile_session_fenced_ack(
            &self.pool,
            &self.database,
            &self.membership,
            verifier,
            &prepared.signed,
            timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        if receipt.operation_id() != prepared.operation_id()
            || receipt.node_id() != self.node
            || receipt.incarnation_id() != self.incarnation
            || receipt.node_generation() != self.runtime_generation()
            || receipt.plan_digest() != prepared.plan_digest()
            || receipt.evidence_digest() != prepared.evidence.digest()
        {
            return Err(Error::Unknown);
        }
        self.check_session_prepared(prepared, verifier)?;
        self.fence
            .record_prepared(&prepared.evidence, prepared.binding)
            .map_err(|_| Error::Unknown)?;
        proof.finish();
        Ok(receipt)
    }

    fn check_session_prepared(
        &self,
        prepared: &PreparedNodeSessionFence,
        verifier: &SessionFenceVerifier,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if !Arc::ptr_eq(&self.owner, &prepared.owner)
            || !verifier.matches_membership(&self.membership)
            || verifier.matches_identity_key(&self.signer.verifying_key().to_bytes())
        {
            return Err(Error::Invalid);
        }
        verifier
            .verify_ack(
                &prepared.plan,
                &prepared.signed,
                &ExpectedSessionFenceAck {
                    cluster_revision: prepared.signed.material.cluster_revision,
                    node_id: self.node,
                    incarnation_id: self.incarnation,
                    node_generation: self.runtime_generation(),
                    phase: SessionFenceAckPhase::Fenced,
                },
            )
            .map_err(|_| Error::Unknown)?;
        self.fence
            .confirm_session_delivery_drain(&prepared.evidence, &prepared.local)
            .map_err(|_| Error::Unknown)
    }
}
