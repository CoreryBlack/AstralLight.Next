//! Observe a PUBLISHED session notice without acknowledging or releasing it.
//!
//! This only binds exact durable bytes, the signed plan and this node's
//! already committed FENCED acknowledgement to a live local drain. It is not
//! a source-content comparison, APPLIED acknowledgement, or serving permit.
use std::{num::NonZeroU64, sync::Arc, time::Duration};

use astral_db::{
    unified_governance_fence::{ExpectedSessionFenceAck, FenceNodeState, SessionFenceVerifier},
    unified_session_barrier::{
        lock_combined_recovery_fences, reconcile_session_fenced_ack, ActiveSessionBarrierPhase,
    },
};
use astral_mq::{
    unified_session_barrier::{SessionBarrierNoticePhase, UnifiedSessionBarrierNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{
    AuthorizationId, SessionFenceAckMaterial, SessionFenceAckPhase, SignedSessionFenceAck,
    SignedSessionFencePlan,
};
use policy_engine::unified_request_fence::{LocalSessionDrainEvidence, LocalSessionFencePlan};
use sha2::{Digest, Sha256};
use sqlx::{Connection, Row};

use super::{validate_timeout, GovernanceFenceNode, GovernanceFenceNodeError};

/// A same-owner, locally drained observation of the exact PUBLISHED bytes.
/// The fenced scope remains installed and the broker message remains unacked.
pub struct SessionPublishedNodeObservation {
    owner: Arc<()>,
    plan: SignedSessionFencePlan,
    fenced: SignedSessionFenceAck,
    local: LocalSessionFencePlan,
    drain: LocalSessionDrainEvidence,
    notice_id: AuthorizationId,
    notice_digest: [u8; 32],
    request_digest: [u8; 32],
    cluster_revision: NonZeroU64,
    context: SessionFenceContext,
}

impl SessionPublishedNodeObservation {
    pub fn operation_id(&self) -> AuthorizationId {
        self.plan.material.operation_id()
    }
    pub fn plan(&self) -> &SignedSessionFencePlan {
        &self.plan
    }
    pub fn notice_id(&self) -> AuthorizationId {
        self.notice_id
    }
    pub fn notice_digest(&self) -> &[u8; 32] {
        &self.notice_digest
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub fn context(&self) -> &SessionFenceContext {
        &self.context
    }
    pub fn cluster_revision(&self) -> NonZeroU64 {
        self.cluster_revision
    }
    pub(crate) fn fenced(&self) -> &SignedSessionFenceAck {
        &self.fenced
    }
    pub(crate) fn local(&self) -> &LocalSessionFencePlan {
        &self.local
    }
    pub(crate) fn drain(&self) -> &LocalSessionDrainEvidence {
        &self.drain
    }
}

impl GovernanceFenceNode {
    /// Validate the received notice against both durable outbox messages,
    /// pinned membership, node FENCED history and current local drain. The
    /// second independent ACK read occurs after the first transaction closes.
    pub async fn observe_session_published_message(
        &self,
        verifier: &SessionFenceVerifier,
        bytes: &[u8],
        broker_message_id: Option<&str>,
        timeout: Duration,
    ) -> Result<SessionPublishedNodeObservation, GovernanceFenceNodeError> {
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
            let context = notice.context().map_err(|_| Error::Invalid)?;
            if broker_message_id != Some(notice.message_id().to_string().as_str())
                || payload.phase != SessionBarrierNoticePhase::Published
                || payload.transition_generation != 3
                || payload.cluster_id != self.membership.cluster_id()
                || payload.database_fingerprint != self.database.fingerprint()
                || payload.membership_generation != self.membership.generation().get()
                || payload.membership_digest != *self.membership.digest()
            { return Err(Error::Invalid); }
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let observed = async {
                let mut combined = lock_combined_recovery_fences(&mut tx, &self.database, &self.membership,
                    &self.verifier, &self.governance, verifier, timeout).await.map_err(|_| Error::Unknown)?;
                let member = combined.sessions().state().membership().nodes().iter()
                    .find(|node| node.node_id() == self.node).ok_or(Error::Unknown)?;
                if member.state() != FenceNodeState::Ready || member.incarnation_id() != Some(self.incarnation)
                    || member.generation() != self.runtime_generation().get() { return Err(Error::Unknown); }
                let revision = combined.sessions().state().membership().cluster_revision();
                let item = combined.sessions().plans().iter()
                    .find(|item| item.signed_plan().material.operation_id() == payload.operation_id)
                    .ok_or(Error::Unknown)?;
                if item.phase() != ActiveSessionBarrierPhase::Published || item.transition_generation().get() != 3
                    || item.cluster_revision().get() != payload.cluster_revision
                    || item.signed_plan().material.digest().map_err(|_| Error::Unknown)? != payload.plan_digest
                { return Err(Error::Unknown); }
                let plan = item.signed_plan().clone();
                let request_digest = *item.request_digest();
                let local = LocalSessionFencePlan::from_material(&plan.material).map_err(|_| Error::Unknown)?;
                let drain = self.fence.drain_active_session_plan(&local).map_err(|_| Error::Unknown)?;
                let tx = combined.transaction();
                let row = sqlx::query("SELECT o.message_id,LEFT(o.wire_bytes,8193) AS wire_bytes,o.wire_sha256,o.created_at,CAST(p.participant_state AS CHAR) AS participant_state,p.incarnation_id,p.node_generation,p.fenced_revision,p.fenced_evidence,p.fenced_signature FROM unified_auth_sf_outbox o JOIN unified_auth_sf_participant p ON p.operation_id=o.operation_id AND p.node_id=? WHERE o.operation_id=? AND o.transition_generation=3 AND o.notice_kind='PUBLISHED' FOR UPDATE")
                    .bind(self.node.as_bytes().as_slice()).bind(payload.operation_id.as_bytes().as_slice())
                    .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
                let message: Vec<u8> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
                let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
                let digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
                let created: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
                let actual_digest: [u8; 32] = Sha256::digest(bytes).into();
                let expected = UnifiedSessionBarrierNotice::new(&plan.material, &self.membership,
                    payload.cluster_revision, SessionBarrierNoticePhase::Published, 3, &context, created)
                    .map_err(|_| Error::Unknown)?;
                if message.as_slice() != notice.message_id().as_bytes() || wire != bytes
                    || digest.as_slice() != actual_digest || expected.encode().map_err(|_| Error::Unknown)? != bytes
                { return Err(Error::Unknown); }
                let prior = sqlx::query("SELECT message_id,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256,created_at FROM unified_auth_sf_outbox WHERE operation_id=? AND transition_generation=1 AND notice_kind='PREPARE' FOR UPDATE")
                    .bind(payload.operation_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
                let prior_id: Vec<u8> = prior.try_get("message_id").map_err(|_| Error::Unknown)?;
                let prior_wire: Vec<u8> = prior.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
                let prior_hash: Vec<u8> = prior.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
                let prior_at: i64 = prior.try_get("created_at").map_err(|_| Error::Unknown)?;
                let prior_notice = UnifiedSessionBarrierNotice::decode(&prior_wire).map_err(|_| Error::Unknown)?;
                let expected_prior = UnifiedSessionBarrierNotice::new(&plan.material, &self.membership,
                    payload.cluster_revision, SessionBarrierNoticePhase::Prepare, 1, &context, prior_at)
                    .map_err(|_| Error::Unknown)?;
                let actual_prior: [u8; 32] = Sha256::digest(&prior_wire).into();
                if prior_at <= 0 || created < prior_at || prior_id.as_slice() != prior_notice.message_id().as_bytes()
                    || prior_hash.as_slice() != actual_prior || prior_notice.context().map_err(|_| Error::Unknown)? != context
                    || expected_prior.encode().map_err(|_| Error::Unknown)? != prior_wire
                { return Err(Error::Unknown); }
                let state: String = row.try_get("participant_state").map_err(|_| Error::Unknown)?;
                let incarnation: Option<Vec<u8>> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
                let generation: Option<u64> = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
                let signed_revision: Option<u64> = row.try_get("fenced_revision").map_err(|_| Error::Unknown)?;
                let evidence: [u8; 32] = row.try_get::<Option<Vec<u8>>,_>("fenced_evidence").map_err(|_| Error::Unknown)?
                    .ok_or(Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
                let signature: [u8; 64] = row.try_get::<Option<Vec<u8>>,_>("fenced_signature").map_err(|_| Error::Unknown)?
                    .ok_or(Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
                let signed_revision = NonZeroU64::new(signed_revision.ok_or(Error::Unknown)?)
                    .filter(|value| *value <= revision).ok_or(Error::Unknown)?;
                if !matches!(state.as_str(), "FENCED" | "APPLIED")
                    || incarnation.as_deref() != Some(self.incarnation.as_bytes().as_slice())
                    || generation != Some(self.runtime_generation().get()) || evidence != *drain.digest()
                { return Err(Error::Unknown); }
                let signed = SignedSessionFenceAck { material: SessionFenceAckMaterial {
                    cluster_id: self.membership.cluster_id(), membership_generation: self.membership.generation(),
                    membership_digest: *self.membership.digest(), cluster_revision: signed_revision,
                    node_id: self.node, incarnation_id: self.incarnation, node_generation: self.runtime_generation(),
                    operation_id: payload.operation_id, plan_digest: payload.plan_digest,
                    phase: SessionFenceAckPhase::Fenced, evidence_digest: evidence,
                }, signature };
                verifier.verify_ack(&plan, &signed, &ExpectedSessionFenceAck {
                    cluster_revision: signed_revision, node_id: self.node, incarnation_id: self.incarnation,
                    node_generation: self.runtime_generation(), phase: SessionFenceAckPhase::Fenced,
                }).map_err(|_| Error::Unknown)?;
                self.fence.recheck_session_drain_evidence(&drain, &local).map_err(|_| Error::Unknown)?;
                self.database.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
                Ok::<_, Error>((
                    plan,
                    local,
                    drain,
                    signed,
                    request_digest,
                    actual_digest,
                    revision,
                ))
            }.await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            drop(connection);
            let (
                plan,
                local,
                drain,
                fenced,
                request_digest,
                notice_digest,
                cluster_revision,
            ) = observed?;
            let ack = reconcile_session_fenced_ack(&self.pool, &self.database, &self.membership, verifier, &fenced, timeout)
                .await.map_err(|_| Error::Unknown)?;
            if ack.operation_id() != payload.operation_id || ack.node_id() != self.node
                || ack.incarnation_id() != self.incarnation || ack.node_generation() != self.runtime_generation()
                || ack.plan_digest() != &payload.plan_digest || ack.evidence_digest() != drain.digest()
            { return Err(Error::Unknown); }
            self.fence.recheck_session_drain_evidence(&drain, &local).map_err(|_| Error::Unknown)?;
            Ok(SessionPublishedNodeObservation {
                owner: Arc::clone(&self.owner),
                plan,
                fenced,
                local,
                drain,
                notice_id: notice.message_id(),
                notice_digest,
                request_digest,
                cluster_revision,
                context,
            })
        }).await.unwrap_or(Err(Error::Unknown))
    }

    /// Local continuity only; this does not reread durable publication data.
    pub fn session_published_observation_is_current(
        &self,
        observed: &SessionPublishedNodeObservation,
    ) -> bool {
        Arc::ptr_eq(&self.owner, &observed.owner)
            && observed.fenced.material.evidence_digest == *observed.drain.digest()
            && self
                .fence
                .recheck_session_drain_evidence(&observed.drain, &observed.local)
                .is_ok()
    }
}
