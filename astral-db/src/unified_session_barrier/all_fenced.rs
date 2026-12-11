//! All pinned members' current FENCED acknowledgements for one session plan.
//!
//! This is a locked observation only. It does not authenticate the request,
//! prove source writer coverage, extend node leases, or permit a source commit.
use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    AuthorizationId, SessionFenceAckMaterial, SessionFenceAckPhase, SignedSessionFenceAck,
    SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use sqlx::{MySql, Row, Transaction};

use crate::{
    unified_governance_fence::{ExpectedSessionFenceAck, FenceNodeState, SessionFenceVerifier},
    unified_session_barrier::{
        ActiveSessionBarrierPhase, LockedActiveSessionBarriers, SessionFencedAckReceipt,
    },
    UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AllSessionFencedError {
    #[error("all-session-fenced request is invalid")]
    Invalid,
    #[error("one or more required nodes have not fenced; wait for recovery")]
    Pending,
    #[error("session fence plan does not match the original request")]
    Conflict,
    #[error("session fence node set or durable observations are unavailable")]
    Unknown,
}

/// Keeps the exact participant and member rows locked through the owning
/// transaction. The source owner must independently recheck authorization,
/// current source facts and scope/writer ownership before mutation.
pub struct LockedAllSessionFenced<'a, 'db> {
    snapshot: LockedActiveSessionBarriers<'a, 'db>,
    plan: SignedSessionFencePlan,
    admission: SignedSessionFenceAdmission,
    request_digest: [u8; 32],
    admission_valid_until: i64,
}

impl<'db> LockedAllSessionFenced<'_, 'db> {
    pub fn plan(&self) -> &SignedSessionFencePlan {
        &self.plan
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub fn admission(&self) -> &SignedSessionFenceAdmission {
        &self.admission
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.snapshot.transaction()
    }
    /// The source owner must recheck DB and trusted time before COMMIT.
    pub fn admission_valid_until(&self) -> i64 {
        self.admission_valid_until
    }
}

/// Reconstruct every acknowledgement from participant rows and independently
/// verify the exact signed history for the current node incarnations. This
/// never waits for a remote node; incomplete or isolated members stay UNKNOWN.
pub async fn lock_all_session_fenced<'a, 'db>(
    mut snapshot: LockedActiveSessionBarriers<'a, 'db>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SessionFenceVerifier,
    operation: AuthorizationId,
    request_digest: &[u8; 32],
    receipts: &[SessionFencedAckReceipt],
    timeout: Duration,
) -> Result<LockedAllSessionFenced<'a, 'db>, AllSessionFencedError> {
    use AllSessionFencedError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || operation.as_bytes() == &[0; 16]
        || *request_digest == [0; 32]
        || !verifier.matches_membership(snapshot.state().membership().membership())
        || snapshot
            .state()
            .membership()
            .membership()
            .database_fingerprint()
            != &authority.fingerprint()
    {
        return Err(Error::Invalid);
    }
    let membership = snapshot.state().membership().membership().clone();
    let nodes = snapshot.state().membership().nodes().to_vec();
    if receipts.len() < membership.members().len() {
        return Err(Error::Pending);
    }
    if receipts.len() > membership.members().len()
        || !receipts
            .iter()
            .zip(membership.members())
            .all(|(receipt, member)| {
                receipt.node_id() == member.node_id() && receipt.operation_id() == operation
            })
    {
        return Err(Error::Invalid);
    }
    let current_revision = snapshot.state().membership().cluster_revision();
    let item = snapshot
        .plans()
        .iter()
        .find(|item| item.signed_plan().material.operation_id() == operation)
        .ok_or(Error::Unknown)?;
    if item.request_digest() != request_digest {
        return Err(Error::Conflict);
    }
    if !matches!(
        item.phase(),
        ActiveSessionBarrierPhase::Preparing | ActiveSessionBarrierPhase::Fenced
    ) {
        return Err(Error::Unknown);
    }
    let plan = item.signed_plan().clone();
    let admission = item.signed_admission().clone();
    let valid_until = item.signed_admission().material.valid_until;
    if item.transition_generation().get() != 1 {
        return Err(Error::Unknown);
    }
    let plan_digest = plan.material.digest().map_err(|_| Error::Conflict)?;
    tokio::time::timeout(timeout, async {
        let tx = snapshot.transaction();
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        if now >= valid_until { return Err(Error::Unknown); }
        let rows = sqlx::query("SELECT node_id,CAST(participant_state AS CHAR) AS participant_state,incarnation_id,node_generation,fenced_revision,fenced_evidence,fenced_signature,row_generation,updated_at FROM unified_auth_sf_participant WHERE cluster_id=? AND operation_id=? ORDER BY node_id LIMIT ? FOR UPDATE")
            .bind(membership.cluster_id().as_bytes().as_slice()).bind(operation.as_bytes().as_slice())
            .bind((membership.members().len()+1) as u64).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if rows.len() != membership.members().len() || nodes.len() != rows.len() { return Err(Error::Unknown); }
        for (((row, member), current), receipt) in rows.iter().zip(membership.members()).zip(&nodes).zip(receipts) {
            let stored_node: Vec<u8> = row.try_get("node_id").map_err(|_| Error::Unknown)?;
            let state: String = row.try_get("participant_state").map_err(|_| Error::Unknown)?;
            if stored_node.as_slice() != member.node_id().as_bytes() || current.node_id() != member.node_id() {
                return Err(Error::Unknown);
            }
            if matches!(current.state(), FenceNodeState::Isolated | FenceNodeState::Recovering) || state == "WAITING" {
                return Err(Error::Pending);
            }
            if current.state() != FenceNodeState::Ready || state != "FENCED" { return Err(Error::Unknown); }
            let incarnation = current.incarnation_id().ok_or(Error::Unknown)?;
            let generation = NonZeroU64::new(current.generation()).ok_or(Error::Unknown)?;
            let stored_incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
            let stored_generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
            let signed_revision = NonZeroU64::new(row.try_get::<u64, _>("fenced_revision").map_err(|_| Error::Unknown)?)
                .filter(|value| value.get() != u64::MAX && *value <= current_revision).ok_or(Error::Unknown)?;
            let evidence: [u8; 32] = row.try_get::<Vec<u8>, _>("fenced_evidence").map_err(|_| Error::Unknown)?
                .try_into().map_err(|_| Error::Unknown)?;
            let signature: [u8; 64] = row.try_get::<Vec<u8>, _>("fenced_signature").map_err(|_| Error::Unknown)?
                .try_into().map_err(|_| Error::Unknown)?;
            let row_generation: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
            let updated: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
            if stored_incarnation != incarnation.as_bytes() || stored_generation != generation.get()
                || row_generation == 0 || row_generation == u64::MAX || updated <= 0 || updated > now
                || receipt.incarnation_id() != incarnation || receipt.node_generation() != generation
                || receipt.signed_revision() != signed_revision || receipt.plan_digest() != &plan_digest
                || receipt.evidence_digest() != &evidence || receipt.signature() != &signature
            { return Err(Error::Unknown); }
            let ack = SignedSessionFenceAck {
                material: SessionFenceAckMaterial {
                    cluster_id: membership.cluster_id(), membership_generation: membership.generation(),
                    membership_digest: *membership.digest(), cluster_revision: signed_revision,
                    node_id: member.node_id(), incarnation_id: incarnation, node_generation: generation,
                    operation_id: operation, plan_digest, phase: SessionFenceAckPhase::Fenced,
                    evidence_digest: evidence,
                }, signature,
            };
            verifier.verify_ack(&plan, &ack, &ExpectedSessionFenceAck {
                cluster_revision: signed_revision, node_id: member.node_id(),
                incarnation_id: incarnation, node_generation: generation, phase: SessionFenceAckPhase::Fenced,
            }).map_err(|_| Error::Unknown)?;
            let history = sqlx::query("SELECT incarnation_id,evidence_digest,signature,recorded_at FROM unified_auth_sf_ack_history WHERE operation_id=? AND node_id=? AND node_generation=? AND cluster_revision=? AND ack_phase='FENCED' FOR UPDATE")
                .bind(operation.as_bytes().as_slice()).bind(member.node_id().as_bytes().as_slice())
                .bind(generation.get()).bind(signed_revision.get()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
                .ok_or(Error::Unknown)?;
            let history_incarnation: Vec<u8> = history.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
            let history_evidence: Vec<u8> = history.try_get("evidence_digest").map_err(|_| Error::Unknown)?;
            let history_signature: Vec<u8> = history.try_get("signature").map_err(|_| Error::Unknown)?;
            let recorded_at: i64 = history.try_get("recorded_at").map_err(|_| Error::Unknown)?;
            if history_incarnation != incarnation.as_bytes() || history_evidence != evidence
                || history_signature != signature || recorded_at <= 0 || recorded_at > updated
                || receipt.recorded_at() != recorded_at
            { return Err(Error::Unknown); }
        }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(())
    }).await.unwrap_or(Err(Error::Unknown))?;
    Ok(LockedAllSessionFenced {
        snapshot,
        plan,
        admission,
        request_digest: *request_digest,
        admission_valid_until: valid_until,
    })
}
