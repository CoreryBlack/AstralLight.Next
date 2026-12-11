//! Transactional staging of one session FENCED acknowledgement.
//!
//! The node must independently obtain local drain evidence before signing.
//! This staging result is not durable until commit and independent reread; a
//! lost commit result must be reconciled rather than blindly repeated.
use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    AuthorizationId, SessionFenceAckPhase, SignedSessionFenceAck,
};
use sqlx::Row;

use crate::{
    unified_governance_fence::{ExpectedSessionFenceAck, FenceNodeState, SessionFenceVerifier},
    unified_session_barrier::{ActiveSessionBarrierPhase, LockedActiveSessionBarriers},
    UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionFencedAckError {
    #[error("session FENCED acknowledgement request is invalid")]
    Invalid,
    #[error("session FENCED acknowledgement conflicts with durable state")]
    Conflict,
    #[error("session FENCED acknowledgement state is unknown")]
    Unknown,
}

/// Identifies writes staged in the caller's still-uncommitted transaction.
/// It must never be counted as a durable participant receipt.
pub struct UncommittedSessionFencedAck {
    operation_id: AuthorizationId,
    node_id: AuthorizationId,
    node_generation: NonZeroU64,
    cluster_revision: NonZeroU64,
    evidence_digest: [u8; 32],
}

impl UncommittedSessionFencedAck {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn node_generation(&self) -> NonZeroU64 {
        self.node_generation
    }
    pub fn cluster_revision(&self) -> NonZeroU64 {
        self.cluster_revision
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
}

/// Consumes a fully verified active-set snapshot and retains its locks while
/// changing WAITING -> FENCED and appending the original node signature.
/// On any error, cancellation or timeout the caller must roll back the entire
/// transaction. Existing rows require independent reconciliation.
pub async fn stage_session_fenced_ack(
    mut snapshot: LockedActiveSessionBarriers<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SessionFenceVerifier,
    ack: &SignedSessionFenceAck,
    timeout: Duration,
) -> Result<UncommittedSessionFencedAck, SessionFencedAckError> {
    use SessionFencedAckError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || !verifier.matches_membership(snapshot.state().membership().membership())
        || snapshot
            .state()
            .membership()
            .membership()
            .database_fingerprint()
            != &authority.fingerprint()
        || ack.material.phase != SessionFenceAckPhase::Fenced
    {
        return Err(Error::Invalid);
    }
    let membership = snapshot.state().membership();
    let node = membership
        .nodes()
        .iter()
        .find(|node| node.node_id() == ack.material.node_id)
        .ok_or(Error::Conflict)?;
    if node.state() != FenceNodeState::Ready {
        return Err(Error::Conflict);
    }
    let incarnation = node.incarnation_id().ok_or(Error::Conflict)?;
    let node_generation = NonZeroU64::new(node.generation()).ok_or(Error::Conflict)?;
    let cluster_revision = membership.cluster_revision();
    let cluster_id = membership.membership().cluster_id();
    let session_revision = snapshot.state().session_revision();
    let active_count = snapshot.state().active_barriers();
    let plan = snapshot
        .plans()
        .iter()
        .find(|plan| plan.signed_plan().material.operation_id() == ack.material.operation_id)
        .ok_or(Error::Conflict)?;
    if !matches!(
        plan.phase(),
        ActiveSessionBarrierPhase::Preparing | ActiveSessionBarrierPhase::Fenced
    ) || session_revision.get() >= u64::MAX - 1
    {
        return Err(Error::Conflict);
    }
    verifier
        .verify_ack(
            plan.signed_plan(),
            ack,
            &ExpectedSessionFenceAck {
                cluster_revision,
                node_id: node.node_id(),
                incarnation_id: incarnation,
                node_generation,
                phase: SessionFenceAckPhase::Fenced,
            },
        )
        .map_err(|_| Error::Conflict)?;
    let operation_id = ack.material.operation_id;
    let node_id = ack.material.node_id;
    let evidence = ack.material.evidence_digest;
    tokio::time::timeout(timeout, async {
        let tx = snapshot.transaction();
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        let participant = sqlx::query("SELECT CAST(participant_state AS CHAR) AS participant_state,row_generation,updated_at FROM unified_auth_sf_participant WHERE cluster_id=? AND operation_id=? AND node_id=? FOR UPDATE")
            .bind(cluster_id.as_bytes().as_slice()).bind(operation_id.as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
            .ok_or(Error::Conflict)?;
        let state: String = participant.try_get("participant_state").map_err(|_| Error::Unknown)?;
        let row_generation: u64 = participant.try_get("row_generation").map_err(|_| Error::Unknown)?;
        let updated: i64 = participant.try_get("updated_at").map_err(|_| Error::Unknown)?;
        if state != "WAITING" || row_generation == 0 || row_generation >= u64::MAX - 1 || updated <= 0 || now < updated {
            return Err(Error::Conflict);
        }
        let changed = sqlx::query("UPDATE unified_auth_sf_participant SET participant_state='FENCED',incarnation_id=?,node_generation=?,fenced_revision=?,fenced_evidence=?,fenced_signature=?,row_generation=row_generation+1,updated_at=? WHERE cluster_id=? AND operation_id=? AND node_id=? AND participant_state='WAITING' AND row_generation=?")
            .bind(incarnation.as_bytes().as_slice()).bind(node_generation.get()).bind(cluster_revision.get())
            .bind(evidence.as_slice()).bind(ack.signature.as_slice()).bind(now)
            .bind(cluster_id.as_bytes().as_slice()).bind(operation_id.as_bytes().as_slice())
            .bind(node_id.as_bytes().as_slice()).bind(row_generation)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 { return Err(Error::Conflict); }
        sqlx::query("INSERT INTO unified_auth_sf_ack_history (operation_id,node_id,incarnation_id,node_generation,cluster_revision,ack_phase,evidence_digest,signature,recorded_at) VALUES (?,?,?,?,?,'FENCED',?,?,?)")
            .bind(operation_id.as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
            .bind(incarnation.as_bytes().as_slice()).bind(node_generation.get()).bind(cluster_revision.get())
            .bind(evidence.as_slice()).bind(ack.signature.as_slice()).bind(now)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        let changed = sqlx::query("UPDATE unified_auth_sf_cluster_state SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count=?")
            .bind(cluster_id.as_bytes().as_slice()).bind(session_revision.get()).bind(active_count)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 { return Err(Error::Conflict); }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(())
    }).await.unwrap_or(Err(Error::Unknown))?;
    Ok(UncommittedSessionFencedAck {
        operation_id,
        node_id,
        node_generation,
        cluster_revision,
        evidence_digest: evidence,
    })
}
