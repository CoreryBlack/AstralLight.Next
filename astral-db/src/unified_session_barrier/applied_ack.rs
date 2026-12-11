//! Durable APPLIED acknowledgement for a compared session publication.
//!
//! This store authenticates the exact predecessor and this node's signed
//! content observation. It cannot itself prove content equality, source-writer
//! completeness or readiness; a caller must retain those independent proofs.

use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    AuthorizationId, FenceMembership, SessionFenceAckPhase, SignedSessionFenceAck,
    SignedSessionFencePlan,
};
use sqlx::{Connection, MySql, MySqlPool, Row};

use crate::{
    unified_governance_fence::{
        lock_fence_membership_in_transaction, ExpectedSessionFenceAck, FenceNodeState,
        SessionFenceVerifier,
    },
    unified_session_barrier::{
        lock_active_session_barriers, lock_session_barrier_state, ActiveSessionBarrierPhase,
        SessionBarrierStateError,
    },
    UnifiedDatabaseAuthority,
};

const MAX_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionAppliedAckError {
    #[error("session applied acknowledgement or predecessor conflicts")]
    Conflict,
    #[error("session applied acknowledgement outcome is unknown; reconcile first")]
    Unknown,
}

pub struct UncommittedSessionAppliedAck {
    operation_id: AuthorizationId,
    node_id: AuthorizationId,
    evidence_digest: [u8; 32],
}

impl UncommittedSessionAppliedAck {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
}

pub struct SessionAppliedAckReceipt {
    operation_id: AuthorizationId,
    node_id: AuthorizationId,
    incarnation_id: AuthorizationId,
    node_generation: NonZeroU64,
    applied_revision: NonZeroU64,
    evidence_digest: [u8; 32],
    recorded_at: i64,
}

impl SessionAppliedAckReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn incarnation_id(&self) -> AuthorizationId {
        self.incarnation_id
    }
    pub fn node_generation(&self) -> NonZeroU64 {
        self.node_generation
    }
    pub fn applied_revision(&self) -> NonZeroU64 {
        self.applied_revision
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

fn validate_pair(
    authority: &UnifiedDatabaseAuthority,
    proof: SessionAppliedAckProof<'_>,
    verifier: &SessionFenceVerifier,
    timeout: Duration,
    cluster_revision: NonZeroU64,
) -> Result<(), SessionAppliedAckError> {
    use SessionAppliedAckError as Error;
    let SessionAppliedAckProof {
        membership,
        plan,
        request_digest,
        notice_id,
        notice_digest,
        fenced,
        applied,
    } = proof;
    if timeout.is_zero()
        || timeout > MAX_TIMEOUT
        || *request_digest == [0; 32]
        || *notice_digest == [0; 32]
        || notice_id.as_bytes() == &[0; 16]
        || plan.material.database_fingerprint() != &authority.fingerprint()
        || !verifier.matches_membership(membership)
        || membership.database_fingerprint() != &authority.fingerprint()
        || fenced.material.phase != SessionFenceAckPhase::Fenced
        || applied.material.phase != SessionFenceAckPhase::Applied
        || fenced.material.node_id != applied.material.node_id
        || fenced.material.incarnation_id != applied.material.incarnation_id
        || fenced.material.node_generation != applied.material.node_generation
        || fenced.material.operation_id != plan.material.operation_id()
        || applied.material.operation_id != plan.material.operation_id()
        || fenced.material.plan_digest != plan.material.digest().map_err(|_| Error::Conflict)?
        || applied.material.plan_digest != fenced.material.plan_digest
    {
        return Err(Error::Conflict);
    }
    let expected_common = ExpectedSessionFenceAck {
        node_id: fenced.material.node_id,
        incarnation_id: fenced.material.incarnation_id,
        node_generation: fenced.material.node_generation,
        phase: fenced.material.phase,
        cluster_revision: fenced.material.cluster_revision,
    };
    verifier
        .verify_ack(plan, fenced, &expected_common)
        .map_err(|_| Error::Conflict)?;
    verifier
        .verify_ack(
            plan,
            applied,
            &ExpectedSessionFenceAck {
                cluster_revision,
                phase: SessionFenceAckPhase::Applied,
                ..expected_common
            },
        )
        .map_err(|_| Error::Conflict)?;
    Ok(())
}

async fn read_published_locked(
    tx: &mut sqlx::Transaction<'_, MySql>,
    operation: AuthorizationId,
    request_digest: &[u8; 32],
    notice_id: AuthorizationId,
    notice_digest: &[u8; 32],
) -> Result<(i64, i64, u64), SessionAppliedAckError> {
    use SessionAppliedAckError as Error;
    let row = sqlx::query("SELECT b.request_digest,b.updated_at,b.transition_generation,o.message_id,o.wire_sha256 FROM unified_auth_sf_barrier b LEFT JOIN unified_auth_sf_outbox o ON o.operation_id=b.operation_id AND o.transition_generation=3 WHERE b.operation_id=? FOR UPDATE")
        .bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Unknown)?;
    let stored_request: [u8; 32] = row
        .try_get::<Option<Vec<u8>>, _>("request_digest")
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Unknown)?
        .try_into()
        .map_err(|_| Error::Unknown)?;
    let transition: u64 = row
        .try_get("transition_generation")
        .map_err(|_| Error::Unknown)?;
    let published_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
    let message_id: Option<Vec<u8>> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
    let wire_digest: Option<Vec<u8>> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    if stored_request != *request_digest
        || transition != 3
        || published_at <= 0
        || message_id.as_deref() != Some(notice_id.as_bytes())
        || wire_digest.as_deref() != Some(notice_digest)
    {
        return Err(Error::Conflict);
    }
    Ok((published_at, 0, transition))
}

async fn read_predecessor_locked(
    tx: &mut sqlx::Transaction<'_, MySql>,
    member: PredecessorMember,
    proof: &SessionAppliedAckProof<'_>,
) -> Result<(u64, i64, i64, i64), SessionAppliedAckError> {
    use SessionAppliedAckError as Error;
    let SessionAppliedAckProof {
        membership: _,
        plan,
        request_digest: _,
        notice_id: _,
        notice_digest: _,
        fenced,
        applied: _,
    } = *proof;
    if !member.ready {
        return Err(Error::Conflict);
    }
    let row = sqlx::query("SELECT CAST(participant_state AS CHAR) AS participant_state,incarnation_id,node_generation,fenced_revision,fenced_evidence,fenced_signature,applied_revision,applied_evidence,applied_signature,row_generation,updated_at,h.incarnation_id AS history_incarnation,h.evidence_digest AS history_evidence,h.signature AS history_signature,h.recorded_at FROM unified_auth_sf_participant p JOIN unified_auth_sf_ack_history h ON h.operation_id=p.operation_id AND h.node_id=p.node_id AND h.node_generation=p.node_generation AND h.cluster_revision=p.fenced_revision AND h.ack_phase='FENCED' WHERE p.cluster_id=? AND p.operation_id=? AND p.node_id=? FOR UPDATE")
        .bind(member.cluster_id.as_bytes().as_slice())
        .bind(plan.material.operation_id().as_bytes().as_slice())
        .bind(fenced.material.node_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Unknown)?;
    let state: String = row
        .try_get("participant_state")
        .map_err(|_| Error::Unknown)?;
    let stored_incarnation: Option<Vec<u8>> =
        row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
    let stored_generation: Option<u64> =
        row.try_get("node_generation").map_err(|_| Error::Unknown)?;
    let fenced_revision: Option<u64> =
        row.try_get("fenced_revision").map_err(|_| Error::Unknown)?;
    let fenced_evidence: Option<Vec<u8>> =
        row.try_get("fenced_evidence").map_err(|_| Error::Unknown)?;
    let fenced_signature: Option<Vec<u8>> = row
        .try_get("fenced_signature")
        .map_err(|_| Error::Unknown)?;
    let applied_revision_value: Option<u64> = row
        .try_get("applied_revision")
        .map_err(|_| Error::Unknown)?;
    let applied_evidence: Option<Vec<u8>> = row
        .try_get("applied_evidence")
        .map_err(|_| Error::Unknown)?;
    let applied_signature: Option<Vec<u8>> = row
        .try_get("applied_signature")
        .map_err(|_| Error::Unknown)?;
    let row_generation: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
    let updated_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
    let history_incarnation: Vec<u8> = row
        .try_get("history_incarnation")
        .map_err(|_| Error::Unknown)?;
    let history_evidence: Vec<u8> = row
        .try_get("history_evidence")
        .map_err(|_| Error::Unknown)?;
    let history_signature: Vec<u8> = row
        .try_get("history_signature")
        .map_err(|_| Error::Unknown)?;
    let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
    if state != "FENCED"
        || stored_incarnation.as_deref() != Some(fenced.material.incarnation_id.as_bytes())
        || stored_generation != Some(fenced.material.node_generation.get())
        || fenced_revision != Some(fenced.material.cluster_revision.get())
        || fenced_evidence.as_deref() != Some(fenced.material.evidence_digest.as_slice())
        || fenced_signature.as_deref() != Some(fenced.signature.as_slice())
        || applied_revision_value.is_some()
        || applied_evidence.is_some()
        || applied_signature.is_some()
        || row_generation == 0
        || row_generation == u64::MAX
        || updated_at <= 0
        || history_incarnation != fenced.material.incarnation_id.as_bytes().to_vec()
        || history_evidence != fenced.material.evidence_digest.to_vec()
        || history_signature != fenced.signature.to_vec()
        || recorded_at <= 0
        || recorded_at > updated_at
    {
        return Err(Error::Conflict);
    }
    Ok((row_generation, updated_at, recorded_at, updated_at))
}

/// Exact predecessor and publication facts used by both staging and
/// independent reconciliation; references must outlive the operation.
#[derive(Clone, Copy)]
pub struct SessionAppliedAckProof<'a> {
    pub membership: &'a FenceMembership,
    pub plan: &'a SignedSessionFencePlan,
    pub request_digest: &'a [u8; 32],
    pub notice_id: AuthorizationId,
    pub notice_digest: &'a [u8; 32],
    pub fenced: &'a SignedSessionFenceAck,
    pub applied: &'a SignedSessionFenceAck,
}

struct PredecessorMember {
    cluster_id: AuthorizationId,
    ready: bool,
}

fn predecessor_member(
    membership: &crate::unified_governance_fence::LockedFenceMembership<'_, '_>,
    fenced: &SignedSessionFenceAck,
) -> Result<PredecessorMember, SessionAppliedAckError> {
    let node = membership
        .nodes()
        .iter()
        .find(|node| node.node_id() == fenced.material.node_id)
        .ok_or(SessionAppliedAckError::Conflict)?;
    Ok(PredecessorMember {
        cluster_id: membership.membership().cluster_id(),
        ready: node.state() == FenceNodeState::Ready
            && node.incarnation_id() == Some(fenced.material.incarnation_id)
            && node.generation() == fenced.material.node_generation.get(),
    })
}

async fn observe_locked<'a, 'db>(
    membership: crate::unified_governance_fence::LockedFenceMembership<'a, 'db>,
    authority: &UnifiedDatabaseAuthority,
    proof: &SessionAppliedAckProof<'_>,
    verifier: &SessionFenceVerifier,
    timeout: Duration,
) -> Result<
    crate::unified_session_barrier::LockedActiveSessionBarriers<'a, 'db>,
    SessionAppliedAckError,
> {
    let mut state = lock_session_barrier_state(membership, authority, timeout)
        .await
        .map_err(map_state_error)?;
    read_published_locked(
        state.transaction(),
        proof.plan.material.operation_id(),
        proof.request_digest,
        proof.notice_id,
        proof.notice_digest,
    )
    .await?;
    let snapshot = lock_active_session_barriers(state, authority, verifier, timeout)
        .await
        .map_err(map_active_error)?;
    let item = snapshot
        .plans()
        .iter()
        .find(|item| {
            item.signed_plan().material.operation_id() == proof.plan.material.operation_id()
        })
        .ok_or(SessionAppliedAckError::Unknown)?;
    if item.signed_plan() != proof.plan
        || item.request_digest() != proof.request_digest
        || item.phase() != ActiveSessionBarrierPhase::Published
        || item.transition_generation().get() != 3
    {
        return Err(SessionAppliedAckError::Conflict);
    }
    Ok(snapshot)
}

fn map_state_error(error: SessionBarrierStateError) -> SessionAppliedAckError {
    match error {
        SessionBarrierStateError::Conflict => SessionAppliedAckError::Conflict,
        _ => SessionAppliedAckError::Unknown,
    }
}

fn map_active_error(
    error: crate::unified_session_barrier::ActiveSessionSnapshotError,
) -> SessionAppliedAckError {
    match error {
        crate::unified_session_barrier::ActiveSessionSnapshotError::Conflict => {
            SessionAppliedAckError::Conflict
        }
        _ => SessionAppliedAckError::Unknown,
    }
}

pub async fn stage_session_applied_ack(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SessionFenceVerifier,
    proof: SessionAppliedAckProof<'_>,
    timeout: Duration,
) -> Result<UncommittedSessionAppliedAck, SessionAppliedAckError> {
    use SessionAppliedAckError as Error;
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    let observed = async {
        let pinned = lock_fence_membership_in_transaction(&mut tx, authority, proof.membership, timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        let cluster_revision = pinned.cluster_revision();
        validate_pair(authority, proof, verifier, timeout, cluster_revision)?;
        let mut snapshot = observe_locked(pinned, authority, &proof, verifier, timeout).await?;
        let member = predecessor_member(snapshot.state().membership(), proof.fenced)?;
        let tx = snapshot.transaction();
        let now = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let predecessor = read_predecessor_locked(tx, member, &proof).await?;
        if now < predecessor.1 || now < predecessor.2 {
            return Err(Error::Unknown);
        }
        sqlx::query("INSERT INTO unified_auth_sf_ack_history (operation_id,node_id,incarnation_id,node_generation,cluster_revision,ack_phase,evidence_digest,signature,recorded_at) VALUES (?,?,?,?,?,'APPLIED',?,?,?)")
            .bind(proof.plan.material.operation_id().as_bytes().as_slice())
            .bind(proof.applied.material.node_id.as_bytes().as_slice())
            .bind(proof.applied.material.incarnation_id.as_bytes().as_slice())
            .bind(proof.applied.material.node_generation.get())
            .bind(cluster_revision.get())
            .bind(proof.applied.material.evidence_digest.as_slice())
            .bind(proof.applied.signature.as_slice())
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let changed = sqlx::query("UPDATE unified_auth_sf_participant SET participant_state='APPLIED',applied_revision=?,applied_evidence=?,applied_signature=?,row_generation=row_generation+1,updated_at=? WHERE cluster_id=? AND operation_id=? AND node_id=? AND participant_state='FENCED' AND row_generation=?")
            .bind(cluster_revision.get())
            .bind(proof.applied.material.evidence_digest.as_slice())
            .bind(proof.applied.signature.as_slice())
            .bind(now)
            .bind(proof.membership.cluster_id().as_bytes().as_slice())
            .bind(proof.plan.material.operation_id().as_bytes().as_slice())
            .bind(proof.applied.material.node_id.as_bytes().as_slice())
            .bind(predecessor.0)
            .execute(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 {
            return Err(Error::Unknown);
        }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(UncommittedSessionAppliedAck {
            operation_id: proof.applied.material.operation_id,
            node_id: proof.applied.material.node_id,
            evidence_digest: proof.applied.material.evidence_digest,
        })
    }
    .await;
    tx.commit().await.map_err(|_| Error::Unknown)?;
    drop(connection);
    observed
}

pub async fn reconcile_session_applied_ack(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SessionFenceVerifier,
    proof: SessionAppliedAckProof<'_>,
    timeout: Duration,
) -> Result<SessionAppliedAckReceipt, SessionAppliedAckError> {
    use SessionAppliedAckError as Error;
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    let observed = async {
        let pinned = lock_fence_membership_in_transaction(&mut tx, authority, proof.membership, timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        let cluster_revision = pinned.cluster_revision();
        validate_pair(authority, proof, verifier, timeout, cluster_revision)?;
        let mut snapshot = observe_locked(pinned, authority, &proof, verifier, timeout).await?;
        let member = predecessor_member(snapshot.state().membership(), proof.fenced)?;
        let tx = snapshot.transaction();
        let now = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let predecessor = read_predecessor_locked(tx, member, &proof).await?;
        let row = sqlx::query("SELECT applied_revision,applied_evidence,applied_signature,updated_at FROM unified_auth_sf_participant WHERE cluster_id=? AND operation_id=? AND node_id=? FOR UPDATE")
            .bind(proof.membership.cluster_id().as_bytes().as_slice())
            .bind(proof.plan.material.operation_id().as_bytes().as_slice())
            .bind(proof.applied.material.node_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Unknown)?;
        let applied_revision: Option<u64> =
            row.try_get("applied_revision").map_err(|_| Error::Unknown)?;
        let applied_evidence: Option<Vec<u8>> =
            row.try_get("applied_evidence").map_err(|_| Error::Unknown)?;
        let applied_signature: Option<Vec<u8>> =
            row.try_get("applied_signature").map_err(|_| Error::Unknown)?;
        let updated_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
        let history = sqlx::query("SELECT incarnation_id,evidence_digest,signature,recorded_at FROM unified_auth_sf_ack_history WHERE operation_id=? AND node_id=? AND node_generation=? AND cluster_revision=? AND ack_phase='APPLIED' FOR UPDATE")
            .bind(proof.plan.material.operation_id().as_bytes().as_slice())
            .bind(proof.applied.material.node_id.as_bytes().as_slice())
            .bind(proof.applied.material.node_generation.get())
            .bind(cluster_revision.get())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Unknown)?;
        let history_incarnation: Vec<u8> =
            history.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
        let history_evidence: Vec<u8> =
            history.try_get("evidence_digest").map_err(|_| Error::Unknown)?;
        let history_signature: Vec<u8> =
            history.try_get("signature").map_err(|_| Error::Unknown)?;
        let recorded_at: i64 = history.try_get("recorded_at").map_err(|_| Error::Unknown)?;
        let applied_revision = NonZeroU64::new(applied_revision.ok_or(Error::Conflict)?)
            .ok_or(Error::Conflict)?;
        if applied_revision != cluster_revision {
            return Err(Error::Conflict);
        }
        if applied_evidence.as_deref() != Some(proof.applied.material.evidence_digest.as_slice())
            || applied_signature.as_deref() != Some(proof.applied.signature.as_slice())
            || history_incarnation != proof.applied.material.incarnation_id.as_bytes().to_vec()
            || history_evidence != proof.applied.material.evidence_digest.to_vec()
            || history_signature != proof.applied.signature.to_vec()
            || recorded_at <= 0
            || updated_at < recorded_at
            || updated_at < predecessor.1
            || now < recorded_at
        {
            return Err(Error::Conflict);
        }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(SessionAppliedAckReceipt {
            operation_id: proof.applied.material.operation_id,
            node_id: proof.applied.material.node_id,
            incarnation_id: proof.applied.material.incarnation_id,
            node_generation: proof.applied.material.node_generation,
            applied_revision,
            evidence_digest: proof.applied.material.evidence_digest,
            recorded_at,
        })
    }
    .await;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    drop(connection);
    observed
}
