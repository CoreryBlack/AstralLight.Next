//! Independently reread one exact signed FENCED acknowledgement.
//!
//! This is read-only reconciliation after an uncertain commit; it never
//! repeats INSERT or UPDATE. A receipt proves only the matching rows observed
//! on the pinned writer while the barrier remains PREPARING at generation 1.
//! It does not prove current connectivity, membership completeness, database
//! content recovery, or permission to commit an authorization change.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, FenceAckPhase, FencePlan, SignedFenceAck,
};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::{
    fenced_ack::verify_stored_plan, lock_fence_membership_in_transaction, FenceNodeState,
    GovernanceFenceVerifier, LockedFenceMembership,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FenceAckReconcileError {
    #[error("invalid fence acknowledgement or plan")]
    Invalid,
    #[error("fence acknowledgement outcome remains unknown")]
    Unknown,
}

/// Exact writer observation only; it is not a global barrier or ALLOW proof.
pub struct FenceAckReceipt {
    batch_id: AuthorizationId,
    node_id: AuthorizationId,
    incarnation_id: AuthorizationId,
    node_generation: NonZeroU64,
    evidence_digest: [u8; 32],
    recorded_at: i64,
}

impl FenceAckReceipt {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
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
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

/// Open an independent connection and verify the complete pinned membership,
/// original plan/admission and both acknowledgement rows in one transaction.
/// Missing rows and any changed incarnation remain UNKNOWN, never rollback.
pub async fn reconcile_fenced_ack(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    signed: &SignedFenceAck,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<FenceAckReceipt, FenceAckReconcileError> {
    use FenceAckReconcileError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || signed.material.phase != FenceAckPhase::Fenced
    {
        return Err(Error::Invalid);
    }
    verifier.verify(plan, signed).map_err(|_| Error::Invalid)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let result = read_exact(
            &mut tx, authority, plan, signed, verifier, governance, timeout,
        )
        .await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        result
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_governance_fence_ack_reconcile_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_fence_ack_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
    result
}

async fn read_exact(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    signed: &SignedFenceAck,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<FenceAckReceipt, FenceAckReconcileError> {
    use FenceAckReconcileError as Error;
    let mut membership =
        lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
            .await
            .map_err(|_| Error::Unknown)?;
    read_exact_locked(&mut membership, plan, signed, verifier, governance, false).await
}

pub(super) async fn read_exact_locked(
    membership: &mut LockedFenceMembership<'_, '_>,
    plan: &FencePlan,
    signed: &SignedFenceAck,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    plan_verified: bool,
) -> Result<FenceAckReceipt, FenceAckReconcileError> {
    use FenceAckReconcileError as Error;
    if !membership.matches_membership(plan.membership())
        || signed.material.phase != FenceAckPhase::Fenced
    {
        return Err(Error::Invalid);
    }
    verifier.verify(plan, signed).map_err(|_| Error::Invalid)?;
    let node = membership
        .nodes()
        .iter()
        .find(|node| node.node_id() == signed.material.node_id)
        .ok_or(Error::Unknown)?;
    if node.state() != FenceNodeState::Ready
        || node.incarnation_id() != Some(signed.material.incarnation_id)
        || node.generation() != signed.material.node_generation.get()
    {
        return Err(Error::Unknown);
    }
    let transaction = membership.transaction();
    if !plan_verified {
        verify_stored_plan(transaction, plan, verifier, governance)
            .await
            .map_err(|_| Error::Unknown)?;
    }
    let row = sqlx::query("SELECT CAST(p.participant_state AS CHAR) AS participant_state,p.incarnation_id,p.node_generation,p.fenced_evidence,p.fenced_signature,p.applied_evidence,p.applied_signature,p.row_generation,p.updated_at,h.incarnation_id AS history_incarnation,h.evidence_digest AS history_evidence,h.signature AS history_signature,h.recorded_at FROM unified_auth_gf_participant p JOIN unified_auth_gf_ack_history h ON h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.node_generation=p.node_generation AND h.ack_phase='FENCED' WHERE p.batch_id=? AND p.node_id=? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(signed.material.node_id.as_bytes().as_slice())
        .fetch_optional(&mut **transaction).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let state: String = row
        .try_get("participant_state")
        .map_err(|_| Error::Unknown)?;
    let incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
    let generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
    let evidence: Vec<u8> = row.try_get("fenced_evidence").map_err(|_| Error::Unknown)?;
    let signature: Vec<u8> = row
        .try_get("fenced_signature")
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
        || incarnation.as_slice() != signed.material.incarnation_id.as_bytes()
        || history_incarnation != incarnation
        || generation != signed.material.node_generation.get()
        || evidence.as_slice() != signed.material.evidence_digest.as_slice()
        || history_evidence != evidence
        || signature.as_slice() != signed.signature.as_slice()
        || history_signature != signature
        || applied_evidence.is_some()
        || applied_signature.is_some()
        || row_generation < 2
        || row_generation == u64::MAX
        || recorded_at <= 0
        || updated_at != recorded_at
    {
        return Err(Error::Unknown);
    }
    Ok(FenceAckReceipt {
        batch_id: plan.batch_id(),
        node_id: signed.material.node_id,
        incarnation_id: signed.material.incarnation_id,
        node_generation: signed.material.node_generation,
        evidence_digest: signed.material.evidence_digest,
        recorded_at,
    })
}
