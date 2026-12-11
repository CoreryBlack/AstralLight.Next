//! Bounded, fail-closed candidate snapshot for node restart recovery.
//!
//! All cluster, member, barrier, scope and participant locks remain held until
//! the caller ends the transaction. This is not proof of topology, actual
//! authorization contents or permission to change a node's service state.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{AuthorizationId, FenceMembership};
use sqlx::{MySql, Row, Transaction};

use super::{
    lock_fence_membership_in_transaction, recover_preparing_plan_under_membership,
    GovernanceFenceVerifier, LockedFenceMembership, LockedFenceNode, RecoveredPreparingFence,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};

const MAX_BARRIERS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PendingFenceSnapshotError {
    #[error("invalid recovery snapshot request")]
    Invalid,
    #[error("complete initial barrier set could not be verified")]
    Unknown,
}

/// Retains the writer transaction and all acquired locks. The revision is a
/// candidate fence only; its correctness requires every barrier writer to
/// lock and advance the same cluster row, plus independently fenced DDL.
pub struct LockedPreparingFenceSnapshot<'a, 'db> {
    membership: LockedFenceMembership<'a, 'db>,
    plans: Vec<RecoveredPreparingFence>,
    revision: NonZeroU64,
    governance_key: [u8; 32],
}

/// A comparison token for two independently locked snapshots. It proves no
/// data outside the governance barrier tables and cannot admit a node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparingFenceSnapshotStamp {
    membership: FenceMembership,
    nodes: Vec<LockedFenceNode>,
    revision: NonZeroU64,
    governance_key: [u8; 32],
    plans: Vec<PreparingPlanStamp>,
}
type PreparingPlanStamp = (AuthorizationId, [u8; 32], [u8; 32], [u8; 32]);
impl<'db> LockedPreparingFenceSnapshot<'_, 'db> {
    pub fn plans(&self) -> &[RecoveredPreparingFence] {
        &self.plans
    }
    pub fn revision(&self) -> NonZeroU64 {
        self.revision
    }
    pub fn membership(&self) -> &FenceMembership {
        self.membership.membership()
    }
    pub fn nodes(&self) -> &[LockedFenceNode] {
        self.membership.nodes()
    }
    pub fn governance_key(&self) -> &[u8; 32] {
        &self.governance_key
    }
    pub fn stamp(&self) -> PreparingFenceSnapshotStamp {
        PreparingFenceSnapshotStamp {
            membership: self.membership.membership().clone(),
            nodes: self.membership.nodes().to_vec(),
            revision: self.revision,
            governance_key: self.governance_key,
            plans: self
                .plans
                .iter()
                .map(|item| {
                    (
                        item.plan().batch_id(),
                        *item.plan().batch_digest(),
                        *item.plan().digest(),
                        *item.request_digest(),
                    )
                })
                .collect(),
        }
    }
}

/// Reacquire the entire verified snapshot and reject even an ABA change of
/// barriers or node state if the cluster revision advanced. The lock guard
/// remains held on success. A matching snapshot does not prove authorization
/// contents, writer/DDL fencing, liveness or local request-drain correctness.
pub async fn relock_unchanged_preparing_fence_snapshot<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    expected: &PreparingFenceSnapshotStamp,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<LockedPreparingFenceSnapshot<'a, 'db>, PendingFenceSnapshotError> {
    if governance.pinned_key() != expected.governance_key {
        return Err(PendingFenceSnapshotError::Invalid);
    }
    let current = lock_preparing_fence_snapshot(
        tx,
        authority,
        &expected.membership,
        verifier,
        governance,
        timeout,
    )
    .await?;
    if current.stamp() != *expected {
        return Err(PendingFenceSnapshotError::Unknown);
    }
    Ok(current)
}

/// Only PREPARING records are understood. Any later, terminal, unknown, or
/// inconsistent state rejects the whole snapshot: until terminal outcome
/// verification exists, no row may be silently excluded to make recovery pass.
/// On any error or cancellation the caller must roll back and discard the
/// connection. This function never clears isolation or writes durable state.
pub async fn lock_preparing_fence_snapshot<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    pin: &FenceMembership,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<LockedPreparingFenceSnapshot<'a, 'db>, PendingFenceSnapshotError> {
    use PendingFenceSnapshotError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) || !verifier.matches_membership(pin) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async move {
        let mut membership = lock_fence_membership_in_transaction(tx, authority, pin, timeout)
            .await.map_err(|_| Error::Unknown)?;
        let expected_count = membership.active_barriers() as usize;
        let revision = membership.cluster_revision();
        let rows = sqlx::query("SELECT batch_id,CAST(barrier_state AS CHAR) AS barrier_state FROM unified_auth_gf_barrier WHERE cluster_id=? ORDER BY batch_id LIMIT 4097 FOR UPDATE")
            .bind(pin.cluster_id().as_bytes().as_slice()).fetch_all(&mut **membership.transaction()).await.map_err(|_| Error::Unknown)?;
        if rows.len()>MAX_BARRIERS || rows.len()!=expected_count { return Err(Error::Unknown); }
        let mut batch_ids = Vec::with_capacity(rows.len());
        for row in rows {
            let state: String = row.try_get("barrier_state").map_err(|_| Error::Unknown)?;
            let bytes: [u8; 16] = row.try_get::<Vec<u8>, _>("batch_id").map_err(|_| Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
            if state!="PREPARING" || bytes==[0; 16] { return Err(Error::Unknown); }
            batch_ids.push(AuthorizationId::from_bytes(bytes));
        }
        let mut plans = Vec::with_capacity(batch_ids.len());
        for batch_id in batch_ids {
            let plan = recover_preparing_plan_under_membership(&mut membership, batch_id, verifier, governance, timeout)
                .await.map_err(|_| Error::Unknown)?;
            let participants = sqlx::query("SELECT node_id FROM unified_auth_gf_participant WHERE batch_id=? ORDER BY node_id LIMIT ? FOR UPDATE")
                .bind(batch_id.as_bytes().as_slice()).bind((pin.members().len()+1) as u64)
                .fetch_all(&mut **membership.transaction()).await.map_err(|_| Error::Unknown)?;
            if participants.len()!=pin.members().len() { return Err(Error::Unknown); }
            for (row, member) in participants.iter().zip(pin.members()) {
                let node: Vec<u8> = row.try_get("node_id").map_err(|_| Error::Unknown)?;
                if node.as_slice()!=member.node_id().as_bytes() { return Err(Error::Unknown); }
            }
            plans.push(plan);
        }
        Ok(LockedPreparingFenceSnapshot { membership, plans, revision, governance_key: governance.pinned_key() })
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_governance_fence_snapshot_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_fence_snapshot_total", "outcome" => if result.is_ok() { "observed" } else { "unavailable" }).increment(1);
    result
}
