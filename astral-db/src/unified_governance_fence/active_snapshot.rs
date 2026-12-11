//! Rebuild deny-only fences across active governance transitions on recovery.
//!
//! A signed plan in an advanced state is not proof of its ledger, publication,
//! local content, topology or permission to serve. Unknown and terminal states
//! are deliberately rejected until their complete outcomes can be verified.

use super::{
    fenced_ack::{recover_plan_inner, StoredPlanState},
    lock_fence_membership_in_transaction, GovernanceFenceVerifier, LockedFenceMembership,
    LockedFenceNode,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{AuthorizationId, FenceMembership, FencePlan};
use sqlx::{MySql, Row, Transaction};
use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

const MAX_ACTIVE: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveFencePhase {
    Preparing,
    Committed,
    Published,
}

pub struct RecoveredActiveFence {
    plan: FencePlan,
    request_digest: [u8; 32],
    phase: ActiveFencePhase,
}
impl RecoveredActiveFence {
    pub fn plan(&self) -> &FencePlan {
        &self.plan
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub fn phase(&self) -> ActiveFencePhase {
        self.phase
    }
}

/// Holds all membership and relevant rows locked in the caller's transaction.
pub struct LockedActiveFenceSnapshot<'a, 'db> {
    membership: LockedFenceMembership<'a, 'db>,
    plans: Vec<RecoveredActiveFence>,
    revision: NonZeroU64,
    governance_key: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveFenceSnapshotStamp {
    membership: FenceMembership,
    nodes: Vec<LockedFenceNode>,
    revision: NonZeroU64,
    governance_key: [u8; 32],
    plans: Vec<ActivePlanStamp>,
}
type ActivePlanStamp = (
    AuthorizationId,
    [u8; 32],
    [u8; 32],
    [u8; 32],
    ActiveFencePhase,
);
impl<'db> LockedActiveFenceSnapshot<'_, 'db> {
    /// Retain this exact transaction and its pinned barrier locks while a
    /// recovery owner verifies related source, publication and outbox facts.
    /// This handle alone is not a proof or permission to modify authorization.
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.membership.transaction()
    }
    pub fn revision(&self) -> NonZeroU64 {
        self.revision
    }
    pub fn plans(&self) -> &[RecoveredActiveFence] {
        &self.plans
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

    /// Recheck the pinned writer on the same still-locked transaction.
    pub async fn recheck_writer(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
    ) -> Result<(), ActiveFenceSnapshotError> {
        if self.membership.membership().database_fingerprint() != &authority.fingerprint() {
            return Err(ActiveFenceSnapshotError::Invalid);
        }
        authority
            .verify_in_tx(self.membership.transaction())
            .await
            .map_err(|_| ActiveFenceSnapshotError::Unknown)
    }
    pub fn stamp(&self) -> ActiveFenceSnapshotStamp {
        ActiveFenceSnapshotStamp {
            membership: self.membership.membership().clone(),
            nodes: self.membership.nodes().to_vec(),
            revision: self.revision,
            governance_key: self.governance_key,
            plans: self
                .plans
                .iter()
                .map(|item| {
                    (
                        item.plan.batch_id(),
                        *item.plan.batch_digest(),
                        *item.plan.digest(),
                        item.request_digest,
                        item.phase,
                    )
                })
                .collect(),
        }
    }
}

impl<'a, 'db> LockedActiveFenceSnapshot<'a, 'db> {
    /// Transfer the same held membership locks to the session recovery owner.
    /// No commit or node admission is implied by this crate-internal move.
    pub(crate) fn into_session_recovery_parts(
        self,
    ) -> (
        LockedFenceMembership<'a, 'db>,
        Vec<RecoveredActiveFence>,
        ActiveFenceSnapshotStamp,
    ) {
        let stamp = self.stamp();
        (self.membership, self.plans, stamp)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ActiveFenceSnapshotError {
    #[error("invalid active fence snapshot request")]
    Invalid,
    #[error("active fence set is incomplete, inconsistent or unavailable")]
    Unknown,
}

/// The caller owns the transaction, rolls it back and discards its connection
/// on error or cancellation, and never releases isolation based on this alone.
pub async fn lock_active_fence_snapshot<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    pin: &FenceMembership,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<LockedActiveFenceSnapshot<'a, 'db>, ActiveFenceSnapshotError> {
    use ActiveFenceSnapshotError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) || !verifier.matches_membership(pin) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async move {
        let mut membership = lock_fence_membership_in_transaction(tx, authority, pin, timeout)
            .await.map_err(|_| Error::Unknown)?;
        let expected_count = membership.active_barriers() as usize;
        let revision = membership.cluster_revision();
        // Until terminal records have their own complete verification, reject
        // them instead of silently dropping them from the recovery boundary.
        let rows = sqlx::query("SELECT batch_id,CAST(barrier_state AS CHAR) AS barrier_state FROM unified_auth_gf_barrier WHERE cluster_id=? ORDER BY batch_id LIMIT 4097 FOR UPDATE")
            .bind(pin.cluster_id().as_bytes().as_slice()).fetch_all(&mut **membership.transaction()).await.map_err(|_| Error::Unknown)?;
        if rows.len() > MAX_ACTIVE || rows.len() != expected_count { return Err(Error::Unknown); }
        let mut identities = Vec::with_capacity(rows.len());
        for row in rows {
            let state: String = row.try_get("barrier_state").map_err(|_| Error::Unknown)?;
            let bytes: [u8; 16] = row.try_get::<Vec<u8>, _>("batch_id").map_err(|_| Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
            if bytes == [0; 16] { return Err(Error::Unknown); }
            let (phase, stored) = match state.as_str() {
                "PREPARING" => (ActiveFencePhase::Preparing, StoredPlanState::Preparing),
                "COMMITTED" => (ActiveFencePhase::Committed, StoredPlanState::Committed),
                "PUBLISHED" => (ActiveFencePhase::Published, StoredPlanState::Published),
                _ => return Err(Error::Unknown),
            };
            identities.push((AuthorizationId::from_bytes(bytes), phase, stored));
        }
        let mut plans = Vec::with_capacity(identities.len());
        for (batch_id, phase, stored) in identities {
            let (plan, request_digest) = recover_plan_inner(&mut membership, batch_id, verifier, governance, stored)
                .await.map_err(|_| Error::Unknown)?;
            let participants = sqlx::query("SELECT node_id FROM unified_auth_gf_participant WHERE batch_id=? ORDER BY node_id LIMIT ? FOR UPDATE")
                .bind(batch_id.as_bytes().as_slice()).bind((pin.members().len()+1) as u64)
                .fetch_all(&mut **membership.transaction()).await.map_err(|_| Error::Unknown)?;
            if participants.len() != pin.members().len() { return Err(Error::Unknown); }
            for (row, member) in participants.iter().zip(pin.members()) {
                let node: Vec<u8> = row.try_get("node_id").map_err(|_| Error::Unknown)?;
                if node.as_slice() != member.node_id().as_bytes() { return Err(Error::Unknown); }
            }
            plans.push(RecoveredActiveFence { plan, request_digest, phase });
        }
        Ok(LockedActiveFenceSnapshot { membership, plans, revision, governance_key: governance.pinned_key() })
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_active_fence_snapshot_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_active_fence_snapshot_total", "outcome" => if result.is_ok() { "observed" } else { "unavailable" }).increment(1);
    result
}

/// Lock an independent second boundary and reject changes, including an ABA
/// transition if all writers faithfully advance the cluster revision.
pub async fn relock_unchanged_active_fence_snapshot<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    expected: &ActiveFenceSnapshotStamp,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<LockedActiveFenceSnapshot<'a, 'db>, ActiveFenceSnapshotError> {
    if governance.pinned_key() != expected.governance_key {
        return Err(ActiveFenceSnapshotError::Invalid);
    }
    let current = lock_active_fence_snapshot(
        tx,
        authority,
        &expected.membership,
        verifier,
        governance,
        timeout,
    )
    .await?;
    if current.stamp() != *expected {
        return Err(ActiveFenceSnapshotError::Unknown);
    }
    Ok(current)
}
