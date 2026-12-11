//! Check all pinned nodes' signed drain observations under one writer transaction.
//!
//! This deliberately does not advance the barrier or authorize a source write.
//! A stored READY state and node signature do not prove that a disconnected
//! process remains unable to serve or that all ingress and writers are fenced.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, FenceAckMaterial, FenceAckPhase, FencePlan, SignedFenceAck,
};
use sqlx::{MySql, Row, Transaction};

use super::{
    ack_reconcile::read_exact_locked, lock_fence_membership_in_transaction,
    verify_preparing_participant_history_in_transaction, verify_preparing_plan_under_membership,
    GovernanceFenceVerifier, GovernanceFenceVerifiers, LockedFenceMembership,
    PreparingParticipantState,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AllFencedError {
    #[error("invalid or incomplete node acknowledgement set")]
    Invalid,
    #[error("node observations, current membership or durable state are unavailable")]
    Unknown,
}

/// Observations remain tied to the transaction holding cluster, member,
/// barrier, scope, participant and acknowledgement locks. This is not a
/// durable receipt, admission capability, or permission to release a fence.
pub struct LockedAllFenced<'a, 'db> {
    membership: LockedFenceMembership<'a, 'db>,
    plan_digest: [u8; 32],
}
impl<'db> LockedAllFenced<'_, 'db> {
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn cluster_revision(&self) -> NonZeroU64 {
        self.membership.cluster_revision()
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.membership.transaction()
    }
}

/// The caller provides the exact signed observations in pinned node order.
/// Missing nodes, isolation, stale incarnations and database failures are
/// UNKNOWN. On error or cancellation the owning transaction must be rolled
/// back and its connection discarded. No waits for remote nodes occur here.
pub async fn lock_all_fenced<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    acknowledgements: &[SignedFenceAck],
    checks: GovernanceFenceVerifiers<'_>,
    timeout: Duration,
) -> Result<LockedAllFenced<'a, 'db>, AllFencedError> {
    lock_all_fenced_inner(
        tx,
        authority,
        plan,
        request_digest,
        Some(acknowledgements),
        checks,
        timeout,
    )
    .await
}

/// Reconstruct signatures from durable participant rows after coordinator
/// restart. Every field is still authenticated against the pinned plan and
/// node key, and independently matched to immutable acknowledgement history.
/// This does not restore local fences or prove that any node can safely serve.
pub async fn lock_all_fenced_from_store<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<LockedAllFenced<'a, 'db>, AllFencedError> {
    lock_all_fenced_inner(
        tx,
        authority,
        plan,
        request_digest,
        None,
        GovernanceFenceVerifiers::new(verifier, governance),
        timeout,
    )
    .await
}

async fn lock_all_fenced_inner<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    supplied: Option<&[SignedFenceAck]>,
    checks: GovernanceFenceVerifiers<'_>,
    timeout: Duration,
) -> Result<LockedAllFenced<'a, 'db>, AllFencedError> {
    use AllFencedError as Error;
    let GovernanceFenceVerifiers {
        fence: verifier,
        governance,
    } = checks;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || supplied.is_some_and(|acknowledgements| {
            acknowledgements.len() != plan.membership().members().len()
                || !acknowledgements
                    .iter()
                    .zip(plan.membership().members())
                    .all(|(ack, member)| {
                        ack.material.node_id == member.node_id()
                            && ack.material.phase == FenceAckPhase::Fenced
                    })
        })
    {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let deadline = started.checked_add(timeout).ok_or(Error::Invalid)?;
    let captured = tokio::time::timeout(timeout, async move {
        let mut membership = lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
            .await.map_err(|_| Error::Unknown)?;
        if membership.active_barriers()==0 { return Err(Error::Unknown); }
        verify_preparing_plan_under_membership(&mut membership, plan, request_digest, verifier, governance)
            .await.map_err(|_| Error::Unknown)?;
        let rows = sqlx::query("SELECT node_id,incarnation_id,node_generation,fenced_evidence,fenced_signature FROM unified_auth_gf_participant WHERE batch_id=? ORDER BY node_id LIMIT ? FOR UPDATE")
            .bind(plan.batch_id().as_bytes().as_slice()).bind((plan.membership().members().len()+1) as u64)
            .fetch_all(&mut **membership.transaction()).await.map_err(|_| Error::Unknown)?;
        if rows.len()!=plan.membership().members().len() { return Err(Error::Unknown); }
        let mut recovered = Vec::with_capacity(rows.len());
        for (row, member) in rows.iter().zip(plan.membership().members()) {
            let node: Vec<u8> = row.try_get("node_id").map_err(|_| Error::Unknown)?;
            if node.as_slice()!=member.node_id().as_bytes() { return Err(Error::Unknown); }
            if supplied.is_none() {
                let incarnation: [u8; 16] = row.try_get::<Vec<u8>, _>("incarnation_id").map_err(|_| Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
                let generation = NonZeroU64::new(row.try_get::<u64, _>("node_generation").map_err(|_| Error::Unknown)?).ok_or(Error::Unknown)?;
                let evidence_digest = row.try_get::<Vec<u8>, _>("fenced_evidence").map_err(|_| Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
                let signature = row.try_get::<Vec<u8>, _>("fenced_signature").map_err(|_| Error::Unknown)?.try_into().map_err(|_| Error::Unknown)?;
                recovered.push(SignedFenceAck { material: FenceAckMaterial {
                    cluster_id: plan.membership().cluster_id(), database_fingerprint: *plan.membership().database_fingerprint(),
                    membership_generation: plan.membership().generation(), membership_digest: *plan.membership().digest(),
                    node_id: member.node_id(), incarnation_id: AuthorizationId::from_bytes(incarnation), node_generation: generation,
                    batch_id: plan.batch_id(), batch_digest: *plan.batch_digest(), plan_digest: *plan.digest(),
                    phase: FenceAckPhase::Fenced, evidence_digest,
                }, signature });
            }
        }
        for ack in supplied.unwrap_or(&recovered) {
            let history = verify_preparing_participant_history_in_transaction(
                membership.transaction(), plan, ack.material.node_id, verifier, deadline,
            ).await.map_err(|_| Error::Unknown)?;
            if history.state() != (PreparingParticipantState::Fenced {
                incarnation: ack.material.incarnation_id,
                generation: ack.material.node_generation,
            }) { return Err(Error::Unknown); }
            read_exact_locked(&mut membership, plan, ack, verifier, governance, true)
                .await.map_err(|_| Error::Unknown)?;
        }
        Ok(membership)
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_governance_fence_all_nodes_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_fence_all_nodes_total", "outcome" => if captured.is_ok() { "observed" } else { "unknown" }).increment(1);
    Ok(LockedAllFenced {
        membership: captured?,
        plan_digest: *plan.digest(),
    })
}
