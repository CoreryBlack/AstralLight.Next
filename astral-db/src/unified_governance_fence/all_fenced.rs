//! Check all pinned nodes' signed drain observations under one writer transaction.
//!
//! This deliberately does not advance the barrier or authorize a source write.
//! A stored READY state and node signature do not prove that a disconnected
//! process remains unable to serve or that all ingress and writers are fenced.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{FenceAckPhase, FencePlan, SignedFenceAck};
use sqlx::{MySql, Transaction};

use super::{
    lock_fence_membership_in_transaction, verify_preparing_histories,
    verify_preparing_plan_under_membership, FenceNodeState, GovernanceFenceVerifier,
    GovernanceFenceVerifiers, LockedFenceMembership,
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
        let mut membership =
            lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
                .await
                .map_err(|_| Error::Unknown)?;
        if membership.active_barriers() == 0 {
            return Err(Error::Unknown);
        }
        verify_preparing_plan_under_membership(
            &mut membership,
            plan,
            request_digest,
            verifier,
            governance,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let histories =
            verify_preparing_histories(membership.transaction(), plan, verifier, deadline)
                .await
                .map_err(|_| Error::Unknown)?;
        if histories.len() != membership.nodes().len() {
            return Err(Error::Unknown);
        }
        for (index, (history, node)) in histories.iter().zip(membership.nodes()).enumerate() {
            let ack = history.verified.as_ref().ok_or(Error::Unknown)?;
            if node.node_id() != ack.material.node_id
                || node.state() != FenceNodeState::Ready
                || node.incarnation_id() != Some(ack.material.incarnation_id)
                || node.generation() != ack.material.node_generation.get()
                || supplied.is_some_and(|acks| &acks[index] != ack)
                || Instant::now() >= deadline
            {
                return Err(Error::Unknown);
            }
        }
        Ok(membership)
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_governance_fence_all_nodes_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_fence_all_nodes_total", "outcome" => if captured.is_ok() { "observed" } else { "unknown" }).increment(1);
    Ok(LockedAllFenced {
        membership: captured?,
        plan_digest: *plan.digest(),
    })
}
