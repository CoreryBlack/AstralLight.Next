//! Check every pinned node's signed APPLIED claim under one writer transaction.
//!
//! These claims are historical observations, not proof of actual policy content,
//! healthy ingress, node readiness, or permission to release a fence.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, FenceAckMaterial, FenceAckPhase, FencePlan, SignedFenceAck,
};
use sqlx::{MySql, Row, Transaction};

use super::{
    applied_ack::{read_applied_rows_locked, validate_pair},
    committed::{recover_published_fence_ledger_in_transaction, RecoveredPublishedFenceLedger},
    fenced_ack::verify_published_plan_under_membership,
    lock_fence_membership_in_transaction, FenceNodeState, GovernanceFenceVerifier,
    LockedFenceMembership,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AllAppliedError {
    #[error("invalid all-applied observation request")]
    Invalid,
    #[error("node acknowledgements, membership or durable state are unavailable")]
    Unknown,
}

/// All rows remain locked in the caller's transaction. Dropping this value or
/// committing the transaction does not release a scope or admit a node.
pub struct LockedAllApplied<'a, 'db> {
    membership: LockedFenceMembership<'a, 'db>,
    plan_digest: [u8; 32],
    node_count: usize,
}

/// Historical signed ledger and every member's APPLIED claim, verified in the
/// same still-locked transaction. This does not prove actual node application,
/// publication event materialization, ingress coverage or service readiness.
pub struct LockedAllAppliedWithLedger<'a, 'db> {
    applied: LockedAllApplied<'a, 'db>,
    ledger: RecoveredPublishedFenceLedger,
}

impl<'db> LockedAllAppliedWithLedger<'_, 'db> {
    pub fn node_count(&self) -> usize {
        self.applied.node_count()
    }

    pub fn plan_digest(&self) -> &[u8; 32] {
        self.applied.plan_digest()
    }

    pub fn cluster_revision(&self) -> NonZeroU64 {
        self.applied.cluster_revision()
    }

    pub fn ledger(&self) -> &RecoveredPublishedFenceLedger {
        &self.ledger
    }

    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.applied.transaction()
    }
}

/// Verify the signed published ledger, all prior FENCED generations and every
/// current APPLIED claim in one transaction and one shared time budget. The
/// caller retains the locks and must roll back and discard the connection on
/// error or cancellation. No result here may by itself release a local fence.
pub async fn lock_all_applied_with_ledger<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<LockedAllAppliedWithLedger<'a, 'db>, AllAppliedError> {
    use AllAppliedError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let deadline = Instant::now().checked_add(timeout).ok_or(Error::Invalid)?;
    let ledger = recover_published_fence_ledger_in_transaction(
        tx,
        authority,
        plan,
        request_digest,
        verifier,
        governance,
        timeout,
    )
    .await
    .map_err(|_| Error::Unknown)?;
    if ledger.plan_digest() != plan.digest() {
        return Err(Error::Unknown);
    }
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(Error::Unknown)?;
    let applied = lock_all_applied_from_store_inner(
        tx,
        authority,
        plan,
        request_digest,
        verifier,
        governance,
        remaining,
    )
    .await?;
    if Instant::now() >= deadline {
        return Err(Error::Unknown);
    }
    Ok(LockedAllAppliedWithLedger { applied, ledger })
}
impl<'db> LockedAllApplied<'_, 'db> {
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn cluster_revision(&self) -> NonZeroU64 {
        self.membership.cluster_revision()
    }
    pub fn node_count(&self) -> usize {
        self.node_count
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.membership.transaction()
    }
}

fn fixed<const N: usize>(
    row: &sqlx::mysql::MySqlRow,
    column: &str,
) -> Result<[u8; N], AllAppliedError> {
    row.try_get::<Vec<u8>, _>(column)
        .map_err(|_| AllAppliedError::Unknown)?
        .try_into()
        .map_err(|_| AllAppliedError::Unknown)
}

/// Reconstruct both signed acknowledgements for every member from the writer,
/// verify the fixed membership, plan, incarnation, predecessor and APPLIED
/// history while holding the same locks. The caller must roll back and discard
/// the connection on any error or cancellation. The 256-member protocol limit
/// and one shared timeout bound the operation; no remote node is awaited.
#[cfg(any(test, feature = "test-support"))]
pub async fn lock_all_applied_from_store<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<LockedAllApplied<'a, 'db>, AllAppliedError> {
    lock_all_applied_from_store_inner(
        tx,
        authority,
        plan,
        request_digest,
        verifier,
        governance,
        timeout,
    )
    .await
}

async fn lock_all_applied_from_store_inner<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<LockedAllApplied<'a, 'db>, AllAppliedError> {
    use AllAppliedError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || *request_digest == [0; 32]
        || !verifier.matches_membership(plan.membership())
    {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let deadline = started.checked_add(timeout).ok_or(Error::Invalid)?;
    let result = tokio::time::timeout(timeout, async move {
        let mut membership = lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
            .await.map_err(|_| Error::Unknown)?;
        if membership.active_barriers() == 0 { return Err(Error::Unknown); }
        verify_published_plan_under_membership(&mut membership, plan, request_digest, verifier, governance)
            .await.map_err(|_| Error::Unknown)?;
        let published_at: i64 = sqlx::query_scalar("SELECT updated_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE")
            .bind(plan.batch_id().as_bytes().as_slice()).fetch_one(&mut **membership.transaction())
            .await.map_err(|_| Error::Unknown)?;
        if published_at <= 0 { return Err(Error::Unknown); }
        let rows = sqlx::query("SELECT node_id,incarnation_id,node_generation,fenced_evidence,fenced_signature,applied_evidence,applied_signature FROM unified_auth_gf_participant WHERE batch_id=? ORDER BY node_id LIMIT ? FOR UPDATE")
            .bind(plan.batch_id().as_bytes().as_slice()).bind((plan.membership().members().len()+1) as u64)
            .fetch_all(&mut **membership.transaction()).await.map_err(|_| Error::Unknown)?;
        if rows.len() != plan.membership().members().len() || rows.len() != membership.nodes().len() {
            return Err(Error::Unknown);
        }
        let mut pairs = Vec::with_capacity(rows.len());
        for ((row, member), node) in rows.iter().zip(plan.membership().members()).zip(membership.nodes()) {
            if Instant::now() >= deadline { return Err(Error::Unknown); }
            let node_id = fixed::<16>(row, "node_id")?;
            let incarnation = AuthorizationId::from_bytes(fixed::<16>(row, "incarnation_id")?);
            let generation = NonZeroU64::new(row.try_get("node_generation").map_err(|_| Error::Unknown)?)
                .ok_or(Error::Unknown)?;
            if node_id.as_slice() != member.node_id().as_bytes() || node.node_id() != member.node_id()
                || node.state() != FenceNodeState::Ready || node.incarnation_id() != Some(incarnation)
                || node.generation() != generation.get() { return Err(Error::Unknown); }
            let material = FenceAckMaterial {
                cluster_id: plan.membership().cluster_id(), database_fingerprint: *plan.membership().database_fingerprint(),
                membership_generation: plan.membership().generation(), membership_digest: *plan.membership().digest(),
                node_id: member.node_id(), incarnation_id: incarnation, node_generation: generation,
                batch_id: plan.batch_id(), batch_digest: *plan.batch_digest(), plan_digest: *plan.digest(),
                phase: FenceAckPhase::Fenced, evidence_digest: fixed(row, "fenced_evidence")?,
            };
            let fenced = SignedFenceAck { material: material.clone(), signature: fixed(row, "fenced_signature")? };
            let applied = SignedFenceAck { material: FenceAckMaterial { phase: FenceAckPhase::Applied,
                evidence_digest: fixed(row, "applied_evidence")?, ..material }, signature: fixed(row, "applied_signature")? };
            validate_pair(plan, request_digest, &fenced, &applied, verifier, timeout).map_err(|_| Error::Unknown)?;
            pairs.push((fenced, applied));
        }
        let mut latest = published_at;
        for (fenced, applied) in &pairs {
            if Instant::now() >= deadline { return Err(Error::Unknown); }
            let recorded = read_applied_rows_locked(membership.transaction(), plan, fenced, applied, published_at)
                .await.map_err(|_| Error::Unknown)?;
            latest = latest.max(recorded);
        }
        let now = crate::unified_authority::database_time(membership.transaction()).await.map_err(|_| Error::Unknown)?;
        if now < latest { return Err(Error::Unknown); }
        authority.verify_in_tx(membership.transaction()).await.map_err(|_| Error::Unknown)?;
        if Instant::now() >= deadline { return Err(Error::Unknown); }
        Ok(LockedAllApplied { node_count: pairs.len(), plan_digest: *plan.digest(), membership })
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_governance_all_applied_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_all_applied_total", "outcome" => if result.is_ok() { "observed" } else { "unknown" }).increment(1);
    result
}
