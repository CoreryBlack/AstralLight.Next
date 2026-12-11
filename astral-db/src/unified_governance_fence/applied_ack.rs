//! Persist and independently reconcile an exact signed APPLIED observation.
//!
//! This store authenticates the node's claim and its predecessor; it cannot
//! itself prove that policy state was applied or that local contents equal the
//! writer. No caller may use the resulting receipt to release a fence until a
//! trusted application owner supplies that independent proof.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, FenceAckPhase, FencePlan, SignedFenceAck,
};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::{
    fenced_ack::verify_published_plan_under_membership, lock_fence_membership_in_transaction,
    FenceNodeState, GovernanceFenceVerifier, LockedFenceMembership,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AppliedAckError {
    #[error("applied acknowledgement or predecessor conflicts")]
    Conflict,
    #[error("applied acknowledgement outcome is unknown; reconcile before retry")]
    Unknown,
}

/// Staged within a caller-owned transaction; not a durable receipt.
pub struct UncommittedAppliedAck {
    batch_id: AuthorizationId,
    node_id: AuthorizationId,
    evidence_digest: [u8; 32],
}
impl UncommittedAppliedAck {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
}

/// Exact historical database rows, not proof that the node may serve.
pub struct AppliedAckReceipt {
    batch_id: AuthorizationId,
    node_id: AuthorizationId,
    incarnation_id: AuthorizationId,
    node_generation: NonZeroU64,
    evidence_digest: [u8; 32],
    recorded_at: i64,
}
impl AppliedAckReceipt {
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

pub(super) fn validate_pair(
    plan: &FencePlan,
    request_digest: &[u8; 32],
    fenced: &SignedFenceAck,
    applied: &SignedFenceAck,
    verifier: &GovernanceFenceVerifier,
    timeout: Duration,
) -> Result<(), AppliedAckError> {
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || *request_digest == [0; 32]
        || fenced.material.phase != FenceAckPhase::Fenced
        || applied.material.phase != FenceAckPhase::Applied
        || fenced.material.node_id != applied.material.node_id
        || fenced.material.incarnation_id != applied.material.incarnation_id
        || fenced.material.node_generation != applied.material.node_generation
    {
        return Err(AppliedAckError::Conflict);
    }
    verifier
        .verify(plan, fenced)
        .map_err(|_| AppliedAckError::Conflict)?;
    verifier
        .verify(plan, applied)
        .map_err(|_| AppliedAckError::Conflict)?;
    Ok(())
}

pub(super) async fn verify_locked(
    membership: &mut LockedFenceMembership<'_, '_>,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    fenced: &SignedFenceAck,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
) -> Result<i64, AppliedAckError> {
    if membership.active_barriers() == 0 {
        return Err(AppliedAckError::Unknown);
    }
    let node = membership
        .nodes()
        .iter()
        .find(|node| node.node_id() == fenced.material.node_id)
        .ok_or(AppliedAckError::Conflict)?;
    if node.state() != FenceNodeState::Ready
        || node.incarnation_id() != Some(fenced.material.incarnation_id)
        || node.generation() != fenced.material.node_generation.get()
    {
        return Err(AppliedAckError::Conflict);
    }
    verify_published_plan_under_membership(membership, plan, request_digest, verifier, governance)
        .await
        .map_err(|_| AppliedAckError::Unknown)?;
    let published_at: i64 = sqlx::query_scalar(
        "SELECT updated_at FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE",
    )
    .bind(plan.batch_id().as_bytes().as_slice())
    .fetch_one(&mut **membership.transaction())
    .await
    .map_err(|_| AppliedAckError::Unknown)?;
    if published_at <= 0 {
        return Err(AppliedAckError::Unknown);
    }
    Ok(published_at)
}

pub(super) struct Predecessor {
    row_generation: u64,
    recorded_at: i64,
    updated_at: i64,
}
pub(super) async fn check_predecessor(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    fenced: &SignedFenceAck,
    applied: Option<&SignedFenceAck>,
) -> Result<Predecessor, AppliedAckError> {
    use AppliedAckError as Error;
    let row = sqlx::query("SELECT CAST(p.participant_state AS CHAR) AS participant_state,p.incarnation_id,p.node_generation,p.fenced_evidence,p.fenced_signature,p.applied_evidence,p.applied_signature,p.row_generation,p.updated_at,h.incarnation_id AS h_incarnation,h.evidence_digest AS h_evidence,h.signature AS h_signature,h.recorded_at AS h_recorded_at FROM unified_auth_gf_participant p JOIN unified_auth_gf_ack_history h ON h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.node_generation=p.node_generation AND h.ack_phase='FENCED' WHERE p.batch_id=? AND p.node_id=? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(fenced.material.node_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let state: String = row
        .try_get("participant_state")
        .map_err(|_| Error::Unknown)?;
    let incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
    let generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
    let evidence: Vec<u8> = row.try_get("fenced_evidence").map_err(|_| Error::Unknown)?;
    let signature: Vec<u8> = row
        .try_get("fenced_signature")
        .map_err(|_| Error::Unknown)?;
    let h_incarnation: Vec<u8> = row.try_get("h_incarnation").map_err(|_| Error::Unknown)?;
    let h_evidence: Vec<u8> = row.try_get("h_evidence").map_err(|_| Error::Unknown)?;
    let h_signature: Vec<u8> = row.try_get("h_signature").map_err(|_| Error::Unknown)?;
    let recorded_at: i64 = row.try_get("h_recorded_at").map_err(|_| Error::Unknown)?;
    let updated_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
    let row_generation: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
    let applied_evidence: Option<Vec<u8>> = row
        .try_get("applied_evidence")
        .map_err(|_| Error::Unknown)?;
    let applied_signature: Option<Vec<u8>> = row
        .try_get("applied_signature")
        .map_err(|_| Error::Unknown)?;
    if incarnation.as_slice() != fenced.material.incarnation_id.as_bytes()
        || h_incarnation != incarnation
        || generation != fenced.material.node_generation.get()
        || evidence.as_slice() != fenced.material.evidence_digest.as_slice()
        || h_evidence != evidence
        || signature.as_slice() != fenced.signature.as_slice()
        || h_signature != signature
        || recorded_at <= 0
        || updated_at < recorded_at
        || !(2..u64::MAX - 1).contains(&row_generation)
    {
        return Err(Error::Unknown);
    }
    match applied {
        None if state == "FENCED"
            && applied_evidence.is_none()
            && applied_signature.is_none()
            && updated_at == recorded_at => {}
        Some(value)
            if state == "APPLIED"
                && row_generation >= 3
                && applied_evidence.as_deref()
                    == Some(value.material.evidence_digest.as_slice())
                && applied_signature.as_deref() == Some(value.signature.as_slice()) => {}
        _ => return Err(Error::Unknown),
    }
    Ok(Predecessor {
        row_generation,
        recorded_at,
        updated_at,
    })
}

/// Validate both the participant and its exact historical APPLIED row while
/// the caller retains membership and publication locks.
pub(super) async fn read_applied_rows_locked(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    fenced: &SignedFenceAck,
    applied: &SignedFenceAck,
    published_at: i64,
) -> Result<i64, AppliedAckError> {
    use AppliedAckError as Error;
    let predecessor = check_predecessor(tx, plan, fenced, Some(applied)).await?;
    let row = sqlx::query("SELECT incarnation_id,evidence_digest,signature,recorded_at FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND node_generation=? AND ack_phase='APPLIED' FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(applied.material.node_id.as_bytes().as_slice())
        .bind(applied.material.node_generation.get()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
    let evidence: Vec<u8> = row.try_get("evidence_digest").map_err(|_| Error::Unknown)?;
    let signature: Vec<u8> = row.try_get("signature").map_err(|_| Error::Unknown)?;
    let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
    if incarnation.as_slice() != applied.material.incarnation_id.as_bytes()
        || evidence.as_slice() != applied.material.evidence_digest.as_slice()
        || signature.as_slice() != applied.signature.as_slice()
        || recorded_at < predecessor.recorded_at
        || recorded_at < published_at
        || predecessor.updated_at != recorded_at
    {
        return Err(Error::Unknown);
    }
    Ok(recorded_at)
}

/// Two unverified signed observations; the store still verifies their binding.
#[derive(Clone, Copy)]
pub struct SignedFenceAckPair<'a> {
    fenced: &'a SignedFenceAck,
    applied: &'a SignedFenceAck,
}
impl<'a> SignedFenceAckPair<'a> {
    pub fn new(fenced: &'a SignedFenceAck, applied: &'a SignedFenceAck) -> Self {
        Self { fenced, applied }
    }
}

/// Stage only once in a transaction controlled by the caller. The caller must
/// prove actual application independently, commit once, and reconcile unknown
/// results using the exact signed pair, never by repeating the write.
pub async fn stage_applied_ack_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    pair: SignedFenceAckPair<'_>,
    checks: super::GovernanceFenceVerifiers<'_>,
    timeout: Duration,
) -> Result<UncommittedAppliedAck, AppliedAckError> {
    let SignedFenceAckPair { fenced, applied } = pair;
    let super::GovernanceFenceVerifiers {
        fence: verifier,
        governance,
    } = checks;
    validate_pair(plan, request_digest, fenced, applied, verifier, timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut membership = lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
            .await.map_err(|_| AppliedAckError::Unknown)?;
        let published_at = verify_locked(&mut membership, plan, request_digest, fenced, verifier, governance).await?;
        let tx = membership.transaction();
        let predecessor = check_predecessor(tx, plan, fenced, None).await?;
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| AppliedAckError::Unknown)?;
        if now < predecessor.recorded_at || now < published_at { return Err(AppliedAckError::Unknown); }
        sqlx::query("INSERT INTO unified_auth_gf_ack_history (batch_id,node_id,incarnation_id,node_generation,ack_phase,evidence_digest,signature,recorded_at) VALUES (?,?,?,?,'APPLIED',?,?,?)")
            .bind(plan.batch_id().as_bytes().as_slice()).bind(applied.material.node_id.as_bytes().as_slice())
            .bind(applied.material.incarnation_id.as_bytes().as_slice()).bind(applied.material.node_generation.get())
            .bind(applied.material.evidence_digest.as_slice()).bind(applied.signature.as_slice()).bind(now)
            .execute(&mut **tx).await.map_err(|_| AppliedAckError::Unknown)?;
        let updated = sqlx::query("UPDATE unified_auth_gf_participant SET participant_state='APPLIED',applied_evidence=?,applied_signature=?,row_generation=row_generation+1,updated_at=? WHERE batch_id=? AND node_id=? AND participant_state='FENCED' AND row_generation=?")
            .bind(applied.material.evidence_digest.as_slice()).bind(applied.signature.as_slice()).bind(now)
            .bind(plan.batch_id().as_bytes().as_slice()).bind(applied.material.node_id.as_bytes().as_slice())
            .bind(predecessor.row_generation).execute(&mut **tx).await.map_err(|_| AppliedAckError::Unknown)?;
        if updated.rows_affected() != 1 { return Err(AppliedAckError::Unknown); }
        authority.verify_in_tx(tx).await.map_err(|_| AppliedAckError::Unknown)?;
        Ok(UncommittedAppliedAck { batch_id: plan.batch_id(), node_id: applied.material.node_id, evidence_digest: applied.material.evidence_digest })
    }).await.unwrap_or(Err(AppliedAckError::Unknown));
    metrics::histogram!("astral_unified_governance_applied_ack_stage_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_applied_ack_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
    result
}

/// Read the exact original signed APPLIED row from a separate writer connection.
/// The caller must retain the signed pair and treat absent or advanced state as
/// UNKNOWN; this function performs no write and does not establish readiness.
pub async fn reconcile_applied_ack(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    pair: SignedFenceAckPair<'_>,
    checks: super::GovernanceFenceVerifiers<'_>,
    timeout: Duration,
) -> Result<AppliedAckReceipt, AppliedAckError> {
    let SignedFenceAckPair { fenced, applied } = pair;
    let super::GovernanceFenceVerifiers {
        fence: verifier,
        governance,
    } = checks;
    validate_pair(plan, request_digest, fenced, applied, verifier, timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| AppliedAckError::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| AppliedAckError::Unknown)?;
        let result = async {
            let mut membership = lock_fence_membership_in_transaction(
                &mut tx,
                authority,
                plan.membership(),
                timeout,
            )
            .await
            .map_err(|_| AppliedAckError::Unknown)?;
            let published_at = verify_locked(
                &mut membership,
                plan,
                request_digest,
                fenced,
                verifier,
                governance,
            )
            .await?;
            let tx = membership.transaction();
            let recorded_at =
                read_applied_rows_locked(tx, plan, fenced, applied, published_at).await?;
            let now = crate::unified_authority::database_time(tx)
                .await
                .map_err(|_| AppliedAckError::Unknown)?;
            if now < recorded_at {
                return Err(AppliedAckError::Unknown);
            }
            authority
                .verify_in_tx(tx)
                .await
                .map_err(|_| AppliedAckError::Unknown)?;
            Ok(AppliedAckReceipt {
                batch_id: plan.batch_id(),
                node_id: applied.material.node_id,
                incarnation_id: applied.material.incarnation_id,
                node_generation: applied.material.node_generation,
                evidence_digest: applied.material.evidence_digest,
                recorded_at,
            })
        }
        .await;
        tx.rollback().await.map_err(|_| AppliedAckError::Unknown)?;
        result
    })
    .await
    .unwrap_or(Err(AppliedAckError::Unknown));
    metrics::histogram!("astral_unified_governance_applied_ack_reconcile_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_applied_ack_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
    result
}
