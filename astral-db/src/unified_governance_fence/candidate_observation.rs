//! Durable record of a node's signed candidate-content observation.
//!
//! This is not APPLIED, source authority, current content, or a release proof.
//! The node owner must independently maintain the local fence and comparison.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::{
    AuthorizationId, FencePlan, SignedCandidateContent, SignedFenceAck,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::{
    applied_ack::{check_predecessor, verify_locked},
    lock_fence_membership_in_transaction, GovernanceFenceVerifier, GovernanceFenceVerifiers,
    LockedFenceMembership,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};

const MAX_CANDIDATES: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CandidateObservationError {
    #[error("candidate observation or stable identity conflicts")]
    Conflict,
    #[error("candidate observation outcome is unknown; reconcile before retry")]
    Unknown,
}

/// Uncommitted identification only; it cannot authorize a broker ACK.
pub struct UncommittedCandidateObservation {
    batch_id: AuthorizationId,
    node_id: AuthorizationId,
    commitment: [u8; 32],
}
impl UncommittedCandidateObservation {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }
}

/// Exact historical signed row from the selected writer. It cannot establish
/// that the candidate remains current or that the node may serve.
pub struct CandidateObservationReceipt {
    batch_id: AuthorizationId,
    node_id: AuthorizationId,
    commitment: [u8; 32],
    recorded_at: i64,
}
impl CandidateObservationReceipt {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

fn validate(
    plan: &FencePlan,
    fenced: &SignedFenceAck,
    candidate: &SignedCandidateContent,
    verifier: &GovernanceFenceVerifier,
    timeout: Duration,
) -> Result<(), CandidateObservationError> {
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || candidate.material.fenced != fenced.material
    {
        return Err(CandidateObservationError::Conflict);
    }
    verifier
        .verify(plan, fenced)
        .map_err(|_| CandidateObservationError::Conflict)?;
    verifier
        .verify_candidate_content(plan, candidate)
        .map_err(|_| CandidateObservationError::Conflict)?;
    Ok(())
}

async fn check_locked(
    membership: &mut LockedFenceMembership<'_, '_>,
    plan: &FencePlan,
    fenced: &SignedFenceAck,
    candidate: &SignedCandidateContent,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
) -> Result<i64, CandidateObservationError> {
    use CandidateObservationError as Error;
    let published_at = verify_locked(
        membership,
        plan,
        &candidate.material.request_digest,
        fenced,
        verifier,
        governance,
    )
    .await
    .map_err(|_| Error::Unknown)?;
    let tx = membership.transaction();
    check_predecessor(tx, plan, fenced, None)
        .await
        .map_err(|_| Error::Unknown)?;
    let row = sqlx::query("SELECT message_id,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256,CAST(notice_kind AS CHAR) AS notice_kind FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=3 FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).fetch_optional(&mut **tx).await
        .map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let message: Vec<u8> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
    let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    let kind: String = row.try_get("notice_kind").map_err(|_| Error::Unknown)?;
    let actual: [u8; 32] = Sha256::digest(&wire).into();
    if wire.is_empty()
        || wire.len() > 8192
        || kind != "PUBLISHED"
        || message.as_slice() != candidate.material.notice_id.as_bytes()
        || digest.as_slice() != candidate.material.notice_digest.as_slice()
        || actual != candidate.material.notice_digest
    {
        return Err(Error::Unknown);
    }
    Ok(published_at)
}

/// Stage exactly one candidate observation. On any error or cancellation the
/// caller must roll back and dispose of the connection. An unknown COMMIT must
/// be reconciled with the same signed material before any new attempt.
pub async fn stage_candidate_observation_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    fenced: &SignedFenceAck,
    candidate: &SignedCandidateContent,
    checks: GovernanceFenceVerifiers<'_>,
    timeout: Duration,
) -> Result<UncommittedCandidateObservation, CandidateObservationError> {
    use CandidateObservationError as Error;
    let GovernanceFenceVerifiers {
        fence: verifier,
        governance,
    } = checks;
    validate(plan, fenced, candidate, verifier, timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut membership = lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
            .await.map_err(|_| Error::Unknown)?;
        let published_at = check_locked(&mut membership, plan, fenced, candidate, verifier, governance).await?;
        let tx = membership.transaction();
        let rows = sqlx::query("SELECT content_commitment FROM unified_auth_gf_candidate WHERE batch_id=? AND node_id=? AND node_generation=? LIMIT 9 FOR UPDATE")
            .bind(plan.batch_id().as_bytes().as_slice()).bind(fenced.material.node_id.as_bytes().as_slice())
            .bind(fenced.material.node_generation.get()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if rows.len() >= MAX_CANDIDATES { return Err(Error::Conflict); }
        for row in rows {
            let existing: Vec<u8> = row.try_get("content_commitment").map_err(|_| Error::Unknown)?;
            if existing.as_slice() == candidate.material.content_commitment.as_slice() { return Err(Error::Conflict); }
        }
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        if now < published_at { return Err(Error::Unknown); }
        sqlx::query("INSERT INTO unified_auth_gf_candidate (batch_id,node_id,node_generation,incarnation_id,notice_id,notice_digest,content_commitment,signature,recorded_at) VALUES (?,?,?,?,?,?,?,?,?)")
            .bind(plan.batch_id().as_bytes().as_slice()).bind(fenced.material.node_id.as_bytes().as_slice())
            .bind(fenced.material.node_generation.get()).bind(fenced.material.incarnation_id.as_bytes().as_slice())
            .bind(candidate.material.notice_id.as_bytes().as_slice()).bind(candidate.material.notice_digest.as_slice())
            .bind(candidate.material.content_commitment.as_slice()).bind(candidate.signature.as_slice()).bind(now)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(UncommittedCandidateObservation { batch_id: plan.batch_id(), node_id: fenced.material.node_id,
            commitment: candidate.material.content_commitment })
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_candidate_observation_stage_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_candidate_observation_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
    result
}

/// Independently reread the exact signed candidate observation after COMMIT.
/// A missing or changed row is UNKNOWN; this method never writes or retries.
pub async fn reconcile_candidate_observation(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    fenced: &SignedFenceAck,
    candidate: &SignedCandidateContent,
    checks: GovernanceFenceVerifiers<'_>,
    timeout: Duration,
) -> Result<CandidateObservationReceipt, CandidateObservationError> {
    use CandidateObservationError as Error;
    let GovernanceFenceVerifiers {
        fence: verifier,
        governance,
    } = checks;
    validate(plan, fenced, candidate, verifier, timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let observed = async {
            let mut membership = lock_fence_membership_in_transaction(&mut tx, authority, plan.membership(), timeout)
                .await.map_err(|_| Error::Unknown)?;
            let published_at = check_locked(&mut membership, plan, fenced, candidate, verifier, governance).await?;
            let tx = membership.transaction();
            let row = sqlx::query("SELECT incarnation_id,notice_id,notice_digest,content_commitment,signature,recorded_at FROM unified_auth_gf_candidate WHERE batch_id=? AND node_id=? AND node_generation=? AND content_commitment=? FOR UPDATE")
                .bind(plan.batch_id().as_bytes().as_slice()).bind(fenced.material.node_id.as_bytes().as_slice())
                .bind(fenced.material.node_generation.get()).bind(candidate.material.content_commitment.as_slice())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
            let incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
            let notice: Vec<u8> = row.try_get("notice_id").map_err(|_| Error::Unknown)?;
            let digest: Vec<u8> = row.try_get("notice_digest").map_err(|_| Error::Unknown)?;
            let commitment: Vec<u8> = row.try_get("content_commitment").map_err(|_| Error::Unknown)?;
            let signature: Vec<u8> = row.try_get("signature").map_err(|_| Error::Unknown)?;
            let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
            if incarnation.as_slice() != fenced.material.incarnation_id.as_bytes()
                || notice.as_slice() != candidate.material.notice_id.as_bytes()
                || digest.as_slice() != candidate.material.notice_digest.as_slice()
                || commitment.as_slice() != candidate.material.content_commitment.as_slice()
                || signature.as_slice() != candidate.signature.as_slice() || recorded_at < published_at
            { return Err(Error::Unknown); }
            let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            if now < recorded_at { return Err(Error::Unknown); }
            Ok(CandidateObservationReceipt { batch_id: plan.batch_id(), node_id: fenced.material.node_id,
                commitment: candidate.material.content_commitment, recorded_at })
        }.await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        observed
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_candidate_observation_reconcile_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_candidate_observation_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
    result
}
