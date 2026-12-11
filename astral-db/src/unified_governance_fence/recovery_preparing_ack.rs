//! Rebind PREPARING participants to a recovering incarnation, preserving
//! earlier FENCED history. This cannot make a member READY or admit service.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::{
    AuthorizationId, FencePlan, FenceRecoveryPhase, SignedFenceAck, SignedFenceRecovery,
    SignedFenceRecoverySet,
};
use sqlx::{MySql, Row, Transaction};

use super::{
    preparing_history::MAX_HISTORY, read_recovery_set_in_transaction,
    verify_preparing_participant_history_in_transaction, ActiveFencePhase, GovernanceFenceVerifier,
    LockedActiveFenceSnapshot, PreparingParticipantState,
};
use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RecoveredPreparingAcksError {
    #[error("recovered acknowledgement conflicts with the locked plan or prior history")]
    Conflict,
    #[error("recovered acknowledgement outcome remains unknown")]
    Unknown,
}
type Error = RecoveredPreparingAcksError;

/// Historical writer observation only; this is neither READY nor ALLOW.
pub struct RecoveredPreparingAcksReceipt {
    operation_id: AuthorizationId,
    node_id: AuthorizationId,
    count: usize,
}
impl RecoveredPreparingAcksReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn count(&self) -> usize {
        self.count
    }
}

fn preparing(
    snapshot: &LockedActiveFenceSnapshot<'_, '_>,
    claims: &[SignedFenceRecovery],
    acks: &[SignedFenceAck],
    verifier: &GovernanceFenceVerifier,
    deadline: Instant,
) -> Result<Vec<(FencePlan, SignedFenceAck)>, Error> {
    if claims.len() != snapshot.plans().len() || acks.is_empty() {
        return Err(Error::Conflict);
    }
    let mut selected = Vec::with_capacity(acks.len());
    let mut remaining = acks.iter();
    for (item, claim) in snapshot.plans().iter().zip(claims) {
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        if item.phase() != ActiveFencePhase::Preparing {
            continue;
        }
        if claim.material.phase != FenceRecoveryPhase::Preparing {
            return Err(Error::Conflict);
        }
        let digest = claim.material.next_live_digest.ok_or(Error::Conflict)?;
        let ack = remaining.next().ok_or(Error::Conflict)?;
        let mut expected = claim.material.fence.clone();
        expected.evidence_digest = digest;
        if ack.material != expected {
            return Err(Error::Conflict);
        }
        verifier
            .verify(item.plan(), ack)
            .map_err(|_| Error::Conflict)?;
        selected.push((item.plan().clone(), ack.clone()));
    }
    if remaining.next().is_some() || selected.is_empty() {
        return Err(Error::Conflict);
    }
    Ok(selected)
}

async fn stage_one(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    ack: &SignedFenceAck,
    verifier: &GovernanceFenceVerifier,
    now: i64,
    deadline: Instant,
) -> Result<(), Error> {
    let previous = verify_preparing_participant_history_in_transaction(
        tx,
        plan,
        ack.material.node_id,
        verifier,
        deadline,
    )
    .await
    .map_err(|_| Error::Unknown)?;
    let version = previous.row_generation();
    if version > MAX_HISTORY as u64 || now < previous.updated_at() {
        return Err(Error::Conflict);
    }
    let state = match previous.state() {
        PreparingParticipantState::Waiting => "WAITING",
        PreparingParticipantState::Fenced {
            incarnation,
            generation,
        } if incarnation != ack.material.incarnation_id
            && generation < ack.material.node_generation =>
        {
            "FENCED"
        }
        _ => return Err(Error::Conflict),
    };
    sqlx::query("INSERT INTO unified_auth_gf_ack_history (batch_id,node_id,incarnation_id,node_generation,ack_phase,evidence_digest,signature,recorded_at) VALUES (?,?,?,?,'FENCED',?,?,?)")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(ack.material.node_id.as_bytes().as_slice())
        .bind(ack.material.incarnation_id.as_bytes().as_slice()).bind(ack.material.node_generation.get())
        .bind(ack.material.evidence_digest.as_slice()).bind(ack.signature.as_slice()).bind(now)
        .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    let changed = sqlx::query("UPDATE unified_auth_gf_participant SET participant_state='FENCED',incarnation_id=?,node_generation=?,fenced_evidence=?,fenced_signature=?,row_generation=row_generation+1,updated_at=? WHERE batch_id=? AND node_id=? AND participant_state=? AND row_generation=?")
        .bind(ack.material.incarnation_id.as_bytes().as_slice()).bind(ack.material.node_generation.get())
        .bind(ack.material.evidence_digest.as_slice()).bind(ack.signature.as_slice()).bind(now)
        .bind(plan.batch_id().as_bytes().as_slice()).bind(ack.material.node_id.as_bytes().as_slice())
        .bind(state).bind(version).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if changed.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Stage every PREPARING acknowledgement in one transaction after verifying
/// the durable recovery set. Caller must retain local isolation and rollback
/// on any failure; no broker ACK or READY transition occurs here.
pub async fn stage_recovered_preparing_acks_in_transaction(
    snapshot: &mut LockedActiveFenceSnapshot<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    set: &SignedFenceRecoverySet,
    claims: &[SignedFenceRecovery],
    acks: &[SignedFenceAck],
    verifier: &GovernanceFenceVerifier,
    timeout: Duration,
) -> Result<(), Error> {
    let started = Instant::now();
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Conflict);
    }
    let deadline = started.checked_add(timeout).ok_or(Error::Conflict)?;
    let result = tokio::time::timeout(timeout, async {
        let receipt =
            read_recovery_set_in_transaction(snapshot, authority, set, claims, verifier, timeout)
                .await
                .map_err(|_| Error::Unknown)?;
        let selected = preparing(snapshot, claims, acks, verifier, deadline)?;
        let tx = snapshot.transaction();
        let now = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        if now < receipt.recorded_at() {
            return Err(Error::Unknown);
        }
        for (plan, ack) in &selected {
            stage_one(tx, plan, ack, verifier, now, deadline).await?;
        }
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(())
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_recovered_preparing_acks_stage_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_recovered_preparing_acks_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
    result
}

/// Verify all exact participant and immutable history rows under an unchanged
/// recovery snapshot. This is a historical receipt, not current node liveness.
pub async fn read_recovered_preparing_acks_in_transaction(
    snapshot: &mut LockedActiveFenceSnapshot<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    set: &SignedFenceRecoverySet,
    claims: &[SignedFenceRecovery],
    acks: &[SignedFenceAck],
    verifier: &GovernanceFenceVerifier,
    timeout: Duration,
) -> Result<RecoveredPreparingAcksReceipt, Error> {
    let started = Instant::now();
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Conflict);
    }
    let deadline = started.checked_add(timeout).ok_or(Error::Conflict)?;
    let result = tokio::time::timeout(timeout, async {
        let receipt = read_recovery_set_in_transaction(snapshot, authority, set, claims, verifier, timeout)
            .await.map_err(|_| Error::Unknown)?;
        let selected = preparing(snapshot, claims, acks, verifier, deadline)?;
        let tx = snapshot.transaction();
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        for (plan, ack) in &selected {
            let verified = verify_preparing_participant_history_in_transaction(tx, plan, ack.material.node_id, verifier, deadline)
                .await.map_err(|_| Error::Unknown)?;
            if verified.state() != (PreparingParticipantState::Fenced {
                incarnation: ack.material.incarnation_id, generation: ack.material.node_generation,
            }) { return Err(Error::Unknown); }
            let row = sqlx::query("SELECT CAST(p.participant_state AS CHAR) AS participant_state,p.incarnation_id,p.node_generation,p.fenced_evidence,p.fenced_signature,p.applied_evidence,p.applied_signature,p.row_generation,p.updated_at,h.incarnation_id AS h_incarnation,h.evidence_digest AS h_evidence,h.signature AS h_signature,h.recorded_at FROM unified_auth_gf_participant p JOIN unified_auth_gf_ack_history h ON h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.node_generation=p.node_generation AND h.ack_phase='FENCED' WHERE p.batch_id=? AND p.node_id=? FOR UPDATE")
                .bind(plan.batch_id().as_bytes().as_slice()).bind(ack.material.node_id.as_bytes().as_slice())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
            let state: String = row.try_get("participant_state").map_err(|_| Error::Unknown)?;
            let inc: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
            let generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
            let evidence: Vec<u8> = row.try_get("fenced_evidence").map_err(|_| Error::Unknown)?;
            let signature: Vec<u8> = row.try_get("fenced_signature").map_err(|_| Error::Unknown)?;
            let applied: Option<Vec<u8>> = row.try_get("applied_evidence").map_err(|_| Error::Unknown)?;
            let applied_signature: Option<Vec<u8>> = row.try_get("applied_signature").map_err(|_| Error::Unknown)?;
            let row_version: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
            let updated: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
            let h_inc: Vec<u8> = row.try_get("h_incarnation").map_err(|_| Error::Unknown)?;
            let h_evidence: Vec<u8> = row.try_get("h_evidence").map_err(|_| Error::Unknown)?;
            let h_signature: Vec<u8> = row.try_get("h_signature").map_err(|_| Error::Unknown)?;
            let recorded: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
            if state != "FENCED" || inc.as_slice() != ack.material.incarnation_id.as_bytes()
                || generation != ack.material.node_generation.get() || evidence.as_slice() != ack.material.evidence_digest.as_slice()
                || signature.as_slice() != ack.signature.as_slice() || h_inc != inc || h_evidence != evidence || h_signature != signature
                || applied.is_some() || applied_signature.is_some() || row_version < 2 || row_version == u64::MAX
                || recorded < receipt.recorded_at() || recorded != updated || now < recorded
            { return Err(Error::Unknown); }
        }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(RecoveredPreparingAcksReceipt { operation_id: set.material.operation_id, node_id: set.material.node_id, count: selected.len() })
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_recovered_preparing_acks_read_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_recovered_preparing_acks_read_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
    result
}
