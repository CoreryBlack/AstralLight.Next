//! Verify every immutable FENCED generation of a PREPARING participant.
//! The caller must hold the pinned membership/barrier locks first.

use super::GovernanceFenceVerifier;
use astral_types::unified_authorization::{
    AuthorizationId, FenceAckMaterial, FenceAckPhase, FencePlan, SignedFenceAck,
};
use sqlx::{MySql, Row, Transaction};
use std::{num::NonZeroU64, time::Instant};

pub(super) const MAX_HISTORY: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PreparingParticipantHistoryError {
    #[error("PREPARING participant history is invalid or unavailable")]
    Unknown,
}
type Error = PreparingParticipantHistoryError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreparingParticipantState {
    Waiting,
    Fenced {
        incarnation: AuthorizationId,
        generation: NonZeroU64,
    },
}
pub struct PreparingParticipantHistory {
    pub(super) verified: Option<SignedFenceAck>,
    state: PreparingParticipantState,
    row_generation: u64,
    updated_at: i64,
}
impl PreparingParticipantHistory {
    pub fn state(&self) -> PreparingParticipantState {
        self.state
    }
    pub fn row_generation(&self) -> u64 {
        self.row_generation
    }
    pub fn updated_at(&self) -> i64 {
        self.updated_at
    }
}

fn fixed<const N: usize>(value: Vec<u8>) -> Result<[u8; N], Error> {
    let value: [u8; N] = value.try_into().map_err(|_| Error::Unknown)?;
    if value.iter().all(|byte| *byte == 0) {
        return Err(Error::Unknown);
    }
    Ok(value)
}

/// All history is verified and bounded, including signatures and increasing
/// generations. A returned observation is never a readiness or ALLOW proof.
pub async fn verify_preparing_participant_history_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    node_id: AuthorizationId,
    verifier: &GovernanceFenceVerifier,
    deadline: Instant,
) -> Result<PreparingParticipantHistory, Error> {
    if Instant::now() >= deadline
        || !verifier.matches_membership(plan.membership())
        || plan.membership().member(node_id).is_none()
    {
        return Err(Error::Unknown);
    }
    let row = sqlx::query("SELECT CAST(p.participant_state AS CHAR) AS participant_state,p.incarnation_id,p.node_generation,p.fenced_evidence,p.fenced_signature,p.applied_evidence,p.applied_signature,p.row_generation,p.updated_at,b.created_at FROM unified_auth_gf_participant p JOIN unified_auth_gf_barrier b ON b.batch_id=p.batch_id WHERE p.batch_id=? AND p.node_id=? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
    let now = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let history = sqlx::query("SELECT incarnation_id,node_generation,evidence_digest,signature,recorded_at,CAST(ack_phase AS CHAR) AS ack_phase FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? ORDER BY node_generation,ack_phase LIMIT 4097 FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(node_id.as_bytes().as_slice())
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    verify_rows(plan, node_id, verifier, deadline, &row, &history, now)
}

/// Lock the complete participant set before any history, then bound each
/// ordered history range to four nodes. Keep the 4096 limit per node.
pub async fn verify_preparing_histories(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    verifier: &GovernanceFenceVerifier,
    deadline: Instant,
) -> Result<Vec<PreparingParticipantHistory>, Error> {
    if Instant::now() >= deadline || !verifier.matches_membership(plan.membership()) {
        return Err(Error::Unknown);
    }
    let members = plan.membership().members();
    let rows = sqlx::query("SELECT p.node_id,CAST(p.participant_state AS CHAR) AS participant_state,p.incarnation_id,p.node_generation,p.fenced_evidence,p.fenced_signature,p.applied_evidence,p.applied_signature,p.row_generation,p.updated_at,b.created_at FROM unified_auth_gf_participant p JOIN unified_auth_gf_barrier b ON b.batch_id=p.batch_id WHERE p.batch_id=? ORDER BY p.node_id LIMIT ? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind((members.len()+1) as u64)
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if rows.len() != members.len() || rows.is_empty() {
        return Err(Error::Unknown);
    }
    for (row, member) in rows.iter().zip(members) {
        if row
            .try_get::<Vec<u8>, _>("node_id")
            .map_err(|_| Error::Unknown)?
            .as_slice()
            != member.node_id().as_bytes()
        {
            return Err(Error::Unknown);
        }
    }
    let mut results = Vec::with_capacity(rows.len());
    for (batch, group) in rows.chunks(4).zip(members.chunks(4)) {
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        let history=sqlx::query("SELECT node_id,incarnation_id,node_generation,evidence_digest,signature,recorded_at,CAST(ack_phase AS CHAR) AS ack_phase FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id BETWEEN ? AND ? ORDER BY node_id,node_generation,ack_phase LIMIT ? FOR UPDATE")
            .bind(plan.batch_id().as_bytes().as_slice()).bind(group[0].node_id().as_bytes().as_slice())
            .bind(group[group.len()-1].node_id().as_bytes().as_slice()).bind((MAX_HISTORY*group.len()+1) as u64)
            .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
        let now = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut cursor = 0;
        for (row, member) in batch.iter().zip(group) {
            let start = cursor;
            while cursor < history.len()
                && history[cursor]
                    .try_get::<Vec<u8>, _>("node_id")
                    .map_err(|_| Error::Unknown)?
                    .as_slice()
                    == member.node_id().as_bytes()
            {
                cursor += 1;
            }
            results.push(verify_rows(
                plan,
                member.node_id(),
                verifier,
                deadline,
                row,
                &history[start..cursor],
                now,
            )?);
        }
        if cursor != history.len() {
            return Err(Error::Unknown);
        }
    }
    Ok(results)
}

fn verify_rows(
    plan: &FencePlan,
    node_id: AuthorizationId,
    verifier: &GovernanceFenceVerifier,
    deadline: Instant,
    row: &sqlx::mysql::MySqlRow,
    history: &[sqlx::mysql::MySqlRow],
    now: i64,
) -> Result<PreparingParticipantHistory, Error> {
    let state: String = row
        .try_get("participant_state")
        .map_err(|_| Error::Unknown)?;
    let incarnation: Option<Vec<u8>> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
    let generation: Option<u64> = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
    let evidence: Option<Vec<u8>> = row.try_get("fenced_evidence").map_err(|_| Error::Unknown)?;
    let signature: Option<Vec<u8>> = row
        .try_get("fenced_signature")
        .map_err(|_| Error::Unknown)?;
    let applied: Option<Vec<u8>> = row
        .try_get("applied_evidence")
        .map_err(|_| Error::Unknown)?;
    let applied_signature: Option<Vec<u8>> = row
        .try_get("applied_signature")
        .map_err(|_| Error::Unknown)?;
    let row_generation: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
    let updated_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
    let created_at: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
    if created_at <= 0
        || updated_at < created_at
        || now < updated_at
        || row_generation == 0
        || row_generation == u64::MAX
        || applied.is_some()
        || applied_signature.is_some()
    {
        return Err(Error::Unknown);
    }
    if history.len() > MAX_HISTORY {
        return Err(Error::Unknown);
    }
    if state == "WAITING" {
        if incarnation.is_some()
            || generation.is_some()
            || evidence.is_some()
            || signature.is_some()
            || row_generation != 1
            || updated_at != created_at
            || !history.is_empty()
        {
            return Err(Error::Unknown);
        }
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        return Ok(PreparingParticipantHistory {
            verified: None,
            state: PreparingParticipantState::Waiting,
            row_generation,
            updated_at,
        });
    }
    if state != "FENCED" || history.is_empty() || row_generation != history.len() as u64 + 1 {
        return Err(Error::Unknown);
    }
    let expected_inc = fixed::<16>(incarnation.ok_or(Error::Unknown)?)?;
    let expected_generation = generation.ok_or(Error::Unknown)?;
    let expected_evidence = fixed::<32>(evidence.ok_or(Error::Unknown)?)?;
    let expected_signature = fixed::<64>(signature.ok_or(Error::Unknown)?)?;
    let mut verified = None;
    let mut previous_generation = 0u64;
    let mut previous_incarnation = None;
    let mut previous_time = created_at;
    for (index, row) in history.iter().enumerate() {
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        let inc = fixed::<16>(row.try_get("incarnation_id").map_err(|_| Error::Unknown)?)?;
        let generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
        let generation = NonZeroU64::new(generation)
            .filter(|value| value.get() < u64::MAX)
            .ok_or(Error::Unknown)?;
        let evidence = fixed::<32>(row.try_get("evidence_digest").map_err(|_| Error::Unknown)?)?;
        let signature = fixed::<64>(row.try_get("signature").map_err(|_| Error::Unknown)?)?;
        let recorded: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
        let phase: String = row.try_get("ack_phase").map_err(|_| Error::Unknown)?;
        if phase != "FENCED"
            || generation.get() <= previous_generation
            || previous_incarnation == Some(inc)
            || recorded < previous_time
            || recorded > updated_at
        {
            return Err(Error::Unknown);
        }
        let signed = SignedFenceAck {
            material: FenceAckMaterial {
                cluster_id: plan.membership().cluster_id(),
                database_fingerprint: *plan.membership().database_fingerprint(),
                membership_generation: plan.membership().generation(),
                membership_digest: *plan.membership().digest(),
                node_id,
                incarnation_id: AuthorizationId::from_bytes(inc),
                node_generation: generation,
                batch_id: plan.batch_id(),
                batch_digest: *plan.batch_digest(),
                plan_digest: *plan.digest(),
                phase: FenceAckPhase::Fenced,
                evidence_digest: evidence,
            },
            signature,
        };
        verifier.verify(plan, &signed).map_err(|_| Error::Unknown)?;
        if index + 1 == history.len()
            && (inc != expected_inc
                || generation.get() != expected_generation
                || evidence != expected_evidence
                || signature != expected_signature
                || recorded != updated_at)
        {
            return Err(Error::Unknown);
        }
        verified = Some(signed);
        previous_generation = generation.get();
        previous_incarnation = Some(inc);
        previous_time = recorded;
    }
    if Instant::now() >= deadline {
        return Err(Error::Unknown);
    }
    Ok(PreparingParticipantHistory {
        verified,
        state: PreparingParticipantState::Fenced {
            incarnation: AuthorizationId::from_bytes(expected_inc),
            generation: NonZeroU64::new(expected_generation).ok_or(Error::Unknown)?,
        },
        row_generation,
        updated_at,
    })
}
