//! Persist a complete signed recovery observation without changing old ACKs.
//! Neither a staged set nor a durable receipt grants admission or APPLIED.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::{
    fence_recovery_claims_digest, AuthorizationId, FenceRecoveryPhase, SignedFenceRecovery,
    SignedFenceRecoverySet,
};
use sqlx::Row;

use super::{ActiveFencePhase, FenceNodeState, GovernanceFenceVerifier, LockedActiveFenceSnapshot};
use crate::UnifiedDatabaseAuthority;

const MAX_SETS_PER_GENERATION: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RecoveryFenceSetError {
    #[error("recovery set does not match the complete locked boundary")]
    Conflict,
    #[error("recovery set outcome is unknown")]
    Unknown,
}

pub struct RecoveryFenceSetReceipt {
    operation_id: AuthorizationId,
    claims_digest: [u8; 32],
    recorded_at: i64,
}
impl RecoveryFenceSetReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn claims_digest(&self) -> &[u8; 32] {
        &self.claims_digest
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

fn phase(value: FenceRecoveryPhase) -> &'static str {
    match value {
        FenceRecoveryPhase::Preparing => "PREPARING",
        FenceRecoveryPhase::Committed => "COMMITTED",
        FenceRecoveryPhase::Published => "PUBLISHED",
    }
}

fn validate(
    snapshot: &LockedActiveFenceSnapshot<'_, '_>,
    set: &SignedFenceRecoverySet,
    claims: &[SignedFenceRecovery],
    verifier: &GovernanceFenceVerifier,
    timeout: Duration,
) -> Result<(), RecoveryFenceSetError> {
    use RecoveryFenceSetError as Error;
    let material = &set.material;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || !verifier.matches_membership(snapshot.membership())
        || snapshot.revision() != material.cluster_revision
        || claims.len() != snapshot.plans().len()
        || claims.len() != material.claim_count as usize
    {
        return Err(Error::Conflict);
    }
    verifier
        .verify_recovery_set(set)
        .map_err(|_| Error::Conflict)?;
    let node = snapshot
        .nodes()
        .iter()
        .find(|node| node.node_id() == material.node_id)
        .ok_or(Error::Conflict)?;
    if node.state() != FenceNodeState::Recovering
        || node.incarnation_id() != Some(material.incarnation_id)
        || node.generation() != material.node_generation.get()
    {
        return Err(Error::Conflict);
    }
    let mut pairs = Vec::with_capacity(claims.len());
    for (candidate, claim) in snapshot.plans().iter().zip(claims) {
        let f = &claim.material.fence;
        let expected_phase = match candidate.phase() {
            ActiveFencePhase::Preparing => FenceRecoveryPhase::Preparing,
            ActiveFencePhase::Committed => FenceRecoveryPhase::Committed,
            ActiveFencePhase::Published => FenceRecoveryPhase::Published,
        };
        if f.node_id != material.node_id
            || f.incarnation_id != material.incarnation_id
            || f.node_generation != material.node_generation
            || claim.material.cluster_revision != material.cluster_revision
            || claim.material.phase != expected_phase
            || &claim.material.request_digest != candidate.request_digest()
        {
            return Err(Error::Conflict);
        }
        verifier
            .verify_recovery(candidate.plan(), claim)
            .map_err(|_| Error::Conflict)?;
        pairs.push((candidate.plan(), claim));
    }
    if fence_recovery_claims_digest(&pairs).map_err(|_| Error::Conflict)? != material.claims_digest
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Caller retains the complete snapshot lock and must roll back/discard its
/// transaction on any error or cancellation. This function never commits.
pub async fn stage_recovery_set_in_transaction(
    snapshot: &mut LockedActiveFenceSnapshot<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    set: &SignedFenceRecoverySet,
    claims: &[SignedFenceRecovery],
    verifier: &GovernanceFenceVerifier,
    timeout: Duration,
) -> Result<(), RecoveryFenceSetError> {
    use RecoveryFenceSetError as Error;
    validate(snapshot, set, claims, verifier, timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let tx = snapshot.transaction();
        let m = &set.material;
        let rows = sqlx::query("SELECT operation_id FROM unified_auth_gf_recovery_set WHERE cluster_id=? AND node_id=? AND node_generation=? LIMIT 9 FOR UPDATE")
            .bind(m.cluster_id.as_bytes().as_slice()).bind(m.node_id.as_bytes().as_slice())
            .bind(m.node_generation.get()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if rows.len() >= MAX_SETS_PER_GENERATION { return Err(Error::Conflict); }
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        if now <= 0 { return Err(Error::Unknown); }
        sqlx::query("INSERT INTO unified_auth_gf_recovery_set (operation_id,cluster_id,node_id,incarnation_id,node_generation,cluster_revision,claim_count,claims_digest,signature,recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?)")
            .bind(m.operation_id.as_bytes().as_slice()).bind(m.cluster_id.as_bytes().as_slice())
            .bind(m.node_id.as_bytes().as_slice()).bind(m.incarnation_id.as_bytes().as_slice())
            .bind(m.node_generation.get()).bind(m.cluster_revision.get()).bind(m.claim_count)
            .bind(m.claims_digest.as_slice()).bind(set.signature.as_slice()).bind(now)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        for claim in claims {
            sqlx::query("INSERT INTO unified_auth_gf_recovery_claim (operation_id,batch_id,claim_phase,evidence_digest,next_live_digest,signature) VALUES (?,?,?,?,?,?)")
                .bind(m.operation_id.as_bytes().as_slice()).bind(claim.material.fence.batch_id.as_bytes().as_slice())
                .bind(phase(claim.material.phase)).bind(claim.material.fence.evidence_digest.as_slice())
                .bind(claim.material.next_live_digest.as_ref().map(|value| value.as_slice()))
                .bind(claim.signature.as_slice()).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(())
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_recovery_set_stage_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_recovery_set_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
    result
}

/// Exact read-only reconciliation under an independently re-locked snapshot.
/// The caller must use a fresh connection after an ambiguous COMMIT.
pub async fn read_recovery_set_in_transaction(
    snapshot: &mut LockedActiveFenceSnapshot<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    set: &SignedFenceRecoverySet,
    claims: &[SignedFenceRecovery],
    verifier: &GovernanceFenceVerifier,
    timeout: Duration,
) -> Result<RecoveryFenceSetReceipt, RecoveryFenceSetError> {
    use RecoveryFenceSetError as Error;
    validate(snapshot, set, claims, verifier, timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let tx = snapshot.transaction();
        let m = &set.material;
        let row = sqlx::query("SELECT cluster_id,node_id,incarnation_id,node_generation,cluster_revision,claim_count,claims_digest,signature,recorded_at FROM unified_auth_gf_recovery_set WHERE operation_id=? FOR UPDATE")
            .bind(m.operation_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
        let cluster: Vec<u8> = row.try_get("cluster_id").map_err(|_| Error::Unknown)?;
        let node: Vec<u8> = row.try_get("node_id").map_err(|_| Error::Unknown)?;
        let incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
        let generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
        let revision: u64 = row.try_get("cluster_revision").map_err(|_| Error::Unknown)?;
        let count: u32 = row.try_get("claim_count").map_err(|_| Error::Unknown)?;
        let digest: Vec<u8> = row.try_get("claims_digest").map_err(|_| Error::Unknown)?;
        let signature: Vec<u8> = row.try_get("signature").map_err(|_| Error::Unknown)?;
        let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
        if cluster.as_slice() != m.cluster_id.as_bytes() || node.as_slice() != m.node_id.as_bytes()
            || incarnation.as_slice() != m.incarnation_id.as_bytes() || generation != m.node_generation.get()
            || revision != m.cluster_revision.get() || count != m.claim_count
            || digest.as_slice() != m.claims_digest.as_slice() || signature.as_slice() != set.signature.as_slice() || recorded_at <= 0
        { return Err(Error::Unknown); }
        let rows = sqlx::query("SELECT batch_id,CAST(claim_phase AS CHAR) AS claim_phase,evidence_digest,next_live_digest,signature FROM unified_auth_gf_recovery_claim WHERE operation_id=? ORDER BY batch_id LIMIT 4097 FOR UPDATE")
            .bind(m.operation_id.as_bytes().as_slice()).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if rows.len() != claims.len() { return Err(Error::Unknown); }
        for (row, claim) in rows.iter().zip(claims) {
            let batch: Vec<u8> = row.try_get("batch_id").map_err(|_| Error::Unknown)?;
            let stored_phase: String = row.try_get("claim_phase").map_err(|_| Error::Unknown)?;
            let evidence: Vec<u8> = row.try_get("evidence_digest").map_err(|_| Error::Unknown)?;
            let next_live: Option<Vec<u8>> = row.try_get("next_live_digest").map_err(|_| Error::Unknown)?;
            let stored_signature: Vec<u8> = row.try_get("signature").map_err(|_| Error::Unknown)?;
            if batch.as_slice() != claim.material.fence.batch_id.as_bytes() || stored_phase != phase(claim.material.phase)
                || evidence.as_slice() != claim.material.fence.evidence_digest.as_slice() || stored_signature.as_slice() != claim.signature.as_slice()
                || next_live.as_deref() != claim.material.next_live_digest.as_ref().map(|value| value.as_slice())
            { return Err(Error::Unknown); }
        }
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        if now < recorded_at { return Err(Error::Unknown); }
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(RecoveryFenceSetReceipt { operation_id: m.operation_id, claims_digest: m.claims_digest, recorded_at })
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_recovery_set_read_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_recovery_set_read_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
    result
}
