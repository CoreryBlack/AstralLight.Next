//! Stage one signed node drain observation in the caller's transaction.
//!
//! This module does not create a barrier, commit its transaction, mark it
//! FENCED/COMPLETE, acknowledge a broker message, or prove that a node remains
//! fenced. Unknown COMMIT must be reconciled from the exact stored row rather
//! than replayed. Full topology, source-writer and local-drain enforcement are
//! separate prerequisites before this observation can contribute to admission.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, FenceAckPhase, FencePlan, FenceScope, FenceScopes,
    GovernanceAdmissionMaterial, SignedFenceAck, SignedFencePlanAdmission,
    SignedGovernanceAdmission,
};
use sqlx::{MySql, Row, Transaction};

use super::{
    lock_fence_membership_in_transaction, FenceNodeState, GovernanceFenceVerifier,
    LockedFenceMembership,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FenceAckWriteError {
    #[error("fence acknowledgement, plan, or membership conflicts")]
    Conflict,
    #[error("fence acknowledgement result is unknown; reconcile before retry")]
    Unknown,
}

/// A staged row is neither a committed acknowledgement nor a cluster proof.
pub struct UncommittedFenceAck {
    batch_id: AuthorizationId,
    node_id: AuthorizationId,
    node_generation: NonZeroU64,
    evidence_digest: [u8; 32],
}

impl UncommittedFenceAck {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn node_generation(&self) -> NonZeroU64 {
        self.node_generation
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, FenceAckWriteError> {
    let value: [u8; 16] = bytes.try_into().map_err(|_| FenceAckWriteError::Conflict)?;
    if value == [0; 16] {
        return Err(FenceAckWriteError::Conflict);
    }
    Ok(AuthorizationId::from_bytes(value))
}
fn digest(bytes: Vec<u8>) -> Result<[u8; 32], FenceAckWriteError> {
    let value: [u8; 32] = bytes.try_into().map_err(|_| FenceAckWriteError::Conflict)?;
    if value == [0; 32] {
        return Err(FenceAckWriteError::Conflict);
    }
    Ok(value)
}
fn signature(bytes: Vec<u8>) -> Result<[u8; 64], FenceAckWriteError> {
    let value: [u8; 64] = bytes.try_into().map_err(|_| FenceAckWriteError::Conflict)?;
    if value == [0; 64] {
        return Err(FenceAckWriteError::Conflict);
    }
    Ok(value)
}

/// Stage an exact FENCED acknowledgement after checking the full pinned
/// membership, current node incarnation, plan scopes and both authority
/// signatures. The caller must bound and own the transaction, commit exactly
/// once and independently reconcile the durable row before any broker ACK.
pub async fn stage_fenced_ack_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    signed: &SignedFenceAck,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<UncommittedFenceAck, FenceAckWriteError> {
    use FenceAckWriteError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || signed.material.phase != FenceAckPhase::Fenced
    {
        return Err(Error::Conflict);
    }
    verifier.verify(plan, signed).map_err(|_| Error::Conflict)?;
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        stage_inner(tx, authority, plan, signed, verifier, governance, timeout),
    )
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_governance_fence_ack_stage_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_fence_ack_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
    result
}

async fn stage_inner(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    plan: &FencePlan,
    signed: &SignedFenceAck,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<UncommittedFenceAck, FenceAckWriteError> {
    use FenceAckWriteError as Error;
    let mut membership =
        lock_fence_membership_in_transaction(tx, authority, plan.membership(), timeout)
            .await
            .map_err(|_| Error::Unknown)?;
    let node = membership
        .nodes()
        .iter()
        .find(|node| node.node_id() == signed.material.node_id)
        .ok_or(Error::Conflict)?;
    if node.state() != FenceNodeState::Ready
        || node.incarnation_id() != Some(signed.material.incarnation_id)
        || node.generation() != signed.material.node_generation.get()
    {
        return Err(Error::Conflict);
    }
    // READY is only a stored candidate. It cannot prove that node service
    // admission and the independent recovery comparison are actually enforced.
    let transaction = membership.transaction();
    verify_stored_plan(transaction, plan, verifier, governance).await?;
    let participant = sqlx::query("SELECT CAST(participant_state AS CHAR) AS participant_state,incarnation_id,node_generation,fenced_evidence,fenced_signature,applied_evidence,applied_signature,row_generation FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=? FOR UPDATE")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(signed.material.node_id.as_bytes().as_slice())
        .fetch_optional(&mut **transaction).await.map_err(|_| Error::Unknown)?.ok_or(Error::Conflict)?;
    let participant_state: String = participant
        .try_get("participant_state")
        .map_err(|_| Error::Unknown)?;
    let incarnation: Option<Vec<u8>> = participant
        .try_get("incarnation_id")
        .map_err(|_| Error::Unknown)?;
    let node_generation: Option<u64> = participant
        .try_get("node_generation")
        .map_err(|_| Error::Unknown)?;
    let fenced_evidence: Option<Vec<u8>> = participant
        .try_get("fenced_evidence")
        .map_err(|_| Error::Unknown)?;
    let fenced_signature: Option<Vec<u8>> = participant
        .try_get("fenced_signature")
        .map_err(|_| Error::Unknown)?;
    let applied_evidence: Option<Vec<u8>> = participant
        .try_get("applied_evidence")
        .map_err(|_| Error::Unknown)?;
    let applied_signature: Option<Vec<u8>> = participant
        .try_get("applied_signature")
        .map_err(|_| Error::Unknown)?;
    let row_generation: u64 = participant
        .try_get("row_generation")
        .map_err(|_| Error::Unknown)?;
    if participant_state != "WAITING"
        || incarnation.is_some()
        || node_generation.is_some()
        || fenced_evidence.is_some()
        || fenced_signature.is_some()
        || applied_evidence.is_some()
        || applied_signature.is_some()
        || row_generation == 0
        || row_generation >= u64::MAX - 1
    {
        return Err(Error::Conflict);
    }
    let recorded_at = crate::unified_authority::database_time(transaction)
        .await
        .map_err(|_| Error::Unknown)?;
    sqlx::query("INSERT INTO unified_auth_gf_ack_history (batch_id,node_id,incarnation_id,node_generation,ack_phase,evidence_digest,signature,recorded_at) VALUES (?,?,?,?,'FENCED',?,?,?)")
        .bind(plan.batch_id().as_bytes().as_slice()).bind(signed.material.node_id.as_bytes().as_slice())
        .bind(signed.material.incarnation_id.as_bytes().as_slice()).bind(signed.material.node_generation.get())
        .bind(signed.material.evidence_digest.as_slice()).bind(signed.signature.as_slice()).bind(recorded_at)
        .execute(&mut **transaction).await.map_err(|_| Error::Unknown)?;
    let updated = sqlx::query("UPDATE unified_auth_gf_participant SET participant_state='FENCED',incarnation_id=?,node_generation=?,fenced_evidence=?,fenced_signature=?,row_generation=row_generation+1,updated_at=? WHERE batch_id=? AND node_id=? AND participant_state='WAITING' AND row_generation=?")
        .bind(signed.material.incarnation_id.as_bytes().as_slice()).bind(signed.material.node_generation.get())
        .bind(signed.material.evidence_digest.as_slice()).bind(signed.signature.as_slice()).bind(recorded_at)
        .bind(plan.batch_id().as_bytes().as_slice()).bind(signed.material.node_id.as_bytes().as_slice()).bind(row_generation)
        .execute(&mut **transaction).await.map_err(|_| Error::Unknown)?;
    if updated.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    Ok(UncommittedFenceAck {
        batch_id: plan.batch_id(),
        node_id: signed.material.node_id,
        node_generation: signed.material.node_generation,
        evidence_digest: signed.material.evidence_digest,
    })
}

pub(super) async fn verify_stored_plan(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
) -> Result<(), FenceAckWriteError> {
    verify_stored_plan_state(tx, plan, verifier, governance, StoredPlanState::Preparing)
        .await
        .map(|_| ())
}

/// A coordinator can observe the last signed FENCED row before its writer
/// opens the independent read-back transaction. Only read-back may follow
/// this progression. Staging and admission still require PREPARING/1.
/// The caller also verifies the current participant is still FENCED, its
/// history and exact signature. This never certifies APPLIED or activation.
pub(super) async fn verify_fenced_receipt_plan(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
) -> Result<(), FenceAckWriteError> {
    use FenceAckWriteError as Error;
    let rows = lock_plan_rows(tx, plan.batch_id()).await?;
    let transition: u64 = rows
        .first()
        .ok_or(Error::Conflict)?
        .try_get("transition_generation")
        .map_err(|_| Error::Unknown)?;
    let expected = match transition {
        1 => StoredPlanState::Preparing,
        2 => StoredPlanState::Committed,
        3 => StoredPlanState::Published,
        _ => return Err(Error::Conflict),
    };
    verify_plan_rows(&rows, plan, verifier, governance, expected).map(|_| ())
}

#[derive(Clone, Copy)]
pub(super) enum StoredPlanState {
    Preparing,
    Committed,
    Published,
}

async fn verify_stored_plan_state(
    tx: &mut Transaction<'_, MySql>,
    plan: &FencePlan,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    expected: StoredPlanState,
) -> Result<([u8; 32], i64, i64), FenceAckWriteError> {
    let rows = lock_plan_rows(tx, plan.batch_id()).await?;
    verify_plan_rows(&rows, plan, verifier, governance, expected)
}

async fn lock_plan_rows(
    tx: &mut Transaction<'_, MySql>,
    batch_id: AuthorizationId,
) -> Result<Vec<sqlx::mysql::MySqlRow>, FenceAckWriteError> {
    // The barrier PK is unique. Lock it before the ordered scope range.
    macro_rules! plan_sql {($lock:literal)=>{concat!("SELECT cluster_id,batch_digest,plan_digest,membership_generation,membership_digest,expected_nodes,scope_count,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_tenant_id,target_tenant_id,request_digest,admission_scope_id,admission_scope_digest,admission_decisions_digest,admission_observed_at,admission_issued_at,admission_valid_until,admission_signature,plan_signature,CAST(barrier_state AS CHAR) AS barrier_state,transition_generation,created_at,updated_at,
         s.scope_ordinal,CAST(s.scope_kind AS CHAR) AS scope_kind,s.tenant_id,s.aggregate_id
         FROM unified_auth_gf_barrier b STRAIGHT_JOIN unified_auth_gf_scope s ON s.batch_id=b.batch_id
         WHERE b.batch_id=? ORDER BY s.scope_ordinal LIMIT ? ", $lock)}}
    sqlx::query(plan_sql!("FOR UPDATE"))
        .bind(batch_id.as_bytes().as_slice())
        .bind(65u64)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| FenceAckWriteError::Unknown)
}

fn verify_plan_rows(
    rows: &[sqlx::mysql::MySqlRow],
    plan: &FencePlan,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    expected: StoredPlanState,
) -> Result<([u8; 32], i64, i64), FenceAckWriteError> {
    use FenceAckWriteError as Error;
    let row = rows.first().ok_or(Error::Conflict)?;
    let cluster = id(row.try_get("cluster_id").map_err(|_| Error::Unknown)?)?;
    let batch_digest = digest(row.try_get("batch_digest").map_err(|_| Error::Unknown)?)?;
    let plan_digest = digest(row.try_get("plan_digest").map_err(|_| Error::Unknown)?)?;
    let membership_generation: u64 = row
        .try_get("membership_generation")
        .map_err(|_| Error::Unknown)?;
    let membership_digest = digest(
        row.try_get("membership_digest")
            .map_err(|_| Error::Unknown)?,
    )?;
    let expected_nodes: u16 = row.try_get("expected_nodes").map_err(|_| Error::Unknown)?;
    let scope_count: u16 = row.try_get("scope_count").map_err(|_| Error::Unknown)?;
    let state: String = row.try_get("barrier_state").map_err(|_| Error::Unknown)?;
    let transition: u64 = row
        .try_get("transition_generation")
        .map_err(|_| Error::Unknown)?;
    let created_at: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
    let issued_at: i64 = row
        .try_get("admission_issued_at")
        .map_err(|_| Error::Unknown)?;
    let valid_until: i64 = row
        .try_get("admission_valid_until")
        .map_err(|_| Error::Unknown)?;
    let (expected_state, expected_transition) = match expected {
        StoredPlanState::Preparing => ("PREPARING", 1),
        StoredPlanState::Committed => ("COMMITTED", 2),
        StoredPlanState::Published => ("PUBLISHED", 3),
    };
    if cluster != plan.membership().cluster_id()
        || &batch_digest != plan.batch_digest()
        || &plan_digest != plan.digest()
        || membership_generation != plan.membership().generation().get()
        || &membership_digest != plan.membership().digest()
        || usize::from(expected_nodes) != plan.membership().members().len()
        || usize::from(scope_count) != plan.scopes().items().len()
        || state != expected_state
        || transition != expected_transition
        || created_at < issued_at
        || created_at >= valid_until
    {
        return Err(Error::Conflict);
    }
    let material = GovernanceAdmissionMaterial {
        batch_id: plan.batch_id(),
        batch_digest,
        actor: CandidateIdentity {
            user_id: id(row.try_get("actor_user_id").map_err(|_| Error::Unknown)?)?,
            identity_card_id: id(row
                .try_get("actor_identity_card_id")
                .map_err(|_| Error::Unknown)?)?,
            user_card_id: id(row
                .try_get("actor_user_card_id")
                .map_err(|_| Error::Unknown)?)?,
            tenant_id: id(row.try_get("actor_tenant_id").map_err(|_| Error::Unknown)?)?,
        },
        target_tenant_id: id(row
            .try_get("target_tenant_id")
            .map_err(|_| Error::Unknown)?)?,
        scope_id: id(row
            .try_get("admission_scope_id")
            .map_err(|_| Error::Unknown)?)?,
        database_fingerprint: *plan.membership().database_fingerprint(),
        scope_digest: digest(
            row.try_get("admission_scope_digest")
                .map_err(|_| Error::Unknown)?,
        )?,
        decisions_digest: digest(
            row.try_get("admission_decisions_digest")
                .map_err(|_| Error::Unknown)?,
        )?,
        observed_at: row
            .try_get("admission_observed_at")
            .map_err(|_| Error::Unknown)?,
        issued_at,
        valid_until,
    };
    let admission = SignedFencePlanAdmission {
        governance_admission: SignedGovernanceAdmission {
            material,
            signature: signature(
                row.try_get("admission_signature")
                    .map_err(|_| Error::Unknown)?,
            )?,
        },
        request_digest: digest(row.try_get("request_digest").map_err(|_| Error::Unknown)?)?,
        plan_signature: signature(row.try_get("plan_signature").map_err(|_| Error::Unknown)?)?,
    };
    verifier
        .verify_plan_admission(plan, &admission, governance)
        .map_err(|_| Error::Conflict)?;
    if rows.len() != plan.scopes().items().len() {
        return Err(Error::Conflict);
    }
    for (index, (row, expected)) in rows.iter().zip(plan.scopes().items()).enumerate() {
        let ordinal: u16 = row.try_get("scope_ordinal").map_err(|_| Error::Unknown)?;
        let kind: String = row.try_get("scope_kind").map_err(|_| Error::Unknown)?;
        let tenant: Vec<u8> = row.try_get("tenant_id").map_err(|_| Error::Unknown)?;
        let aggregate = id(row.try_get("aggregate_id").map_err(|_| Error::Unknown)?)?;
        let matches = match expected {
            FenceScope::Card {
                tenant: expected_tenant,
                card,
            } => {
                kind == "CARD"
                    && tenant.as_slice() == expected_tenant.as_bytes()
                    && aggregate == *card
            }
            FenceScope::SharedRuleSet { rule_set } => {
                kind == "RULE_SET" && tenant.as_slice() == [0; 16] && aggregate == *rule_set
            }
        };
        if usize::from(ordinal) != index || !matches {
            return Err(Error::Conflict);
        }
    }
    Ok((
        admission.request_digest,
        created_at,
        row.try_get("updated_at").map_err(|_| Error::Unknown)?,
    ))
}

/// Verify the original signed plan and exact request while the committed
/// barrier and pinned membership remain locked. This is not a ledger receipt.
pub(super) async fn verify_committed_plan_under_membership(
    membership: &mut LockedFenceMembership<'_, '_>,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
) -> Result<(i64, i64), FenceAckWriteError> {
    verify_advanced_plan_under_membership(
        membership,
        plan,
        request_digest,
        verifier,
        governance,
        StoredPlanState::Committed,
    )
    .await
}

pub(super) async fn verify_published_plan_under_membership(
    membership: &mut LockedFenceMembership<'_, '_>,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
) -> Result<(i64, i64), FenceAckWriteError> {
    verify_advanced_plan_under_membership(
        membership,
        plan,
        request_digest,
        verifier,
        governance,
        StoredPlanState::Published,
    )
    .await
}

async fn verify_advanced_plan_under_membership(
    membership: &mut LockedFenceMembership<'_, '_>,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    state: StoredPlanState,
) -> Result<(i64, i64), FenceAckWriteError> {
    if !membership.matches_membership(plan.membership()) || request_digest == &[0; 32] {
        return Err(FenceAckWriteError::Conflict);
    }
    let tx = membership.transaction();
    let (stored, created_at, updated_at) =
        verify_stored_plan_state(tx, plan, verifier, governance, state).await?;
    if &stored != request_digest {
        return Err(FenceAckWriteError::Conflict);
    }
    Ok((created_at, updated_at))
}

/// Read-only validation while holding the exact membership locks. This proves
/// neither COMMIT, all node drain, broker delivery, nor authorization. The
/// caller must separately check all participant and outbox records, close the
/// transaction and treat absent or advanced records as UNKNOWN.
pub async fn verify_preparing_plan_under_membership(
    membership: &mut LockedFenceMembership<'_, '_>,
    plan: &FencePlan,
    request_digest: &[u8; 32],
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
) -> Result<(i64, i64), FenceAckWriteError> {
    if !membership.matches_membership(plan.membership()) || request_digest == &[0; 32] {
        return Err(FenceAckWriteError::Conflict);
    }
    let tx = membership.transaction();
    let (stored, created_at, updated_at) =
        verify_stored_plan_state(tx, plan, verifier, governance, StoredPlanState::Preparing)
            .await?;
    if &stored != request_digest {
        return Err(FenceAckWriteError::Conflict);
    }
    Ok((created_at, updated_at))
}

/// A signature-verified stored plan observed in a still-held transaction. It
/// cannot prove the set of all pending barriers, service isolation, local
/// state, or a durable authorization decision.
pub struct RecoveredPreparingFence {
    plan: FencePlan,
    request_digest: [u8; 32],
}
impl RecoveredPreparingFence {
    pub fn plan(&self) -> &FencePlan {
        &self.plan
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
}

/// Rebuild one PREPARING plan from bounded canonical rows and reverify both
/// governance signatures against pinned keys. The node remains isolated until
/// its recovery owner independently proves a complete barrier set and compares
/// the entire local authorization content with the authoritative database.
pub async fn recover_preparing_plan_under_membership(
    membership: &mut LockedFenceMembership<'_, '_>,
    batch_id: AuthorizationId,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<RecoveredPreparingFence, FenceAckWriteError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(FenceAckWriteError::Conflict);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        recover_plan_inner(
            membership,
            batch_id,
            verifier,
            governance,
            StoredPlanState::Preparing,
        ),
    )
    .await
    .unwrap_or(Err(FenceAckWriteError::Unknown))
    .map(|(plan, request_digest)| RecoveredPreparingFence {
        plan,
        request_digest,
    });
    metrics::histogram!("astral_unified_governance_fence_plan_recover_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_fence_plan_recover_total", "outcome" => if result.is_ok() { "observed" } else { "unavailable" }).increment(1);
    result
}

/// Exact PUBLISHED plan and request recovered under the caller's locks. It is
/// not evidence that source rows, publications or this node are up to date.
pub struct RecoveredPublishedFence {
    plan: FencePlan,
    request_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdvancedFencePhase {
    Committed,
    Published,
}

/// Signed advanced plan only; not source/publication or node-readiness proof.
pub struct RecoveredAdvancedFence {
    plan: FencePlan,
    phase: AdvancedFencePhase,
}
impl RecoveredAdvancedFence {
    pub fn plan(&self) -> &FencePlan {
        &self.plan
    }
    pub fn phase(&self) -> AdvancedFencePhase {
        self.phase
    }
}

/// Recover an exact COMMITTED or PUBLISHED plan under the pinned membership.
/// The state is read under the same barrier lock and verified cryptographically.
pub async fn recover_advanced_plan_under_membership(
    membership: &mut LockedFenceMembership<'_, '_>,
    batch_id: AuthorizationId,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<RecoveredAdvancedFence, FenceAckWriteError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) || batch_id.as_bytes() == &[0; 16] {
        return Err(FenceAckWriteError::Conflict);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let state: String = sqlx::query_scalar("SELECT CAST(barrier_state AS CHAR) FROM unified_auth_gf_barrier WHERE batch_id=? FOR UPDATE")
            .bind(batch_id.as_bytes().as_slice())
            .fetch_optional(&mut **membership.transaction()).await.map_err(|_| FenceAckWriteError::Unknown)?
            .ok_or(FenceAckWriteError::Unknown)?;
        let (phase, expected) = match state.as_str() {
            "COMMITTED" => (AdvancedFencePhase::Committed, StoredPlanState::Committed),
            "PUBLISHED" => (AdvancedFencePhase::Published, StoredPlanState::Published),
            _ => return Err(FenceAckWriteError::Unknown),
        };
        let (plan, _) = recover_plan_inner(membership, batch_id, verifier, governance, expected).await?;
        Ok(RecoveredAdvancedFence { plan, phase })
    }).await.unwrap_or(Err(FenceAckWriteError::Unknown));
    metrics::histogram!("astral_unified_governance_advanced_plan_recover_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_advanced_plan_recover_total", "outcome" => if result.is_ok() { "verified" } else { "unavailable" }).increment(1);
    result
}
impl RecoveredPublishedFence {
    pub fn plan(&self) -> &FencePlan {
        &self.plan
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
}

/// Rebuild the signed PUBLISHED plan under the pinned membership. The caller
/// must separately verify the outbox, committed ledger and local application.
pub async fn recover_published_plan_under_membership(
    membership: &mut LockedFenceMembership<'_, '_>,
    batch_id: AuthorizationId,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    timeout: Duration,
) -> Result<RecoveredPublishedFence, FenceAckWriteError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(FenceAckWriteError::Conflict);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        recover_plan_inner(
            membership,
            batch_id,
            verifier,
            governance,
            StoredPlanState::Published,
        ),
    )
    .await
    .unwrap_or(Err(FenceAckWriteError::Unknown))
    .map(|(plan, request_digest)| RecoveredPublishedFence {
        plan,
        request_digest,
    });
    metrics::histogram!("astral_unified_governance_published_plan_recover_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_published_plan_recover_total", "outcome" => if result.is_ok() { "observed" } else { "unavailable" }).increment(1);
    result
}

pub(super) async fn recover_plan_inner(
    membership: &mut LockedFenceMembership<'_, '_>,
    batch_id: AuthorizationId,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    expected: StoredPlanState,
) -> Result<(FencePlan, [u8; 32]), FenceAckWriteError> {
    use FenceAckWriteError as Error;
    if batch_id.as_bytes() == &[0; 16] || membership.active_barriers() == 0 {
        return Err(Error::Conflict);
    }
    let pin = membership.membership().clone();
    let rows = lock_plan_rows(membership.transaction(), batch_id).await?;
    recover_rows(rows, pin, batch_id, verifier, governance, expected)
}

fn recover_rows(
    rows: Vec<sqlx::mysql::MySqlRow>,
    pin: astral_types::unified_authorization::FenceMembership,
    batch_id: AuthorizationId,
    verifier: &GovernanceFenceVerifier,
    governance: &UnifiedGovernanceAdmissionVerifier,
    expected: StoredPlanState,
) -> Result<(FencePlan, [u8; 32]), FenceAckWriteError> {
    use FenceAckWriteError as Error;
    let row = rows.first().ok_or(Error::Conflict)?;
    let batch_digest = digest(row.try_get("batch_digest").map_err(|_| Error::Unknown)?)?;
    let request_digest = digest(row.try_get("request_digest").map_err(|_| Error::Unknown)?)?;
    if rows.is_empty() || rows.len() > 64 {
        return Err(Error::Conflict);
    }
    let mut ordered = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        let ordinal: u16 = row.try_get("scope_ordinal").map_err(|_| Error::Unknown)?;
        let kind: String = row.try_get("scope_kind").map_err(|_| Error::Unknown)?;
        let tenant: Vec<u8> = row.try_get("tenant_id").map_err(|_| Error::Unknown)?;
        let aggregate = id(row.try_get("aggregate_id").map_err(|_| Error::Unknown)?)?;
        if usize::from(ordinal) != index {
            return Err(Error::Conflict);
        }
        let scope = match kind.as_str() {
            "CARD" => FenceScope::Card {
                tenant: id(tenant)?,
                card: aggregate,
            },
            "RULE_SET" if tenant.as_slice() == [0; 16] => FenceScope::SharedRuleSet {
                rule_set: aggregate,
            },
            _ => return Err(Error::Conflict),
        };
        ordered.push(scope);
    }
    let scopes = FenceScopes::recover(ordered.iter().copied()).map_err(|_| Error::Conflict)?;
    if scopes.items() != ordered.as_slice() {
        return Err(Error::Conflict);
    }
    let plan =
        FencePlan::recover(batch_id, batch_digest, pin, scopes).map_err(|_| Error::Conflict)?;
    verify_plan_rows(&rows, &plan, verifier, governance, expected)?;
    Ok((plan, request_digest))
}
