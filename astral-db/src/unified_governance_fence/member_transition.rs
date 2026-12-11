//! Transactional, node-signed transitions into ISOLATED or RECOVERING.
//!
//! These are deny-only database facts, not evidence of local isolation,
//! exclusive process ownership, content equality, or readiness to serve.

use super::{lock_fence_membership_in_transaction, FenceNodeState, GovernanceFenceVerifier};
use crate::UnifiedDatabaseAuthority;
use astral_types::unified_authorization::{
    AuthorizationId, FenceMemberTransitionKind, FenceMembership, SignedFenceMemberTransition,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FenceMemberTransitionError {
    #[error("invalid signature, state transition or expected generation")]
    Conflict,
    #[error("member transition outcome is unknown; reconcile before retry")]
    Unknown,
}

pub struct UncommittedMemberTransition {
    operation_id: AuthorizationId,
    node_id: AuthorizationId,
    generation: u64,
}
impl UncommittedMemberTransition {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// Exact historical row and current target state, not a service permit.
pub struct MemberTransitionReceipt {
    operation_id: AuthorizationId,
    node_id: AuthorizationId,
    generation: u64,
    recorded_at: i64,
}
impl MemberTransitionReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn node_id(&self) -> AuthorizationId {
        self.node_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

fn validate(
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
    signed: &SignedFenceMemberTransition,
    verifier: &GovernanceFenceVerifier,
    timeout: Duration,
) -> Result<Vec<u8>, FenceMemberTransitionError> {
    use FenceMemberTransitionError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || membership.database_fingerprint() != &authority.fingerprint()
        || !verifier.matches_membership(membership)
    {
        return Err(Error::Conflict);
    }
    verifier
        .verify_member_transition(signed)
        .map_err(|_| Error::Conflict)?;
    signed
        .material
        .canonical_bytes(membership)
        .map_err(|_| Error::Conflict)
}
fn from_state(kind: FenceMemberTransitionKind) -> FenceNodeState {
    match kind {
        FenceMemberTransitionKind::IsolateReady => FenceNodeState::Ready,
        FenceMemberTransitionKind::IsolateRecovering => FenceNodeState::Recovering,
        FenceMemberTransitionKind::BeginRecovery => FenceNodeState::Isolated,
        FenceMemberTransitionKind::FinishRecovery => FenceNodeState::Recovering,
    }
}
fn to_state(kind: FenceMemberTransitionKind) -> FenceNodeState {
    match kind {
        FenceMemberTransitionKind::IsolateReady | FenceMemberTransitionKind::IsolateRecovering => {
            FenceNodeState::Isolated
        }
        FenceMemberTransitionKind::BeginRecovery => FenceNodeState::Recovering,
        FenceMemberTransitionKind::FinishRecovery => FenceNodeState::Ready,
    }
}

fn validate_reconciled_digest(
    signed: &SignedFenceMemberTransition,
    expected: Option<&[u8; 32]>,
) -> Result<(), FenceMemberTransitionError> {
    use FenceMemberTransitionError as Error;
    let required = matches!(
        signed.material.kind,
        FenceMemberTransitionKind::FinishRecovery
    );
    let digest = expected.filter(|value| *value != &[0; 32]);
    if required != digest.is_some() {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Stage once under the caller's transaction. The caller must independently
/// isolate local ingress before using this API, and roll back and discard its
/// connection on any error or cancellation. READY is never produced here.
pub async fn stage_member_transition_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
    signed: &SignedFenceMemberTransition,
    verifier: &GovernanceFenceVerifier,
    reconciled_digest: Option<&[u8; 32]>,
    timeout: Duration,
) -> Result<UncommittedMemberTransition, FenceMemberTransitionError> {
    use FenceMemberTransitionError as Error;
    let payload = validate(authority, membership, signed, verifier, timeout)?;
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    validate_reconciled_digest(signed, reconciled_digest)?;
    let material = &signed.material;
    let next = material.next_generation().map_err(|_| Error::Conflict)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut locked = lock_fence_membership_in_transaction(tx, authority, membership, timeout).await.map_err(|_| Error::Unknown)?;
        let node = locked.nodes().iter().find(|node| node.node_id() == material.node_id).ok_or(Error::Conflict)?;
        if locked.cluster_revision() != material.expected_revision || node.state() != from_state(material.kind)
            || node.generation() != material.expected_node_generation || node.incarnation_id() != material.expected_incarnation {
            return Err(Error::Conflict);
        }
        let tx = locked.transaction();
        let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
        let changed = sqlx::query("UPDATE unified_auth_gf_member SET node_state=?,node_generation=?,incarnation_id=?,reconciled_digest=? WHERE cluster_id=? AND node_id=? AND node_state=? AND node_generation=? AND incarnation_id <=> ?")
            .bind(material.kind.to_state()).bind(next).bind(material.next_incarnation.as_bytes().as_slice())
            .bind(reconciled_digest.map(|value| value.as_slice()))
            .bind(material.cluster_id.as_bytes().as_slice()).bind(material.node_id.as_bytes().as_slice())
            .bind(material.kind.from_state()).bind(material.expected_node_generation)
            .bind(material.expected_incarnation.map(|id| id.as_bytes().to_vec()))
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 { return Err(Error::Conflict); }
        let cluster = sqlx::query("UPDATE unified_auth_gf_cluster SET revision=revision+1 WHERE cluster_id=? AND revision=?")
            .bind(material.cluster_id.as_bytes().as_slice()).bind(material.expected_revision.get())
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if cluster.rows_affected() != 1 { return Err(Error::Conflict); }
        sqlx::query("INSERT INTO unified_auth_gf_member_transition (operation_id,cluster_id,node_id,expected_revision,from_generation,to_generation,from_state,to_state,from_incarnation,to_incarnation,signed_payload,payload_sha256,signature,recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(material.operation_id.as_bytes().as_slice()).bind(material.cluster_id.as_bytes().as_slice())
            .bind(material.node_id.as_bytes().as_slice()).bind(material.expected_revision.get())
            .bind(material.expected_node_generation).bind(next).bind(material.kind.from_state()).bind(material.kind.to_state())
            .bind(material.expected_incarnation.map(|id| id.as_bytes().to_vec())).bind(material.next_incarnation.as_bytes().as_slice())
            .bind(&payload).bind(digest.as_slice()).bind(signed.signature.as_slice()).bind(now)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok(UncommittedMemberTransition { operation_id: material.operation_id, node_id: material.node_id, generation: next })
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_member_transition_stage_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_member_transition_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
    result
}

/// Reread the exact signed identity after COMMIT. A later node generation,
/// missing history, mismatched writer or unknown result is never replayed.
pub async fn reconcile_member_transition(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
    signed: &SignedFenceMemberTransition,
    verifier: &GovernanceFenceVerifier,
    reconciled_digest: Option<&[u8; 32]>,
    timeout: Duration,
) -> Result<MemberTransitionReceipt, FenceMemberTransitionError> {
    use FenceMemberTransitionError as Error;
    let payload = validate(authority, membership, signed, verifier, timeout)?;
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    validate_reconciled_digest(signed, reconciled_digest)?;
    let material = &signed.material;
    let next = material.next_generation().map_err(|_| Error::Conflict)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let observed = async {
            let mut locked = lock_fence_membership_in_transaction(&mut tx, authority, membership, timeout).await.map_err(|_| Error::Unknown)?;
            let node = locked.nodes().iter().find(|node| node.node_id() == material.node_id).ok_or(Error::Unknown)?;
            if locked.cluster_revision().get() <= material.expected_revision.get()
                || node.state() != to_state(material.kind) || node.generation() != next
                || node.incarnation_id() != Some(material.next_incarnation)
                || node.reconciled_digest().map(Some) != Some(reconciled_digest) {
                return Err(Error::Unknown);
            }
            let tx = locked.transaction();
            let row = sqlx::query("SELECT cluster_id,node_id,expected_revision,from_generation,to_generation,CAST(from_state AS CHAR) AS from_state,CAST(to_state AS CHAR) AS to_state,from_incarnation,to_incarnation,LEFT(signed_payload,257) AS signed_payload,payload_sha256,signature,recorded_at FROM unified_auth_gf_member_transition WHERE operation_id=? FOR UPDATE")
                .bind(material.operation_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
            let cluster: Vec<u8> = row.try_get("cluster_id").map_err(|_| Error::Unknown)?;
            let node: Vec<u8> = row.try_get("node_id").map_err(|_| Error::Unknown)?;
            let from_incarnation: Option<Vec<u8>> = row.try_get("from_incarnation").map_err(|_| Error::Unknown)?;
            let to_incarnation: Vec<u8> = row.try_get("to_incarnation").map_err(|_| Error::Unknown)?;
            let stored_payload: Vec<u8> = row.try_get("signed_payload").map_err(|_| Error::Unknown)?;
            let stored_digest: Vec<u8> = row.try_get("payload_sha256").map_err(|_| Error::Unknown)?;
            let signature: Vec<u8> = row.try_get("signature").map_err(|_| Error::Unknown)?;
            let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
            if cluster.as_slice() != material.cluster_id.as_bytes() || node.as_slice() != material.node_id.as_bytes()
                || row.try_get::<u64,_>("expected_revision").map_err(|_| Error::Unknown)? != material.expected_revision.get()
                || row.try_get::<u64,_>("from_generation").map_err(|_| Error::Unknown)? != material.expected_node_generation
                || row.try_get::<u64,_>("to_generation").map_err(|_| Error::Unknown)? != next
                || row.try_get::<String,_>("from_state").map_err(|_| Error::Unknown)? != material.kind.from_state()
                || row.try_get::<String,_>("to_state").map_err(|_| Error::Unknown)? != material.kind.to_state()
                || from_incarnation.as_deref() != material.expected_incarnation.as_ref().map(|id| id.as_bytes().as_slice())
                || to_incarnation.as_slice() != material.next_incarnation.as_bytes()
                || stored_payload != payload || stored_digest.as_slice() != digest.as_slice()
                || signature.as_slice() != signed.signature.as_slice() || recorded_at <= 0 {
                return Err(Error::Unknown);
            }
            let now = crate::unified_authority::database_time(tx).await.map_err(|_| Error::Unknown)?;
            authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            if now < recorded_at { return Err(Error::Unknown); }
            Ok(MemberTransitionReceipt { operation_id: material.operation_id, node_id: material.node_id, generation: next, recorded_at })
        }.await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        observed
    }).await.unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_member_transition_reconcile_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_member_transition_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
    result
}
