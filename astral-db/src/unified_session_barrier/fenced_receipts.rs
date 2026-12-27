//! Reconstruct independently verified FENCED receipts from durable rows.
//!
//! This is a coordinator input, not a completion proof. The all-fenced owner
//! must still lock the complete active set and revalidate every receipt.

use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    SessionFenceAckMaterial, SessionFenceAckPhase, SignedSessionFenceAck, SignedSessionFencePlan,
};
use sqlx::{MySqlPool, Row};

use crate::{
    unified_governance_fence::{ExpectedSessionFenceAck, SessionFenceVerifier},
    unified_session_barrier::{
        lock_active_session_barriers, lock_session_barrier_state, ActiveSessionBarrierPhase,
        SessionFencedAckReceipt,
    },
    UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionFencedReceiptError {
    #[error("session fenced receipts do not match the pinned cluster")]
    Conflict,
    #[error("session fenced receipt state is unavailable")]
    Unknown,
}

/// Read the complete participant set in one locked snapshot and reconstruct
/// only exact, signature-checked FENCED receipts. WAITING rows contribute no
/// receipt; any malformed or foreign row is Conflict.
pub async fn session_fenced_receipts_from_store(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    membership: &astral_types::unified_authorization::FenceMembership,
    verifier: &SessionFenceVerifier,
    operation: astral_types::unified_authorization::AuthorizationId,
    timeout: Duration,
) -> Result<Vec<SessionFencedAckReceipt>, SessionFencedReceiptError> {
    use SessionFencedReceiptError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || !verifier.matches_membership(membership)
        || membership.database_fingerprint() != &authority.fingerprint()
    {
        return Err(Error::Conflict);
    }
    let mut connection = crate::UnifiedConnection::acquire(pool)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    let observed = async {
        let state = lock_session_barrier_state(
            crate::unified_governance_fence::lock_fence_membership_in_transaction(
                &mut tx,
                authority,
                membership,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?,
            authority,
            timeout,
        )
        .await
        .map_err(map_state)?;
        let mut snapshot = lock_active_session_barriers(state, authority, verifier, timeout).await
            .map_err(map_active)?;
        let plan = snapshot
            .plans()
            .iter()
            .find(|item| item.signed_plan().material.operation_id() == operation)
            .ok_or(Error::Unknown)?;
        if !matches!(
            plan.phase(),
            ActiveSessionBarrierPhase::Preparing | ActiveSessionBarrierPhase::Fenced
        ) {
            return Err(Error::Unknown);
        }
        let signed_plan: SignedSessionFencePlan = plan.signed_plan().clone();
        // Every writer takes the cluster and barrier locks before participant
        // rows. Locking participants first can deadlock with relay settlement.
        let rows = sqlx::query("SELECT node_id,CAST(participant_state AS CHAR) AS participant_state,incarnation_id,node_generation,fenced_revision,fenced_evidence,fenced_signature,applied_revision,applied_evidence,applied_signature,row_generation,updated_at FROM unified_auth_sf_participant WHERE cluster_id=? AND operation_id=? ORDER BY node_id LIMIT ? FOR UPDATE")
            .bind(membership.cluster_id().as_bytes().as_slice())
            .bind(operation.as_bytes().as_slice())
            .bind((membership.members().len() + 1) as u64)
            .fetch_all({
                let tx = snapshot.transaction();
                &mut **tx
            })
            .await
            .map_err(|_| Error::Unknown)?;
        if rows.len() != membership.members().len() {
            return Err(Error::Conflict);
        }
        let cluster_id = membership.cluster_id();
        let membership_generation = membership.generation();
        let membership_digest = *membership.digest();
        let mut receipts = Vec::with_capacity(rows.len());
        for (row, member) in rows.iter().zip(membership.members()) {
            let node: [u8; 16] = row
                .try_get::<Vec<u8>, _>("node_id")
                .map_err(|_| Error::Unknown)?
                .try_into()
                .map_err(|_| Error::Conflict)?;
            let node_id = astral_types::unified_authorization::AuthorizationId::from_bytes(node);
            let state: String = row
                .try_get("participant_state")
                .map_err(|_| Error::Unknown)?;
            let row_generation: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
            let updated_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
            let applied_revision: Option<u64> = row
                .try_get("applied_revision")
                .map_err(|_| Error::Unknown)?;
            let applied_evidence: Option<Vec<u8>> = row
                .try_get("applied_evidence")
                .map_err(|_| Error::Unknown)?;
            let applied_signature: Option<Vec<u8>> = row
                .try_get("applied_signature")
                .map_err(|_| Error::Unknown)?;
            if node_id != member.node_id()
                || row_generation == 0
                || row_generation == u64::MAX
                || updated_at <= 0
                || applied_revision.is_some()
                || applied_evidence.is_some()
                || applied_signature.is_some()
            {
                return Err(Error::Conflict);
            }
            match state.as_str() {
                "WAITING" => {
                    let incarnation: Option<Vec<u8>> = row
                        .try_get("incarnation_id")
                        .map_err(|_| Error::Unknown)?;
                    let node_generation: Option<u64> = row
                        .try_get("node_generation")
                        .map_err(|_| Error::Unknown)?;
                    let fenced_revision: Option<u64> = row
                        .try_get("fenced_revision")
                        .map_err(|_| Error::Unknown)?;
                    let fenced_evidence: Option<Vec<u8>> = row
                        .try_get("fenced_evidence")
                        .map_err(|_| Error::Unknown)?;
                    let fenced_signature: Option<Vec<u8>> = row
                        .try_get("fenced_signature")
                        .map_err(|_| Error::Unknown)?;
                    if incarnation.is_some()
                        || node_generation.is_some()
                        || fenced_revision.is_some()
                        || fenced_evidence.is_some()
                        || fenced_signature.is_some()
                    {
                        return Err(Error::Conflict);
                    }
                    continue;
                }
                "FENCED" => {}
                _ => return Err(Error::Conflict),
            }
            let incarnation: [u8; 16] = row
                .try_get::<Option<Vec<u8>>, _>("incarnation_id")
                .map_err(|_| Error::Unknown)?
                .ok_or(Error::Conflict)?
                .try_into()
                .map_err(|_| Error::Conflict)?;
            let node_generation: u64 = row
                .try_get("node_generation")
                .map_err(|_| Error::Unknown)?;
            let revision: u64 = row
                .try_get("fenced_revision")
                .map_err(|_| Error::Unknown)?;
            let evidence: [u8; 32] = row
                .try_get::<Option<Vec<u8>>, _>("fenced_evidence")
                .map_err(|_| Error::Unknown)?
                .ok_or(Error::Conflict)?
                .try_into()
                .map_err(|_| Error::Conflict)?;
            let signature: [u8; 64] = row
                .try_get::<Option<Vec<u8>>, _>("fenced_signature")
                .map_err(|_| Error::Unknown)?
                .ok_or(Error::Conflict)?
                .try_into()
                .map_err(|_| Error::Conflict)?;
            let revision = NonZeroU64::new(revision).ok_or(Error::Conflict)?;
            let signed = SignedSessionFenceAck {
                material: SessionFenceAckMaterial {
                    cluster_id,
                    membership_generation,
                    membership_digest,
                    cluster_revision: revision,
                    node_id,
                    incarnation_id: astral_types::unified_authorization::AuthorizationId::from_bytes(incarnation),
                    node_generation: NonZeroU64::new(node_generation).ok_or(Error::Conflict)?,
                    operation_id: signed_plan.material.operation_id(),
                    plan_digest: signed_plan.material.digest().map_err(|_| Error::Conflict)?,
                    phase: SessionFenceAckPhase::Fenced,
                    evidence_digest: evidence,
                },
                signature,
            };
            verifier
                .verify_ack(
                    &signed_plan,
                    &signed,
                    &ExpectedSessionFenceAck {
                        cluster_revision: revision,
                        node_id,
                        incarnation_id: signed.material.incarnation_id,
                        node_generation: signed.material.node_generation,
                        phase: SessionFenceAckPhase::Fenced,
                    },
                )
                .map_err(|_| Error::Conflict)?;
            receipts.push(SessionFencedAckReceipt::from_verified_parts(
                operation,
                &signed,
                updated_at,
            ));
        }
        authority
            .verify_in_tx(snapshot.transaction())
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(receipts)
    }
    .await;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    connection.release();
    observed
}

fn map_state(
    error: crate::unified_session_barrier::SessionBarrierStateError,
) -> SessionFencedReceiptError {
    match error {
        crate::unified_session_barrier::SessionBarrierStateError::Conflict => {
            SessionFencedReceiptError::Conflict
        }
        _ => SessionFencedReceiptError::Unknown,
    }
}

fn map_active(
    error: crate::unified_session_barrier::ActiveSessionSnapshotError,
) -> SessionFencedReceiptError {
    match error {
        crate::unified_session_barrier::ActiveSessionSnapshotError::Conflict => {
            SessionFencedReceiptError::Conflict
        }
        _ => SessionFencedReceiptError::Unknown,
    }
}
