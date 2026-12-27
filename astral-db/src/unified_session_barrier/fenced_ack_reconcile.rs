//! Independent committed-read reconciliation of a session FENCED ack.
use std::{num::NonZeroU64, time::Duration};

use astral_types::unified_authorization::{
    AuthorizationId, FenceMembership, SessionFenceAckPhase, SignedSessionFenceAck,
};
use sqlx::{MySqlPool, Row};

use crate::{
    unified_governance_fence::{ExpectedSessionFenceAck, FenceNodeState, SessionFenceVerifier},
    unified_session_barrier::{ActiveSessionBarrierPhase, SessionFencedAckError},
    UnifiedDatabaseAuthority,
};

/// Exact durable node row and append-only signature reread from a new DB
/// transaction. It is not a proof of source commit, all nodes or recovery.
pub struct SessionFencedAckReceipt {
    operation_id: AuthorizationId,
    node_id: AuthorizationId,
    incarnation_id: AuthorizationId,
    node_generation: NonZeroU64,
    signed_revision: NonZeroU64,
    plan_digest: [u8; 32],
    evidence_digest: [u8; 32],
    signature: [u8; 64],
    recorded_at: i64,
}

impl SessionFencedAckReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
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
    pub fn signed_revision(&self) -> NonZeroU64 {
        self.signed_revision
    }
    pub fn evidence_digest(&self) -> &[u8; 32] {
        &self.evidence_digest
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub(crate) fn signature(&self) -> &[u8; 64] {
        &self.signature
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
    pub(crate) fn from_verified_parts(
        operation_id: AuthorizationId,
        signed: &SignedSessionFenceAck,
        recorded_at: i64,
    ) -> Self {
        Self {
            operation_id,
            node_id: signed.material.node_id,
            incarnation_id: signed.material.incarnation_id,
            node_generation: signed.material.node_generation,
            signed_revision: signed.material.cluster_revision,
            plan_digest: signed.material.plan_digest,
            evidence_digest: signed.material.evidence_digest,
            signature: signed.signature,
            recorded_at,
        }
    }
}

/// Always acquires a separate pool connection and starts READ COMMITTED before
/// locking the complete active set. Missing or uncertain rows remain UNKNOWN;
/// no insertion, broker ACK or retry is performed by reconciliation.
pub async fn reconcile_session_fenced_ack(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
    verifier: &SessionFenceVerifier,
    ack: &SignedSessionFenceAck,
    timeout: Duration,
) -> Result<SessionFencedAckReceipt, SessionFencedAckError> {
    use SessionFencedAckError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || !verifier.matches_membership(membership)
        || membership.database_fingerprint() != &authority.fingerprint()
        || ack.material.cluster_id != membership.cluster_id()
        || ack.material.phase != SessionFenceAckPhase::Fenced
    {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = crate::UnifiedConnection::acquire(pool)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut tx = connection
            .read_committed()
            .await
            .map_err(|_| Error::Unknown)?;
        let observed = async {
            let (plans, current_revision, node) = super::active_snapshot::shared_inventory(
                &mut tx,
                authority,
                membership,
                verifier,
                None,
                ack.material.node_id,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let plan = plans
                .iter()
                .find(|item| {
                    item.signed_plan().material.operation_id() == ack.material.operation_id
                })
                .ok_or(Error::Unknown)?;
            if !matches!(
                plan.phase(),
                ActiveSessionBarrierPhase::Preparing
                    | ActiveSessionBarrierPhase::Fenced
                    | ActiveSessionBarrierPhase::Committed
                    | ActiveSessionBarrierPhase::Published
            ) {
                return Err(Error::Unknown);
            }
            verify_rows(
                &mut tx,
                authority,
                verifier,
                ack,
                &node,
                current_revision,
                plan.signed_plan(),
            )
            .await
        }
        .await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        connection.release();
        observed
    })
    .await
    .unwrap_or(Err(Error::Unknown))
}

impl super::LockedCombinedRecoveryFences<'_, '_> {
    /// PUBLISHED is observed in a new transaction after the FENCED commit.
    /// Reuse that transaction's verified inventory, then verify the participant
    /// and append-only signature under its locks. Never export a receipt from
    /// a transaction owned by a caller.
    pub async fn verify_published_predecessor(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
        ack: &SignedSessionFenceAck,
    ) -> Result<(), SessionFencedAckError> {
        use SessionFencedAckError as Error;
        let sessions = self.sessions();
        let membership = sessions.state().membership();
        if ack.material.phase != SessionFenceAckPhase::Fenced
            || ack.material.cluster_id != membership.membership().cluster_id()
            || membership.membership().database_fingerprint() != &authority.fingerprint()
        {
            return Err(Error::Invalid);
        }
        let revision = membership.cluster_revision();
        let node = membership
            .nodes()
            .iter()
            .find(|m| m.node_id() == ack.material.node_id)
            .ok_or(Error::Conflict)?
            .clone();
        let plan = sessions
            .plans()
            .iter()
            .find(|item| {
                item.signed_plan().material.operation_id() == ack.material.operation_id
                    && item.phase() == ActiveSessionBarrierPhase::Published
                    && item.transition_generation().get() == 3
            })
            .ok_or(Error::Unknown)?
            .signed_plan()
            .clone();
        let verifier = sessions.verifier.clone();
        verify_rows(
            self.transaction(),
            authority,
            &verifier,
            ack,
            &node,
            revision,
            &plan,
        )
        .await
        .map(|_| ())
    }
}

async fn verify_rows(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SessionFenceVerifier,
    ack: &SignedSessionFenceAck,
    node: &crate::unified_governance_fence::LockedFenceNode,
    current_revision: NonZeroU64,
    signed_plan: &astral_types::unified_authorization::SignedSessionFencePlan,
) -> Result<SessionFencedAckReceipt, SessionFencedAckError> {
    use SessionFencedAckError as Error;
    let cluster = ack.material.cluster_id;
    if node.state() != FenceNodeState::Ready {
        return Err(Error::Unknown);
    }
    let incarnation = node.incarnation_id().ok_or(Error::Unknown)?;
    let node_generation = NonZeroU64::new(node.generation()).ok_or(Error::Unknown)?;
    let now = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let row = sqlx::query("SELECT CAST(participant_state AS CHAR) AS participant_state,incarnation_id,node_generation,fenced_revision,fenced_evidence,fenced_signature,row_generation,updated_at FROM unified_auth_sf_participant WHERE cluster_id=? AND operation_id=? AND node_id=? FOR SHARE")
                .bind(cluster.as_bytes().as_slice()).bind(ack.material.operation_id.as_bytes().as_slice())
                .bind(ack.material.node_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
                .ok_or(Error::Unknown)?;
    let state: String = row
        .try_get("participant_state")
        .map_err(|_| Error::Unknown)?;
    if state == "WAITING" {
        return Err(Error::Unknown);
    }
    if state != "FENCED" && state != "APPLIED" {
        return Err(Error::Conflict);
    }
    let stored_incarnation: Option<Vec<u8>> =
        row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
    let stored_generation: Option<u64> =
        row.try_get("node_generation").map_err(|_| Error::Unknown)?;
    let revision: Option<u64> = row.try_get("fenced_revision").map_err(|_| Error::Unknown)?;
    let evidence: Option<Vec<u8>> = row.try_get("fenced_evidence").map_err(|_| Error::Unknown)?;
    let signature: Option<Vec<u8>> = row
        .try_get("fenced_signature")
        .map_err(|_| Error::Unknown)?;
    let row_generation: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
    let updated: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
    let signed_revision =
        NonZeroU64::new(revision.ok_or(Error::Conflict)?).ok_or(Error::Conflict)?;
    if signed_revision.get() == u64::MAX
        || signed_revision > current_revision
        || stored_incarnation.as_deref() != Some(incarnation.as_bytes().as_slice())
        || stored_generation != Some(node_generation.get())
        || row_generation == 0
        || row_generation == u64::MAX
        || evidence.as_deref() != Some(ack.material.evidence_digest.as_slice())
        || signature.as_deref() != Some(ack.signature.as_slice())
        || updated <= 0
        || updated > now
    {
        return Err(Error::Conflict);
    }
    verifier
        .verify_ack(
            signed_plan,
            ack,
            &ExpectedSessionFenceAck {
                cluster_revision: signed_revision,
                node_id: ack.material.node_id,
                incarnation_id: incarnation,
                node_generation,
                phase: SessionFenceAckPhase::Fenced,
            },
        )
        .map_err(|_| Error::Conflict)?;
    let history = sqlx::query("SELECT incarnation_id,evidence_digest,signature,recorded_at FROM unified_auth_sf_ack_history WHERE operation_id=? AND node_id=? AND node_generation=? AND cluster_revision=? AND ack_phase='FENCED' FOR SHARE")
                .bind(ack.material.operation_id.as_bytes().as_slice()).bind(ack.material.node_id.as_bytes().as_slice())
                .bind(node_generation.get()).bind(signed_revision.get()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
                .ok_or(Error::Unknown)?;
    let history_incarnation: Vec<u8> = history
        .try_get("incarnation_id")
        .map_err(|_| Error::Unknown)?;
    let history_evidence: Vec<u8> = history
        .try_get("evidence_digest")
        .map_err(|_| Error::Unknown)?;
    let history_signature: Vec<u8> = history.try_get("signature").map_err(|_| Error::Unknown)?;
    let recorded_at: i64 = history.try_get("recorded_at").map_err(|_| Error::Unknown)?;
    if history_incarnation != incarnation.as_bytes()
        || history_evidence != ack.material.evidence_digest
        || history_signature != ack.signature
        || recorded_at <= 0
        || recorded_at > updated
    {
        return Err(Error::Conflict);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(SessionFencedAckReceipt {
        operation_id: ack.material.operation_id,
        node_id: ack.material.node_id,
        incarnation_id: incarnation,
        node_generation,
        signed_revision,
        plan_digest: ack.material.plan_digest,
        evidence_digest: ack.material.evidence_digest,
        signature: ack.signature,
        recorded_at,
    })
}
