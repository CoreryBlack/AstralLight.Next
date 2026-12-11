//! Shared exact outbox and node FENCED observation checks.

use super::*;
use sqlx::{MySql, Transaction};

impl GovernanceFenceNode {
    pub(super) async fn verify_fenced_notice_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        plan: &FencePlan,
        notice: &UnifiedGovernanceFenceNotice,
        bytes: &[u8],
        transition: u64,
        expected_kind: &str,
    ) -> Result<(SignedFenceAck, LocalDrainEvidence), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if !matches!(
            (notice.payload().phase, transition, expected_kind),
            (GovernanceFenceNoticePhase::Prepare, 1, "PREPARE")
                | (GovernanceFenceNoticePhase::Published, 3, "PUBLISHED")
        ) {
            return Err(Error::Invalid);
        }
        let row = sqlx::query("SELECT o.message_id,LEFT(o.wire_bytes,8193) AS wire_bytes,o.wire_sha256,CAST(o.notice_kind AS CHAR) AS notice_kind,CAST(p.participant_state AS CHAR) AS participant_state,p.incarnation_id,p.node_generation,p.fenced_evidence,p.fenced_signature,p.row_generation,p.updated_at,h.incarnation_id AS h_incarnation,h.evidence_digest AS h_evidence,h.signature AS h_signature,h.recorded_at,b.created_at,b.updated_at AS barrier_updated FROM unified_auth_gf_outbox o JOIN unified_auth_gf_barrier b ON b.batch_id=o.batch_id JOIN unified_auth_gf_participant p ON p.batch_id=o.batch_id AND p.node_id=? JOIN unified_auth_gf_ack_history h ON h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.node_generation=p.node_generation AND h.ack_phase='FENCED' WHERE o.batch_id=? AND o.transition_generation=? FOR UPDATE")
            .bind(self.node.as_bytes().as_slice()).bind(plan.batch_id().as_bytes().as_slice()).bind(transition)
            .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
        let stored_id: Vec<u8> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
        let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
        let stored_digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
        let kind: String = row.try_get("notice_kind").map_err(|_| Error::Unknown)?;
        let state: String = row
            .try_get("participant_state")
            .map_err(|_| Error::Unknown)?;
        let incarnation: Vec<u8> = row.try_get("incarnation_id").map_err(|_| Error::Unknown)?;
        let generation: u64 = row.try_get("node_generation").map_err(|_| Error::Unknown)?;
        let evidence: Vec<u8> = row.try_get("fenced_evidence").map_err(|_| Error::Unknown)?;
        let signature: Vec<u8> = row
            .try_get("fenced_signature")
            .map_err(|_| Error::Unknown)?;
        let history_incarnation: Vec<u8> =
            row.try_get("h_incarnation").map_err(|_| Error::Unknown)?;
        let history_evidence: Vec<u8> = row.try_get("h_evidence").map_err(|_| Error::Unknown)?;
        let history_signature: Vec<u8> = row.try_get("h_signature").map_err(|_| Error::Unknown)?;
        let row_generation: u64 = row.try_get("row_generation").map_err(|_| Error::Unknown)?;
        let updated_at: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
        let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
        let created_at: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
        let barrier_updated: i64 = row.try_get("barrier_updated").map_err(|_| Error::Unknown)?;
        let actual_digest: [u8; 32] = Sha256::digest(bytes).into();
        if stored_id.as_slice() != notice.message_id().as_bytes()
            || wire != bytes
            || stored_digest.as_slice() != actual_digest.as_slice()
            || kind != expected_kind
            || !matches!(state.as_str(), "FENCED" | "APPLIED")
            || incarnation.as_slice() != self.incarnation.as_bytes()
            || generation != self.runtime_generation().get()
            || history_incarnation != incarnation
            || history_evidence != evidence
            || history_signature != signature
            || row_generation < 2
            || row_generation == u64::MAX
            || created_at <= 0
            || recorded_at < created_at
            || recorded_at > barrier_updated
            || updated_at < recorded_at
        {
            return Err(Error::Unknown);
        }
        let evidence_digest: [u8; 32] = evidence.try_into().map_err(|_| Error::Unknown)?;
        let signed = SignedFenceAck {
            material: FenceAckMaterial {
                cluster_id: self.membership.cluster_id(),
                database_fingerprint: self.database.fingerprint(),
                membership_generation: self.membership.generation(),
                membership_digest: *self.membership.digest(),
                node_id: self.node,
                incarnation_id: self.incarnation,
                node_generation: self.runtime_generation(),
                batch_id: plan.batch_id(),
                batch_digest: *plan.batch_digest(),
                plan_digest: *plan.digest(),
                phase: FenceAckPhase::Fenced,
                evidence_digest,
            },
            signature: signature.try_into().map_err(|_| Error::Unknown)?,
        };
        self.verifier
            .verify(plan, &signed)
            .map_err(|_| Error::Unknown)?;
        let local = self
            .fence
            .drain_active_plan(plan)
            .map_err(|_| Error::Unknown)?;
        if local.digest() != &evidence_digest {
            return Err(Error::Unknown);
        }
        self.fence
            .recheck_drain_evidence(&local, plan)
            .map_err(|_| Error::Unknown)?;
        Ok((signed, local))
    }
}
