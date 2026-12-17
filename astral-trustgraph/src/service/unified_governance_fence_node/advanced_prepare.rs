//! Validate a duplicate PREPARE after its durable barrier has advanced.
//!
//! This only proves this node's original signed FENCED observation and its
//! continuing local drain. It never releases a scope or proves current remote
//! readiness or publication.

use super::*;
use astral_db::unified_governance_fence::{
    recover_advanced_plan_under_membership, AdvancedFencePhase,
};

pub struct AdvancedPrepareObservation {
    owner: Arc<()>,
    plan: FencePlan,
    evidence: LocalDrainEvidence,
    phase: AdvancedFencePhase,
}
impl AdvancedPrepareObservation {
    pub fn batch_id(&self) -> AuthorizationId {
        self.plan.batch_id()
    }
    pub fn phase(&self) -> AdvancedFencePhase {
        self.phase
    }
}

impl GovernanceFenceNode {
    /// Verify the exact original PREPARE bytes and this incarnation's durable
    /// signed FENCED row under the same pinned writer and advanced barrier.
    /// The local fence must already be active and drained: this method never
    /// installs or reconstructs a fence on behalf of a restarted node.
    pub async fn observe_advanced_prepare_message(
        &self,
        bytes: &[u8],
        broker_message_id: Option<&str>,
        timeout: Duration,
    ) -> Result<AdvancedPrepareObservation, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            let notice = UnifiedGovernanceFenceNotice::decode(bytes).map_err(|_| Error::Invalid)?;
            let payload = notice.payload();
            let message_id = notice.message_id().to_string();
            if broker_message_id != Some(message_id.as_str())
                || payload.phase != GovernanceFenceNoticePhase::Prepare
                || payload.transition_generation != 1
                || payload.cluster_id != self.membership.cluster_id()
                || payload.database_fingerprint != self.database.fingerprint()
                || payload.membership_generation != self.membership.generation().get()
                || payload.membership_digest != *self.membership.digest()
            {
                return Err(Error::Invalid);
            }
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let observed = async {
                let mut membership = lock_fence_membership_in_transaction(
                    &mut tx,
                    &self.database,
                    &self.membership,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let member = membership
                    .nodes()
                    .iter()
                    .find(|member| member.node_id() == self.node)
                    .ok_or(Error::Unknown)?;
                if member.state() != FenceNodeState::Ready
                    || member.incarnation_id() != Some(self.incarnation)
                    || member.generation() != self.runtime_generation().get()
                {
                    return Err(Error::Unknown);
                }
                let recovered = recover_advanced_plan_under_membership(
                    &mut membership,
                    payload.batch_id,
                    &self.verifier,
                    &self.governance,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let plan = recovered.plan().clone();
                let phase = recovered.phase();
                if plan.batch_digest() != &payload.batch_digest
                    || plan.digest() != &payload.plan_digest
                {
                    return Err(Error::Invalid);
                }
                let (_, local, _) = self
                    .verify_fenced_notice_in_transaction(
                        membership.transaction(),
                        &plan,
                        &notice,
                        bytes,
                        1,
                        "PREPARE",
                    )
                    .await?;
                Ok::<_, Error>((plan, local, phase))
            }
            .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            let (plan, evidence, phase) = observed?;
            self.fence
                .recheck_drain_evidence(&evidence, &plan)
                .map_err(|_| Error::Unknown)?;
            Ok(AdvancedPrepareObservation {
                owner: Arc::clone(&self.owner),
                plan,
                evidence,
                phase,
            })
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        report("advanced_prepare_observe", started, result.is_ok());
        result
    }

    pub fn advanced_prepare_is_current(&self, observed: &AdvancedPrepareObservation) -> bool {
        Arc::ptr_eq(&self.owner, &observed.owner)
            && self
                .fence
                .recheck_drain_evidence(&observed.evidence, &observed.plan)
                .is_ok()
    }
}
