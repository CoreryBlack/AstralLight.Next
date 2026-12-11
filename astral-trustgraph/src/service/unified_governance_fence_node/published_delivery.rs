//! Bounded handoff of an unacknowledged PUBLISHED delivery.
//!
//! Candidate content is not a final APPLIED proof. The delivery is intentionally
//! retained unacknowledged until a future durable application owner exists.

use super::*;
use crate::service::unified_bootstrap_authority::UnifiedBootstrapSelfAuthority;
use astral_db::unified_content_mirror::{ContentMirrorLimits, ContentPublicationBudget};
use astral_db::unified_governance_fence::CandidateObservationReceipt;

/// Owns a broker delivery whose candidate content was compared, but whose
/// final durable application has not been proved. Dropping it isolates the node;
/// neither this value nor its contents permits acknowledgement or release.
pub struct PendingPublishedDelivery {
    delivery: Option<GovernanceFenceBrokerDelivery>,
    node: Arc<GovernanceFenceNode>,
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    content: PublishedNodeContent,
    requeued: bool,
}
impl PendingPublishedDelivery {
    pub fn content(&self) -> &PublishedNodeContent {
        &self.content
    }
    pub fn is_locally_current(&self) -> bool {
        self.node
            .published_content_is_locally_current(&self.authority, &self.content)
    }
    /// Signs only the current candidate observation; it is not APPLIED and
    /// does not settle this still-unacknowledged broker delivery.
    pub fn candidate_attestation(
        &self,
    ) -> Result<astral_types::unified_authorization::SignedCandidateContent, GovernanceFenceNodeError>
    {
        self.node
            .attest_candidate_content(&self.authority, &self.content)
    }

    pub fn prepare_candidate_observation(
        &self,
    ) -> Result<PreparedCandidateObservation, GovernanceFenceNodeError> {
        self.node
            .prepare_candidate_observation(&self.authority, &self.content)
    }

    /// Persist candidate evidence only; the original message remains unacked.
    pub async fn persist_candidate_observation(
        &self,
        prepared: &PreparedCandidateObservation,
        timeout: Duration,
    ) -> Result<CandidateObservationReceipt, GovernanceFenceNodeError> {
        self.node
            .persist_candidate_observation(&self.authority, &self.content, prepared, timeout)
            .await
    }

    /// Read back the original candidate identity without replaying a write.
    pub async fn reconcile_candidate_observation(
        &self,
        prepared: &PreparedCandidateObservation,
        timeout: Duration,
    ) -> Result<CandidateObservationReceipt, GovernanceFenceNodeError> {
        self.node
            .reconcile_candidate_observation(&self.authority, &self.content, prepared, timeout)
            .await
    }

    /// Explicitly return an unsettled delivery to the broker. This is not an
    /// ACK or permission to release a scope; callers must bound their retries.
    pub async fn requeue(mut self, timeout: Duration) -> Result<(), GovernanceFenceNodeError> {
        validate_timeout(timeout)?;
        if !self.is_locally_current() {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        let delivery = self
            .delivery
            .take()
            .ok_or(GovernanceFenceNodeError::Unknown)?;
        tokio::time::timeout(timeout, delivery.nack(true))
            .await
            .map_err(|_| GovernanceFenceNodeError::Unknown)?
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        if !self.is_locally_current() {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        self.requeued = true;
        Ok(())
    }
}
impl Drop for PendingPublishedDelivery {
    fn drop(&mut self) {
        if !self.requeued {
            let _ = self.node.fence.isolate();
        }
    }
}

struct PendingHandoffGuard<'a> {
    fence: &'a LocalRequestFence,
    transferred: bool,
}
impl Drop for PendingHandoffGuard<'_> {
    fn drop(&mut self) {
        if !self.transferred {
            let _ = self.fence.isolate();
        }
    }
}

impl GovernanceFenceNode {
    /// Verify and compare candidate content while retaining the original broker
    /// delivery. Error/cancellation isolates; success transfers responsibility
    /// for the still-unacknowledged delivery to the returned owner.
    pub(super) async fn begin_published_delivery(
        self: &Arc<Self>,
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        delivery: GovernanceFenceBrokerDelivery,
        limits: ContentMirrorLimits,
        budget: ContentPublicationBudget,
        timeout: Duration,
    ) -> Result<PendingPublishedDelivery, GovernanceFenceNodeError> {
        validate_timeout(timeout)?;
        if !self.matches_content_owner(&authority) {
            return Err(GovernanceFenceNodeError::Invalid);
        }
        let mut guard = PendingHandoffGuard {
            fence: &self.fence,
            transferred: false,
        };
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(GovernanceFenceNodeError::Invalid)?;
        let observed = tokio::time::timeout_at(
            deadline.into(),
            self.observe_published_message(delivery.bytes(), delivery.message_id(), timeout),
        )
        .await
        .unwrap_or(Err(GovernanceFenceNodeError::Unknown))?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(GovernanceFenceNodeError::Unknown)?;
        let content = self
            .apply_recovered_published_content(
                &authority,
                observed,
                crate::service::unified_bootstrap_authority::FenceContentBounds::new(
                    limits, budget,
                ),
                remaining,
            )
            .await?;
        if !self.published_content_is_locally_current(&authority, &content) {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        let pending = PendingPublishedDelivery {
            delivery: Some(delivery),
            node: Arc::clone(self),
            authority,
            content,
            requeued: false,
        };
        guard.transferred = true;
        Ok(pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serving_fence() -> LocalRequestFence {
        let fence = LocalRequestFence::new(8, 8).unwrap();
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        fence
    }

    #[test]
    fn interrupted_handoff_isolates_but_transferred_handoff_does_not() {
        let interrupted = serving_fence();
        drop(PendingHandoffGuard {
            fence: &interrupted,
            transferred: false,
        });
        assert_eq!(interrupted.is_isolated(), Ok(true));
        let transferred = serving_fence();
        drop(PendingHandoffGuard {
            fence: &transferred,
            transferred: true,
        });
        assert_eq!(transferred.is_isolated(), Ok(false));
    }
}
