//! Settle one session PREPARE only after its durable FENCED acknowledgement.
//!
//! Any failure, timeout, cancellation or ACK error isolates the node so the
//! recovery can reconcile the exact outcome even when the broker reply is lost.
use super::{GovernanceFenceNode, GovernanceFenceNodeError, UnsettledDeliveryGuard};
use astral_db::unified_governance_fence::SessionFenceVerifier;
use astral_mq::unified_governance_fence::GovernanceFenceBrokerDelivery;
use std::time::{Duration, Instant};

impl GovernanceFenceNode {
    pub async fn consume_session_prepare_delivery(
        &self,
        verifier: &SessionFenceVerifier,
        delivery: GovernanceFenceBrokerDelivery,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        let guard = UnsettledDeliveryGuard::begin(&self.fence, timeout)?;
        let started = Instant::now();
        let mut stage = "observe";
        let result = tokio::time::timeout_at(guard.deadline.into(), async {
            let prepared = self
                .prepare_session_message(verifier, delivery.bytes(), delivery.message_id(), timeout)
                .await?;
            stage = "persist";
            self.persist_session_ack(&prepared, verifier, timeout)
                .await?;
            Ok(())
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        if let Err(error) = &result {
            tracing::error!(
                ?error,
                stage,
                elapsed_ms = started.elapsed().as_millis(),
                "session PREPARE delivery failed"
            );
        }
        result?;
        guard.acknowledge(delivery.ack(), || Ok(())).await
    }
}
