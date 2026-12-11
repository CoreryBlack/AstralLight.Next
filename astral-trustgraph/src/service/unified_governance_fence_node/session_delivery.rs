//! Settle one session PREPARE only after its durable FENCED acknowledgement.
//!
//! Any failure, timeout, cancellation or ACK error isolates the node so the
//! broker retains the message and recovery can reconcile the exact outcome.
use std::{time::Duration, time::Instant};

use astral_db::unified_governance_fence::SessionFenceVerifier;

use super::{validate_timeout, GovernanceFenceNode, GovernanceFenceNodeError};
use astral_mq::unified_governance_fence::GovernanceFenceBrokerDelivery;

struct UnsettledSessionDeliveryGuard<'a> {
    fence: &'a policy_engine::unified_request_fence::LocalRequestFence,
    acknowledged: bool,
}

impl Drop for UnsettledSessionDeliveryGuard<'_> {
    fn drop(&mut self) {
        if !self.acknowledged {
            let _ = self.fence.isolate();
        }
    }
}

impl GovernanceFenceNode {
    pub async fn consume_session_prepare_delivery(
        &self,
        verifier: &SessionFenceVerifier,
        delivery: GovernanceFenceBrokerDelivery,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        let mut guard = UnsettledSessionDeliveryGuard {
            fence: &self.fence,
            acknowledged: false,
        };
        validate_timeout(timeout)?;
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Invalid)?;
        let result = tokio::time::timeout(timeout, async {
            let prepared = self
                .prepare_session_message(verifier, delivery.bytes(), delivery.message_id(), timeout)
                .await?;
            self.persist_session_ack(&prepared, verifier, timeout)
                .await?;
            Ok(())
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        match result {
            Ok(()) => {
                let Some(remaining) = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|value| !value.is_zero())
                else {
                    let _ = self.fence.isolate();
                    return Err(Error::Unknown);
                };
                let acknowledged = tokio::time::timeout(remaining, delivery.ack()).await;
                if acknowledged.map_err(|_| Error::Unknown).is_err() {
                    let _ = self.fence.isolate();
                    return Err(Error::Unknown);
                }
                guard.acknowledged = true;
                Ok(())
            }
            Err(error) => {
                let _ = self.fence.isolate();
                Err(error)
            }
        }
    }
}
