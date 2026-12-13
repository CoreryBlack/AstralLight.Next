//! Bounded, durable per-node queues. Queue ownership is not membership proof.

use super::UNIFIED_GOVERNANCE_FENCE_EXCHANGE;
use crate::{
    config::NodeIdentity,
    error::MqError,
    unified_session_fence::{
        subscription::declare_fence_node, LapinSessionFenceSubscription, SessionFenceBrokerDelivery,
    },
};
use lapin::{Channel, Connection};

const DEAD_EXCHANGE: &str = "astral.unified.governance.fence.dead";
pub type GovernanceFenceBrokerDelivery = SessionFenceBrokerDelivery;

pub fn governance_fence_queue_name(identity: &NodeIdentity) -> String {
    format!(
        "astral.unified.governance.fence.{}.{}.{}",
        identity.region().len(),
        identity.region(),
        identity.node()
    )
}

pub fn governance_fence_dead_queue_name(identity: &NodeIdentity) -> String {
    format!(
        "astral.unified.governance.fence.dead.{}.{}.{}",
        identity.region().len(),
        identity.region(),
        identity.node()
    )
}

pub async fn declare_governance_fence_node(
    channel: &Channel,
    identity: &NodeIdentity,
) -> Result<(), MqError> {
    declare_fence_node(
        channel,
        UNIFIED_GOVERNANCE_FENCE_EXCHANGE,
        DEAD_EXCHANGE,
        &governance_fence_queue_name(identity),
        &governance_fence_dead_queue_name(identity),
    )
    .await
}

pub struct LapinGovernanceFenceSubscription {
    inner: LapinSessionFenceSubscription,
}

impl LapinGovernanceFenceSubscription {
    pub async fn connect(
        connection: &Connection,
        identity: &NodeIdentity,
        prefetch: u16,
    ) -> Result<Self, MqError> {
        let inner = LapinSessionFenceSubscription::connect_fence(
            connection,
            prefetch,
            UNIFIED_GOVERNANCE_FENCE_EXCHANGE,
            DEAD_EXCHANGE,
            &governance_fence_queue_name(identity),
            &governance_fence_dead_queue_name(identity),
        )
        .await?;
        Ok(Self { inner })
    }

    /// Bind the same durable queue before the mixed node starts recovery.
    pub async fn bind_session_barriers(&self, identity: &NodeIdentity) -> Result<(), MqError> {
        declare_fence_node(
            self.inner.channel(),
            crate::unified_session_barrier::UNIFIED_SESSION_BARRIER_EXCHANGE,
            DEAD_EXCHANGE,
            &governance_fence_queue_name(identity),
            &governance_fence_dead_queue_name(identity),
        )
        .await
    }

    pub async fn next_delivery(
        &mut self,
    ) -> Option<Result<GovernanceFenceBrokerDelivery, MqError>> {
        self.inner.next_delivery().await
    }

    /// A transport observation only; it is not node readiness or proof that
    /// an undetected network partition has not occurred.
    pub fn channel_status(&self) -> lapin::ChannelStatus {
        self.inner.channel_status()
    }

    pub async fn close(self) -> Result<(), MqError> {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queues_are_unambiguous_and_fit_broker_limits() {
        let first = NodeIdentity::try_from_parts("a.b", "c").unwrap();
        let second = NodeIdentity::try_from_parts("a", "b.c").unwrap();
        assert_ne!(
            governance_fence_queue_name(&first),
            governance_fence_queue_name(&second)
        );
        assert_ne!(
            governance_fence_dead_queue_name(&first),
            governance_fence_dead_queue_name(&second)
        );
        let max = NodeIdentity::try_from_parts("r".repeat(64), "n".repeat(128)).unwrap();
        assert!(governance_fence_queue_name(&max).len() <= 255);
        assert!(governance_fence_dead_queue_name(&max).len() <= 255);
    }
}
