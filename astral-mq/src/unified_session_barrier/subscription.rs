//! Durable per-node queues; existence is not membership or readiness proof.
use super::UNIFIED_SESSION_BARRIER_EXCHANGE;
use crate::{
    config::NodeIdentity,
    error::MqError,
    unified_session_fence::{
        subscription::declare_fence_node, LapinSessionFenceSubscription, SessionFenceBrokerDelivery,
    },
};
use lapin::{Channel, Connection};

const DEAD_EXCHANGE: &str = "astral.unified.session.barrier.dead";
pub type SessionBarrierBrokerDelivery = SessionFenceBrokerDelivery;

pub fn session_barrier_queue_name(identity: &NodeIdentity) -> String {
    format!(
        "astral.unified.session.barrier.{}.{}.{}",
        identity.region().len(),
        identity.region(),
        identity.node()
    )
}
pub fn session_barrier_dead_queue_name(identity: &NodeIdentity) -> String {
    format!(
        "astral.unified.session.barrier.dead.{}.{}.{}",
        identity.region().len(),
        identity.region(),
        identity.node()
    )
}
pub async fn declare_session_barrier_node(
    channel: &Channel,
    identity: &NodeIdentity,
) -> Result<(), MqError> {
    declare_fence_node(
        channel,
        UNIFIED_SESSION_BARRIER_EXCHANGE,
        DEAD_EXCHANGE,
        &session_barrier_queue_name(identity),
        &session_barrier_dead_queue_name(identity),
    )
    .await
}

pub struct LapinSessionBarrierSubscription {
    inner: LapinSessionFenceSubscription,
}
impl LapinSessionBarrierSubscription {
    pub async fn connect(
        connection: &Connection,
        identity: &NodeIdentity,
        prefetch: u16,
    ) -> Result<Self, MqError> {
        let inner = LapinSessionFenceSubscription::connect_fence(
            connection,
            prefetch,
            UNIFIED_SESSION_BARRIER_EXCHANGE,
            DEAD_EXCHANGE,
            &session_barrier_queue_name(identity),
            &session_barrier_dead_queue_name(identity),
        )
        .await?;
        Ok(Self { inner })
    }
    pub async fn next_delivery(&mut self) -> Option<Result<SessionBarrierBrokerDelivery, MqError>> {
        self.inner.next_delivery().await
    }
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
    fn node_queues_are_unambiguous_and_bounded() {
        let first = NodeIdentity::try_from_parts("a.b", "c").unwrap();
        let second = NodeIdentity::try_from_parts("a", "b.c").unwrap();
        assert_ne!(
            session_barrier_queue_name(&first),
            session_barrier_queue_name(&second)
        );
        assert_ne!(
            session_barrier_dead_queue_name(&first),
            session_barrier_dead_queue_name(&second)
        );
        let max = NodeIdentity::try_from_parts("r".repeat(64), "n".repeat(128)).unwrap();
        assert!(session_barrier_queue_name(&max).len() <= 255);
        assert!(session_barrier_dead_queue_name(&max).len() <= 255);
    }
}
