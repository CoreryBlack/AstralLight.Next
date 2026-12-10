//! Separate credential-fence queues using the shared durable-node transport.

use lapin::{Channel, Connection};

use crate::{
    config::NodeIdentity,
    error::MqError,
    unified_session_fence::{
        subscription::declare_fence_node, LapinSessionFenceSubscription, SessionFenceBrokerDelivery,
    },
};

use super::UNIFIED_CREDENTIAL_FENCE_EXCHANGE;

const DEAD_EXCHANGE: &str = "astral.unified.credential.fence.dead";

pub type CredentialFenceBrokerDelivery = SessionFenceBrokerDelivery;

pub fn credential_fence_queue_name(identity: &NodeIdentity) -> String {
    format!(
        "astral.unified.credential.fence.{}.{}.{}",
        identity.region().len(),
        identity.region(),
        identity.node()
    )
}

pub fn credential_fence_dead_queue_name(identity: &NodeIdentity) -> String {
    format!(
        "astral.unified.credential.fence.dead.{}.{}.{}",
        identity.region().len(),
        identity.region(),
        identity.node()
    )
}

pub async fn declare_credential_fence_node(
    channel: &Channel,
    identity: &NodeIdentity,
) -> Result<(), MqError> {
    declare_fence_node(
        channel,
        UNIFIED_CREDENTIAL_FENCE_EXCHANGE,
        DEAD_EXCHANGE,
        &credential_fence_queue_name(identity),
        &credential_fence_dead_queue_name(identity),
    )
    .await
}

pub struct LapinCredentialFenceSubscription {
    inner: LapinSessionFenceSubscription,
}

impl LapinCredentialFenceSubscription {
    pub async fn connect(
        connection: &Connection,
        identity: &NodeIdentity,
        prefetch: u16,
    ) -> Result<Self, MqError> {
        let inner = LapinSessionFenceSubscription::connect_fence(
            connection,
            prefetch,
            UNIFIED_CREDENTIAL_FENCE_EXCHANGE,
            DEAD_EXCHANGE,
            &credential_fence_queue_name(identity),
            &credential_fence_dead_queue_name(identity),
        )
        .await?;
        Ok(Self { inner })
    }

    pub async fn next_delivery(
        &mut self,
    ) -> Option<Result<CredentialFenceBrokerDelivery, MqError>> {
        self.inner.next_delivery().await
    }

    pub async fn close(self) -> Result<(), MqError> {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_queues_are_distinct_and_bounded() {
        let first = NodeIdentity::try_from_parts("a.b", "c").unwrap();
        let second = NodeIdentity::try_from_parts("a", "b.c").unwrap();
        assert_ne!(
            credential_fence_queue_name(&first),
            credential_fence_queue_name(&second)
        );
        assert_ne!(
            credential_fence_dead_queue_name(&first),
            credential_fence_dead_queue_name(&second)
        );
        let max = NodeIdentity::try_from_parts("r".repeat(64), "n".repeat(128)).unwrap();
        assert!(credential_fence_queue_name(&max).len() <= 255);
        assert!(credential_fence_dead_queue_name(&max).len() <= 255);
    }
}
