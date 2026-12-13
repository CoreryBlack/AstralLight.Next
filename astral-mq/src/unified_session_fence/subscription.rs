//! Durable, isolated Rabbit subscriptions for unified session fences.
use futures_util::StreamExt;
use lapin::{
    options::{
        BasicAckOptions, BasicConsumeOptions, BasicNackOptions, BasicQosOptions,
        ExchangeDeclareOptions, QueueBindOptions, QueueDeclareOptions,
    },
    types::{AMQPValue, FieldTable, LongString, ShortString},
    Channel, Connection, ExchangeKind,
};

use super::UNIFIED_SESSION_FENCE_EXCHANGE;
use crate::{config::NodeIdentity, error::MqError};

const DEAD_EXCHANGE: &str = "astral.unified.session.fence.dead";
const MAX_QUEUE_BYTES: i64 = 64 * 1024 * 1024;

/// Length-prefix the region so identities containing dots cannot collide.
pub fn session_fence_queue_name(identity: &NodeIdentity) -> String {
    format!(
        "astral.unified.session.fence.{}.{}.{}",
        identity.region().len(),
        identity.region(),
        identity.node()
    )
}

pub fn session_fence_dead_queue_name(identity: &NodeIdentity) -> String {
    format!(
        "astral.unified.session.fence.dead.{}.{}.{}",
        identity.region().len(),
        identity.region(),
        identity.node()
    )
}

/// Declare one durable queue and one dead-letter queue for the exact node.
/// Capacity exhaustion rejects publisher admission instead of dropping old
/// messages. Broker health and membership are not authorization proof.
pub async fn declare_session_fence_node(
    channel: &Channel,
    identity: &NodeIdentity,
) -> Result<(), MqError> {
    declare_fence_node(
        channel,
        UNIFIED_SESSION_FENCE_EXCHANGE,
        DEAD_EXCHANGE,
        &session_fence_queue_name(identity),
        &session_fence_dead_queue_name(identity),
    )
    .await
}

pub(crate) async fn declare_fence_node(
    channel: &Channel,
    exchange_name: &str,
    dead_exchange: &str,
    queue: &str,
    dead: &str,
) -> Result<(), MqError> {
    for (exchange, kind) in [
        (exchange_name, ExchangeKind::Fanout),
        (dead_exchange, ExchangeKind::Direct),
    ] {
        channel
            .exchange_declare(
                exchange.into(),
                kind,
                ExchangeDeclareOptions {
                    durable: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .map_err(|error| {
                MqError::Channel(format!("session fence exchange declare failed: {error}"))
            })?;
    }
    let mut args = FieldTable::default();
    args.insert(
        "x-dead-letter-exchange".into(),
        LongString::from(dead_exchange).into(),
    );
    args.insert(
        "x-dead-letter-routing-key".into(),
        LongString::from(dead).into(),
    );
    args.insert(
        "x-max-length-bytes".into(),
        AMQPValue::LongLongInt(MAX_QUEUE_BYTES),
    );
    args.insert(
        "x-overflow".into(),
        LongString::from("reject-publish").into(),
    );
    channel
        .queue_declare(
            queue.into(),
            QueueDeclareOptions {
                durable: true,
                ..Default::default()
            },
            args,
        )
        .await
        .map_err(|error| {
            MqError::Channel(format!("session fence queue declare failed: {error}"))
        })?;
    channel
        .queue_bind(
            queue.into(),
            exchange_name.into(),
            "".into(),
            QueueBindOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(|error| MqError::Channel(format!("session fence queue bind failed: {error}")))?;
    channel
        .queue_declare(
            dead.into(),
            QueueDeclareOptions {
                durable: true,
                ..Default::default()
            },
            FieldTable::default(),
        )
        .await
        .map_err(|error| {
            MqError::Channel(format!("session fence dead queue declare failed: {error}"))
        })?;
    channel
        .queue_bind(
            dead.into(),
            dead_exchange.into(),
            dead.into(),
            QueueBindOptions::default(),
            FieldTable::default(),
        )
        .await
        .map_err(|error| {
            MqError::Channel(format!("session fence dead queue bind failed: {error}"))
        })?;
    Ok(())
}

/// One consumer owns a configured node queue at a time. Runtime must separately
/// establish node ownership, reconnect policy and strict database read gates.
pub struct LapinSessionFenceSubscription {
    consumer: lapin::Consumer,
    channel: Channel,
}

impl LapinSessionFenceSubscription {
    pub async fn connect(
        connection: &Connection,
        identity: &NodeIdentity,
        prefetch: u16,
    ) -> Result<Self, MqError> {
        Self::connect_fence(
            connection,
            prefetch,
            UNIFIED_SESSION_FENCE_EXCHANGE,
            DEAD_EXCHANGE,
            &session_fence_queue_name(identity),
            &session_fence_dead_queue_name(identity),
        )
        .await
    }

    pub(crate) async fn connect_fence(
        connection: &Connection,
        prefetch: u16,
        exchange: &str,
        dead_exchange: &str,
        queue: &str,
        dead: &str,
    ) -> Result<Self, MqError> {
        if !(1..=64).contains(&prefetch) {
            return Err(MqError::Consume("invalid session fence prefetch".into()));
        }
        let channel = connection
            .create_channel()
            .await
            .map_err(|error| MqError::Channel(error.to_string()))?;
        declare_fence_node(&channel, exchange, dead_exchange, queue, dead).await?;
        channel
            .basic_qos(prefetch, BasicQosOptions { global: false })
            .await
            .map_err(|error| MqError::Channel(error.to_string()))?;
        let consumer = channel
            .basic_consume(
                queue.into(),
                "".into(),
                BasicConsumeOptions {
                    exclusive: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .map_err(|error| MqError::Consume(error.to_string()))?;
        Ok(Self { consumer, channel })
    }

    pub async fn next_delivery(&mut self) -> Option<Result<SessionFenceBrokerDelivery, MqError>> {
        match self.consumer.next().await {
            Some(Ok(delivery)) => Some(Ok(SessionFenceBrokerDelivery { delivery })),
            Some(Err(error)) => Some(Err(MqError::Consume(error.to_string()))),
            None => None,
        }
    }

    pub(crate) fn channel(&self) -> &Channel {
        &self.channel
    }

    pub(crate) fn channel_status(&self) -> lapin::ChannelStatus {
        self.channel.status().clone()
    }

    /// Close this channel so outstanding unacknowledged deliveries requeue.
    pub async fn close(self) -> Result<(), MqError> {
        self.channel
            .close(200, "session fence shutdown".into())
            .await
            .map_err(|error| MqError::Channel(error.to_string()))
    }
}

/// Broker delivery remains unacknowledged until its owner explicitly settles.
pub struct SessionFenceBrokerDelivery {
    delivery: lapin::message::Delivery,
}

impl SessionFenceBrokerDelivery {
    pub fn bytes(&self) -> &[u8] {
        &self.delivery.data
    }
    pub fn message_id(&self) -> Option<&str> {
        self.delivery
            .properties
            .message_id()
            .as_ref()
            .map(ShortString::as_str)
    }
    pub async fn ack(self) -> Result<(), MqError> {
        match self.delivery.ack(BasicAckOptions::default()).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(MqError::Consume(
                "session fence acknowledgement was not issued".into(),
            )),
            Err(error) => Err(MqError::Consume(error.to_string())),
        }
    }
    pub async fn nack(self, requeue: bool) -> Result<(), MqError> {
        match self
            .delivery
            .nack(BasicNackOptions {
                requeue,
                ..Default::default()
            })
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(MqError::Consume(
                "session fence negative acknowledgement was not issued".into(),
            )),
            Err(error) => Err(MqError::Consume(error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_queue_names_do_not_collapse_dotted_components() {
        let first = NodeIdentity::try_from_parts("a.b", "c").unwrap();
        let second = NodeIdentity::try_from_parts("a", "b.c").unwrap();
        assert_ne!(
            session_fence_queue_name(&first),
            session_fence_queue_name(&second)
        );
        assert_ne!(
            session_fence_dead_queue_name(&first),
            session_fence_dead_queue_name(&second)
        );
        let max = NodeIdentity::try_from_parts("r".repeat(64), "n".repeat(128)).unwrap();
        assert!(session_fence_queue_name(&max).len() <= 255);
        assert!(session_fence_dead_queue_name(&max).len() <= 255);
    }
}
