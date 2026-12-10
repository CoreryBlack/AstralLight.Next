//! Broker admission only. This module cannot prove delivery to any node.
use astral_types::unified_authorization::AuthorizationId;
use async_trait::async_trait;
use lapin::{
    options::{BasicPublishOptions, ExchangeDeclareOptions},
    types::{FieldTable, ShortString},
    BasicProperties, Channel, Confirmation, ExchangeKind,
};

use super::{UnifiedSessionFence, UNIFIED_SESSION_FENCE_EXCHANGE};
use crate::error::MqError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionFencePublishOutcome {
    /// Persistent mandatory publication received an ACK without a return.
    Confirmed,
    /// ACK returned the message because no queue was bound to the exchange.
    Unroutable,
    /// Broker admission is unknown. Do not automatically retry.
    Unknown,
}

/// Implementations must never classify an ambiguous broker outcome as a
/// definite failure. A successful outcome proves broker admission only.
#[async_trait]
pub trait SessionFenceTransport: Send + Sync {
    async fn publish_canonical(&self, bytes: &[u8]) -> SessionFencePublishOutcome;
}

/// Dedicated exchange prevents older V6 consumers from interpreting UUID
/// session fences as their integer-identity invalidation messages.
pub struct LapinSessionFencePublisher {
    channel: Channel,
}

impl LapinSessionFencePublisher {
    /// Declare only the durable exchange and enable confirms. Runtime node
    /// owners must separately declare durable per-node queues and consumers.
    pub async fn new(channel: Channel) -> Result<Self, MqError> {
        crate::producer::Producer::enable_confirms(&channel).await?;
        channel
            .exchange_declare(
                UNIFIED_SESSION_FENCE_EXCHANGE.into(),
                ExchangeKind::Fanout,
                ExchangeDeclareOptions {
                    durable: true,
                    ..Default::default()
                },
                FieldTable::default(),
            )
            .await
            .map_err(|error| {
                MqError::Channel(format!(
                    "session fence exchange declaration failed: {error}"
                ))
            })?;
        Ok(Self { channel })
    }

    /// Local channel state only; it does not establish queue membership,
    /// broker durability, node delivery, or authorization freshness.
    pub fn channel_connected(&self) -> bool {
        self.channel.status().connected()
    }
}

#[async_trait]
impl SessionFenceTransport for LapinSessionFencePublisher {
    async fn publish_canonical(&self, bytes: &[u8]) -> SessionFencePublishOutcome {
        let Ok(event) = UnifiedSessionFence::decode(bytes) else {
            return SessionFencePublishOutcome::Unknown;
        };
        let Ok(operation_id) = event.operation_id() else {
            return SessionFencePublishOutcome::Unknown;
        };
        publish_fence_bytes(
            &self.channel,
            UNIFIED_SESSION_FENCE_EXCHANGE,
            operation_id,
            bytes,
        )
        .await
    }
}

pub(crate) async fn publish_fence_bytes(
    channel: &Channel,
    exchange: &str,
    operation_id: AuthorizationId,
    bytes: &[u8],
) -> SessionFencePublishOutcome {
    let properties = BasicProperties::default()
        .with_delivery_mode(2)
        .with_content_type("application/json".into())
        .with_message_id(ShortString::from(operation_id.to_string()));
    let publish = channel
        .basic_publish(
            exchange.into(),
            "".into(),
            BasicPublishOptions {
                mandatory: true,
                ..Default::default()
            },
            bytes,
            properties,
        )
        .await;
    match publish {
        Ok(confirm) => match confirm.await {
            Ok(Confirmation::Ack(None)) => SessionFencePublishOutcome::Confirmed,
            Ok(Confirmation::Ack(Some(_))) => SessionFencePublishOutcome::Unroutable,
            // NACK may follow partial fanout, and NotRequested may already
            // have reached a queue; both remain unknown without inbox proof.
            _ => SessionFencePublishOutcome::Unknown,
        },
        Err(_) => SessionFencePublishOutcome::Unknown,
    }
}
