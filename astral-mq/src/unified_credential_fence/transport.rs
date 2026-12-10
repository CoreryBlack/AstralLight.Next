//! Broker admission for credential fences, not node application proof.

use async_trait::async_trait;
use lapin::{options::ExchangeDeclareOptions, types::FieldTable, Channel, ExchangeKind};

use crate::{error::MqError, unified_session_fence::transport::publish_fence_bytes};

use super::{
    CredentialFencePublishOutcome, UnifiedCredentialFence, UNIFIED_CREDENTIAL_FENCE_EXCHANGE,
};

#[async_trait]
pub trait CredentialFenceTransport: Send + Sync {
    async fn publish_canonical(&self, bytes: &[u8]) -> CredentialFencePublishOutcome;
}

pub struct LapinCredentialFencePublisher {
    channel: Channel,
}

impl LapinCredentialFencePublisher {
    pub async fn new(channel: Channel) -> Result<Self, MqError> {
        crate::producer::Producer::enable_confirms(&channel).await?;
        channel
            .exchange_declare(
                UNIFIED_CREDENTIAL_FENCE_EXCHANGE.into(),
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
                    "credential fence exchange declaration failed: {error}"
                ))
            })?;
        Ok(Self { channel })
    }

    pub fn channel_connected(&self) -> bool {
        self.channel.status().connected()
    }
}

#[async_trait]
impl CredentialFenceTransport for LapinCredentialFencePublisher {
    async fn publish_canonical(&self, bytes: &[u8]) -> CredentialFencePublishOutcome {
        let Ok(event) = UnifiedCredentialFence::decode(bytes) else {
            return CredentialFencePublishOutcome::Unknown;
        };
        let Ok(operation_id) = event.operation_id() else {
            return CredentialFencePublishOutcome::Unknown;
        };
        publish_fence_bytes(
            &self.channel,
            UNIFIED_CREDENTIAL_FENCE_EXCHANGE,
            operation_id,
            bytes,
        )
        .await
    }
}
