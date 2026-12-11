//! Persistent mandatory broker publication; broker ACK is not node proof.

use async_trait::async_trait;
use lapin::{options::ExchangeDeclareOptions, types::FieldTable, Channel, ExchangeKind};

use super::{
    GovernanceFencePublishOutcome, UnifiedGovernanceFenceNotice, UNIFIED_GOVERNANCE_FENCE_EXCHANGE,
};
use crate::{error::MqError, unified_session_fence::transport::publish_fence_bytes};

#[async_trait]
pub trait GovernanceFenceTransport: Send + Sync {
    async fn publish_canonical(&self, bytes: &[u8]) -> GovernanceFencePublishOutcome;
}

pub struct LapinGovernanceFencePublisher {
    channel: Channel,
}

impl LapinGovernanceFencePublisher {
    pub async fn new(channel: Channel) -> Result<Self, MqError> {
        crate::producer::Producer::enable_confirms(&channel).await?;
        channel
            .exchange_declare(
                UNIFIED_GOVERNANCE_FENCE_EXCHANGE.into(),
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
                    "governance fence exchange declaration failed: {error}"
                ))
            })?;
        Ok(Self { channel })
    }

    pub fn channel_connected(&self) -> bool {
        self.channel.status().connected()
    }
}

#[async_trait]
impl GovernanceFenceTransport for LapinGovernanceFencePublisher {
    async fn publish_canonical(&self, bytes: &[u8]) -> GovernanceFencePublishOutcome {
        let Ok(notice) = UnifiedGovernanceFenceNotice::decode(bytes) else {
            return GovernanceFencePublishOutcome::Unknown;
        };
        publish_fence_bytes(
            &self.channel,
            UNIFIED_GOVERNANCE_FENCE_EXCHANGE,
            notice.message_id(),
            bytes,
        )
        .await
    }
}
