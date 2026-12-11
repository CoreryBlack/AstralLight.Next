//! Mandatory persistent publication; broker confirmation is not node proof.
use async_trait::async_trait;
use lapin::{options::ExchangeDeclareOptions, types::FieldTable, Channel, ExchangeKind};

use super::{
    SessionBarrierPublishOutcome, UnifiedSessionBarrierNotice, UNIFIED_SESSION_BARRIER_EXCHANGE,
};
use crate::{error::MqError, unified_session_fence::transport::publish_fence_bytes};

#[async_trait]
pub trait SessionBarrierTransport: Send + Sync {
    async fn publish_canonical(&self, bytes: &[u8]) -> SessionBarrierPublishOutcome;
}

pub struct LapinSessionBarrierPublisher {
    channel: Channel,
}

impl LapinSessionBarrierPublisher {
    pub async fn new(channel: Channel) -> Result<Self, MqError> {
        crate::producer::Producer::enable_confirms(&channel).await?;
        channel
            .exchange_declare(
                UNIFIED_SESSION_BARRIER_EXCHANGE.into(),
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
                    "session barrier exchange declaration failed: {error}"
                ))
            })?;
        Ok(Self { channel })
    }

    pub fn channel_connected(&self) -> bool {
        self.channel.status().connected()
    }
}

#[async_trait]
impl SessionBarrierTransport for LapinSessionBarrierPublisher {
    async fn publish_canonical(&self, bytes: &[u8]) -> SessionBarrierPublishOutcome {
        let Ok(notice) = UnifiedSessionBarrierNotice::decode(bytes) else {
            return SessionBarrierPublishOutcome::Unknown;
        };
        publish_fence_bytes(
            &self.channel,
            UNIFIED_SESSION_BARRIER_EXCHANGE,
            notice.message_id(),
            bytes,
        )
        .await
    }
}
