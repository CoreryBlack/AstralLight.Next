//! Canonical notifications for the independent session barrier.
//!
//! Delivery is a hint to reread the exact durable plan and participant; it is
//! neither source authorization, drain evidence, nor a durable node ACK.

use astral_types::unified_authorization::{AuthorizationId, FenceMembership, SessionFenceMaterial};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    envelope::{payload_digest, MessageEnvelope},
    unified_session_fence::SessionFenceContext,
};

pub const UNIFIED_SESSION_BARRIER_MESSAGE_TYPE: &str = "UNIFIED_SESSION_BARRIER";
pub const UNIFIED_SESSION_BARRIER_EXCHANGE: &str = "astral.unified.session.barrier.fanout";
const MAX_WIRE_BYTES: usize = 8192;
const SCHEMA_VERSION: i32 = 1;

mod subscription;
mod transport;
pub use crate::unified_session_fence::SessionFencePublishOutcome as SessionBarrierPublishOutcome;
pub use subscription::{
    declare_session_barrier_node, session_barrier_dead_queue_name, session_barrier_queue_name,
    LapinSessionBarrierSubscription, SessionBarrierBrokerDelivery,
};
pub use transport::{LapinSessionBarrierPublisher, SessionBarrierTransport};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionBarrierNoticeError {
    #[error("invalid session barrier notification facts")]
    InvalidFacts,
    #[error("session barrier notification is oversized or noncanonical")]
    InvalidWire,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionBarrierNoticePhase {
    Prepare,
    Published,
    Abort,
}

impl SessionBarrierNoticePhase {
    fn tag(self) -> u8 {
        match self {
            Self::Prepare => 1,
            Self::Published => 2,
            Self::Abort => 3,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionBarrierNoticePayload {
    pub cluster_id: AuthorizationId,
    pub database_fingerprint: [u8; 32],
    pub membership_generation: u64,
    pub membership_digest: [u8; 32],
    pub cluster_revision: u64,
    pub operation_id: AuthorizationId,
    pub plan_digest: [u8; 32],
    pub transition_generation: u64,
    pub phase: SessionBarrierNoticePhase,
}

impl SessionBarrierNoticePayload {
    fn validate(&self) -> Result<(), SessionBarrierNoticeError> {
        if [self.cluster_id, self.operation_id]
            .into_iter()
            .any(|id| id.as_bytes() == &[0; 16])
            || self.database_fingerprint == [0; 32]
            || self.membership_digest == [0; 32]
            || self.plan_digest == [0; 32]
            || [
                self.membership_generation,
                self.cluster_revision,
                self.transition_generation,
            ]
            .into_iter()
            .any(|value| value == 0 || value == u64::MAX)
        {
            return Err(SessionBarrierNoticeError::InvalidFacts);
        }
        Ok(())
    }

    fn message_id(&self) -> AuthorizationId {
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-session-barrier-message/1\0");
        hash.update(self.cluster_id.as_bytes());
        hash.update(self.membership_digest);
        hash.update(self.cluster_revision.to_be_bytes());
        hash.update(self.operation_id.as_bytes());
        hash.update(self.plan_digest);
        hash.update([self.phase.tag()]);
        hash.update(self.transition_generation.to_be_bytes());
        let digest = hash.finalize();
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        if id == [0; 16] {
            id[15] = 1;
        }
        AuthorizationId::from_bytes(id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedSessionBarrierNotice {
    envelope: MessageEnvelope,
    payload: SessionBarrierNoticePayload,
}

impl UnifiedSessionBarrierNotice {
    pub fn new(
        material: &SessionFenceMaterial,
        membership: &FenceMembership,
        cluster_revision: u64,
        phase: SessionBarrierNoticePhase,
        transition_generation: u64,
        context: &SessionFenceContext,
        recorded_at: i64,
    ) -> Result<Self, SessionBarrierNoticeError> {
        if material.database_fingerprint() != membership.database_fingerprint() {
            return Err(SessionBarrierNoticeError::InvalidFacts);
        }
        let payload = SessionBarrierNoticePayload {
            cluster_id: membership.cluster_id(),
            database_fingerprint: *membership.database_fingerprint(),
            membership_generation: membership.generation().get(),
            membership_digest: *membership.digest(),
            cluster_revision,
            operation_id: material.operation_id(),
            plan_digest: material
                .digest()
                .map_err(|_| SessionBarrierNoticeError::InvalidFacts)?,
            transition_generation,
            phase,
        };
        payload.validate()?;
        if recorded_at <= 0 {
            return Err(SessionBarrierNoticeError::InvalidFacts);
        }
        let created_at = OffsetDateTime::from_unix_timestamp(recorded_at)
            .map_err(|_| SessionBarrierNoticeError::InvalidFacts)?
            .format(&Rfc3339)
            .map_err(|_| SessionBarrierNoticeError::InvalidFacts)?;
        let value =
            serde_json::to_value(&payload).map_err(|_| SessionBarrierNoticeError::InvalidWire)?;
        let digest = payload_digest(&value).map_err(|_| SessionBarrierNoticeError::InvalidWire)?;
        let envelope = MessageEnvelope {
            message_id: payload.message_id().to_string(),
            operation_id: payload.operation_id.to_string(),
            message_type: UNIFIED_SESSION_BARRIER_MESSAGE_TYPE.into(),
            schema_version: SCHEMA_VERSION,
            tenant_id: None,
            origin_region: context.origin_region().to_string(),
            target_region: None,
            ordering_key: Some(format!("unified-session-barrier:{}", payload.operation_id)),
            trace_id: Some(context.trace_id().to_string()),
            created_at,
            expires_at: None,
            payload_sha256: digest,
            payload: value,
        };
        let notice = Self { envelope, payload };
        notice.validate()?;
        Ok(notice)
    }

    fn validate(&self) -> Result<(), SessionBarrierNoticeError> {
        self.envelope
            .validate()
            .map_err(|_| SessionBarrierNoticeError::InvalidWire)?;
        self.payload.validate()?;
        SessionFenceContext::new(
            self.envelope.origin_region.clone(),
            self.envelope
                .trace_id
                .clone()
                .ok_or(SessionBarrierNoticeError::InvalidFacts)?,
        )
        .map_err(|_| SessionBarrierNoticeError::InvalidFacts)?;
        let time = OffsetDateTime::parse(&self.envelope.created_at, &Rfc3339)
            .map_err(|_| SessionBarrierNoticeError::InvalidFacts)?;
        if self.envelope.message_id != self.payload.message_id().to_string()
            || self.envelope.operation_id != self.payload.operation_id.to_string()
            || self.envelope.message_type != UNIFIED_SESSION_BARRIER_MESSAGE_TYPE
            || self.envelope.schema_version != SCHEMA_VERSION
            || self.envelope.tenant_id.is_some()
            || self.envelope.target_region.is_some()
            || self.envelope.expires_at.is_some()
            || self.envelope.ordering_key.as_deref()
                != Some(format!("unified-session-barrier:{}", self.payload.operation_id).as_str())
            || time.unix_timestamp() <= 0
            || time
                .format(&Rfc3339)
                .map_err(|_| SessionBarrierNoticeError::InvalidFacts)?
                != self.envelope.created_at
            || serde_json::to_value(&self.payload)
                .map_err(|_| SessionBarrierNoticeError::InvalidWire)?
                != self.envelope.payload
        {
            return Err(SessionBarrierNoticeError::InvalidFacts);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, SessionBarrierNoticeError> {
        self.validate()?;
        let bytes = serde_json::to_vec(&self.envelope)
            .map_err(|_| SessionBarrierNoticeError::InvalidWire)?;
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(SessionBarrierNoticeError::InvalidWire);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SessionBarrierNoticeError> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(SessionBarrierNoticeError::InvalidWire);
        }
        let envelope: MessageEnvelope =
            serde_json::from_slice(bytes).map_err(|_| SessionBarrierNoticeError::InvalidWire)?;
        let payload = serde_json::from_value(envelope.payload.clone())
            .map_err(|_| SessionBarrierNoticeError::InvalidWire)?;
        let notice = Self { envelope, payload };
        if notice.encode()? != bytes {
            return Err(SessionBarrierNoticeError::InvalidWire);
        }
        Ok(notice)
    }

    pub fn message_id(&self) -> AuthorizationId {
        self.payload.message_id()
    }
    pub fn payload(&self) -> &SessionBarrierNoticePayload {
        &self.payload
    }
    pub fn context(&self) -> Result<SessionFenceContext, SessionBarrierNoticeError> {
        self.validate()?;
        SessionFenceContext::new(
            self.envelope.origin_region.clone(),
            self.envelope
                .trace_id
                .clone()
                .ok_or(SessionBarrierNoticeError::InvalidFacts)?,
        )
        .map_err(|_| SessionBarrierNoticeError::InvalidFacts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_types::unified_authorization::{FenceMember, SessionFenceKind};
    use std::num::NonZeroU64;

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
    }

    #[test]
    fn canonical_notice_is_bound_to_plan_cluster_and_phase() {
        let one = NonZeroU64::new(1).unwrap();
        let two = NonZeroU64::new(2).unwrap();
        let material = SessionFenceMaterial::prepare(
            id(1),
            [2; 32],
            SessionFenceKind::Refresh,
            id(3),
            id(4),
            id(5),
            id(6),
            id(7),
            id(8),
            id(7),
            id(8),
            one,
            two,
            one,
            two,
            None,
            None,
            None,
            vec![],
        )
        .unwrap();
        let membership = FenceMembership::prepare(
            id(9),
            [2; 32],
            one,
            [FenceMember::new(id(10), id(10), [11; 32]).unwrap()],
        )
        .unwrap();
        let context = SessionFenceContext::new("region-a".into(), "trace-a".into()).unwrap();
        let notice = UnifiedSessionBarrierNotice::new(
            &material,
            &membership,
            3,
            SessionBarrierNoticePhase::Prepare,
            1,
            &context,
            1_700_000_000,
        )
        .unwrap();
        let bytes = notice.encode().unwrap();
        assert_eq!(UnifiedSessionBarrierNotice::decode(&bytes).unwrap(), notice);
        let published = UnifiedSessionBarrierNotice::new(
            &material,
            &membership,
            3,
            SessionBarrierNoticePhase::Published,
            2,
            &context,
            1_700_000_000,
        )
        .unwrap();
        assert_ne!(notice.message_id(), published.message_id());
        let mut noncanonical = bytes.clone();
        noncanonical.push(b' ');
        assert!(UnifiedSessionBarrierNotice::decode(&noncanonical).is_err());
        let foreign = FenceMembership::prepare(
            id(9),
            [3; 32],
            one,
            [FenceMember::new(id(10), id(10), [11; 32]).unwrap()],
        )
        .unwrap();
        assert!(UnifiedSessionBarrierNotice::new(
            &material,
            &foreign,
            3,
            SessionBarrierNoticePhase::Prepare,
            1,
            &context,
            1_700_000_000
        )
        .is_err());
    }
}
