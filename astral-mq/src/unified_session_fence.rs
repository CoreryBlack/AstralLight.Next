//! Stable wire representation of a committed unified session fence.
//!
//! This notification is neither authorization nor proof that a receiver has
//! applied the change. A receiver must re-read its authoritative session and
//! must not advance a trusted watermark from the message alone. The canonical
//! bytes are intended to be committed in the same outbox transaction as the
//! session change and subsequently sent without regeneration.

use astral_types::unified_authorization::AuthorizationId;
use serde::{Deserialize, Serialize};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::envelope::{payload_digest, MessageEnvelope};

pub const UNIFIED_SESSION_FENCE_MESSAGE_TYPE: &str = "UNIFIED_SESSION_FENCE";
pub const UNIFIED_SESSION_FENCE_EXCHANGE: &str = "astral.unified.session.fence.fanout";
const SCHEMA_VERSION: i32 = 2;
const MAX_WIRE_BYTES: usize = 4096;

pub(crate) mod subscription;
pub(crate) mod transport;
pub use subscription::{
    declare_session_fence_node, session_fence_dead_queue_name, session_fence_queue_name,
    LapinSessionFenceSubscription, SessionFenceBrokerDelivery,
};
pub use transport::{
    LapinSessionFencePublisher, SessionFencePublishOutcome, SessionFenceTransport,
};

/// Transport metadata comes from trusted service/request context, not a
/// client-controlled identity header. It never conveys authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionFenceContext {
    origin_region: String,
    trace_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionFenceError {
    #[error("invalid session fence identity, generation, time or transport context")]
    InvalidFacts,
    #[error("session fence message is oversized or not canonical")]
    InvalidWire,
}

impl SessionFenceContext {
    pub fn new(origin_region: String, trace_id: String) -> Result<Self, SessionFenceError> {
        if origin_region.is_empty()
            || origin_region.len() > 64
            || !origin_region
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
            || trace_id.is_empty()
            || trace_id.len() > 128
            || trace_id.trim() != trace_id
            || trace_id.chars().any(char::is_control)
        {
            return Err(SessionFenceError::InvalidFacts);
        }
        Ok(Self {
            origin_region,
            trace_id,
        })
    }

    pub fn origin_region(&self) -> &str {
        &self.origin_region
    }

    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }
}

/// The committed session operation that produced this fence. A switch moves
/// the session to another card; refresh and logout keep the card/tenant and
/// advance the session version/epoch (logout while revoking the family).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SessionFenceKind {
    CardSwitch,
    SessionRefresh,
    Logout,
}

impl SessionFenceKind {
    /// Canonical ASCII discriminator stored beside the committed rotation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CardSwitch => "SWITCH",
            Self::SessionRefresh => "REFRESH",
            Self::Logout => "LOGOUT",
        }
    }
}

/// Only version and identity metadata; no bearer credential or rule content.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedSessionFencePayload {
    pub kind: SessionFenceKind,
    pub user_id: AuthorizationId,
    pub identity_card_id: AuthorizationId,
    pub session_id: AuthorizationId,
    pub family_id: AuthorizationId,
    pub previous_user_card_id: AuthorizationId,
    pub previous_tenant_id: AuthorizationId,
    pub target_user_card_id: AuthorizationId,
    pub target_tenant_id: AuthorizationId,
    pub previous_session_version: u64,
    pub session_version: u64,
    pub previous_session_epoch: u64,
    pub session_epoch: u64,
}

impl UnifiedSessionFencePayload {
    fn validate(&self) -> Result<(), SessionFenceError> {
        if [
            self.user_id,
            self.identity_card_id,
            self.session_id,
            self.family_id,
            self.previous_user_card_id,
            self.previous_tenant_id,
            self.target_user_card_id,
            self.target_tenant_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || self.previous_session_version == 0
            || self.previous_session_epoch == 0
            || self.session_version == u64::MAX
            || self.session_epoch == u64::MAX
            || self.previous_session_version.checked_add(1) != Some(self.session_version)
            || self.previous_session_epoch.checked_add(1) != Some(self.session_epoch)
        {
            return Err(SessionFenceError::InvalidFacts);
        }
        match self.kind {
            SessionFenceKind::CardSwitch => {
                if self.previous_user_card_id == self.target_user_card_id {
                    return Err(SessionFenceError::InvalidFacts);
                }
            }
            SessionFenceKind::SessionRefresh | SessionFenceKind::Logout => {
                if self.previous_user_card_id != self.target_user_card_id
                    || self.previous_tenant_id != self.target_tenant_id
                {
                    return Err(SessionFenceError::InvalidFacts);
                }
            }
        }
        Ok(())
    }
}

/// A parsed, canonical notification. It proves no durable state or delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedSessionFence {
    envelope: MessageEnvelope,
    payload: UnifiedSessionFencePayload,
}

impl UnifiedSessionFence {
    /// Build exactly once from the source transaction's time and context.
    pub fn new(
        operation_id: AuthorizationId,
        payload: UnifiedSessionFencePayload,
        context: &SessionFenceContext,
        recorded_at: i64,
    ) -> Result<Self, SessionFenceError> {
        payload.validate()?;
        if operation_id.as_bytes() == &[0; 16] || recorded_at <= 0 {
            return Err(SessionFenceError::InvalidFacts);
        }
        let created_at = OffsetDateTime::from_unix_timestamp(recorded_at)
            .map_err(|_| SessionFenceError::InvalidFacts)?
            .format(&Rfc3339)
            .map_err(|_| SessionFenceError::InvalidFacts)?;
        let payload_value =
            serde_json::to_value(&payload).map_err(|_| SessionFenceError::InvalidWire)?;
        let digest = payload_digest(&payload_value).map_err(|_| SessionFenceError::InvalidWire)?;
        let envelope = MessageEnvelope {
            message_id: operation_id.to_string(),
            operation_id: operation_id.to_string(),
            message_type: UNIFIED_SESSION_FENCE_MESSAGE_TYPE.into(),
            schema_version: SCHEMA_VERSION,
            // The legacy envelope field is i64. UUID tenant identities are
            // carried and validated in the typed payload, never truncated.
            tenant_id: None,
            origin_region: context.origin_region.clone(),
            target_region: None,
            ordering_key: Some(format!("unified-session:{}", payload.session_id)),
            trace_id: Some(context.trace_id.clone()),
            created_at,
            expires_at: None,
            payload_sha256: digest,
            payload: payload_value,
        };
        let result = Self { envelope, payload };
        result.validate()?;
        Ok(result)
    }

    fn validate(&self) -> Result<(), SessionFenceError> {
        self.envelope
            .validate()
            .map_err(|_| SessionFenceError::InvalidWire)?;
        self.payload.validate()?;
        let operation: AuthorizationId = self
            .envelope
            .operation_id
            .parse()
            .map_err(|_| SessionFenceError::InvalidFacts)?;
        let context = SessionFenceContext::new(
            self.envelope.origin_region.clone(),
            self.envelope
                .trace_id
                .clone()
                .ok_or(SessionFenceError::InvalidFacts)?,
        )?;
        let time = OffsetDateTime::parse(&self.envelope.created_at, &Rfc3339)
            .map_err(|_| SessionFenceError::InvalidFacts)?;
        if operation.as_bytes() == &[0; 16]
            || self.envelope.message_id != self.envelope.operation_id
            || self.envelope.message_type != UNIFIED_SESSION_FENCE_MESSAGE_TYPE
            || self.envelope.schema_version != SCHEMA_VERSION
            || self.envelope.tenant_id.is_some()
            || self.envelope.target_region.is_some()
            || self.envelope.expires_at.is_some()
            || self.envelope.ordering_key.as_deref()
                != Some(format!("unified-session:{}", self.payload.session_id).as_str())
            || time.unix_timestamp() <= 0
            || time
                .format(&Rfc3339)
                .map_err(|_| SessionFenceError::InvalidFacts)?
                != self.envelope.created_at
            || serde_json::to_value(&self.payload).map_err(|_| SessionFenceError::InvalidWire)?
                != self.envelope.payload
            || context.origin_region != self.envelope.origin_region
        {
            return Err(SessionFenceError::InvalidFacts);
        }
        Ok(())
    }

    /// The returned bytes must be stored verbatim with the source transaction.
    pub fn encode(&self) -> Result<Vec<u8>, SessionFenceError> {
        self.validate()?;
        let bytes =
            serde_json::to_vec(&self.envelope).map_err(|_| SessionFenceError::InvalidWire)?;
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(SessionFenceError::InvalidWire);
        }
        Ok(bytes)
    }

    /// Reject unknown/duplicate fields, alternate encoding, malformed scope
    /// and payload changes by requiring exact canonical bytes on decode.
    pub fn decode(bytes: &[u8]) -> Result<Self, SessionFenceError> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(SessionFenceError::InvalidWire);
        }
        let envelope: MessageEnvelope =
            serde_json::from_slice(bytes).map_err(|_| SessionFenceError::InvalidWire)?;
        let payload: UnifiedSessionFencePayload = serde_json::from_value(envelope.payload.clone())
            .map_err(|_| SessionFenceError::InvalidWire)?;
        let result = Self { envelope, payload };
        if result.encode()? != bytes {
            return Err(SessionFenceError::InvalidWire);
        }
        Ok(result)
    }

    pub fn payload(&self) -> &UnifiedSessionFencePayload {
        &self.payload
    }
    pub fn operation_id(&self) -> Result<AuthorizationId, SessionFenceError> {
        self.envelope
            .operation_id
            .parse()
            .map_err(|_| SessionFenceError::InvalidFacts)
    }
    pub fn context(&self) -> Result<SessionFenceContext, SessionFenceError> {
        SessionFenceContext::new(
            self.envelope.origin_region.clone(),
            self.envelope
                .trace_id
                .clone()
                .ok_or(SessionFenceError::InvalidFacts)?,
        )
    }

    pub fn recorded_at(&self) -> Result<i64, SessionFenceError> {
        OffsetDateTime::parse(&self.envelope.created_at, &Rfc3339)
            .map(|time| time.unix_timestamp())
            .map_err(|_| SessionFenceError::InvalidFacts)
    }
}

#[cfg(test)]
mod tests;
