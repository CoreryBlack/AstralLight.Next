//! Canonical credential-wide invalidation candidate.
//!
//! These bytes are not an authorization, delivery receipt, or durable proof.
//! A runtime must store them atomically with the original credential source,
//! verify that source at each receiver, and apply only local deny acceleration.

use astral_types::unified_authorization::AuthorizationId;
use serde::{Deserialize, Serialize};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    envelope::{payload_digest, MessageEnvelope},
    unified_session_fence::SessionFenceContext,
};

pub const UNIFIED_CREDENTIAL_FENCE_MESSAGE_TYPE: &str = "UNIFIED_CREDENTIAL_FENCE";
pub const UNIFIED_CREDENTIAL_FENCE_EXCHANGE: &str = "astral.unified.credential.fence.fanout";
pub const MAX_CREDENTIAL_FENCE_SESSIONS: usize = 1024;
pub const MAX_CREDENTIAL_FENCE_WIRE_BYTES: usize = 64 * 1024;
const SCHEMA_VERSION: i32 = 1;

mod subscription;
mod transport;
pub use crate::unified_session_fence::SessionFencePublishOutcome as CredentialFencePublishOutcome;
pub use subscription::{
    credential_fence_dead_queue_name, credential_fence_queue_name, declare_credential_fence_node,
    CredentialFenceBrokerDelivery, LapinCredentialFenceSubscription,
};
pub use transport::{CredentialFenceTransport, LapinCredentialFencePublisher};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CredentialFenceError {
    #[error("invalid credential fence identity, generation, sessions or time")]
    InvalidFacts,
    #[error("credential fence message is oversized or not canonical")]
    InvalidWire,
}

/// Exact session identities observed under the credential owner's transaction.
/// The sequence must be complete, strictly sorted and contain no duplicates.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedCredentialFencePayload {
    pub user_id: AuthorizationId,
    pub credential_id: AuthorizationId,
    pub previous_generation: u64,
    pub generation: u64,
    pub session_ids: Vec<AuthorizationId>,
}

impl UnifiedCredentialFencePayload {
    fn validate(&self) -> Result<(), CredentialFenceError> {
        if [self.user_id, self.credential_id]
            .into_iter()
            .any(|id| id.as_bytes() == &[0; 16])
            || self.previous_generation == 0
            || self.generation == u64::MAX
            || self.previous_generation.checked_add(1) != Some(self.generation)
            || self.session_ids.is_empty()
            || self.session_ids.len() > MAX_CREDENTIAL_FENCE_SESSIONS
            || self.session_ids.iter().any(|id| id.as_bytes() == &[0; 16])
            || self
                .session_ids
                .windows(2)
                .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
        {
            return Err(CredentialFenceError::InvalidFacts);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedCredentialFence {
    envelope: MessageEnvelope,
    payload: UnifiedCredentialFencePayload,
}

impl UnifiedCredentialFence {
    pub fn new(
        operation_id: AuthorizationId,
        payload: UnifiedCredentialFencePayload,
        context: &SessionFenceContext,
        recorded_at: i64,
    ) -> Result<Self, CredentialFenceError> {
        payload.validate()?;
        if operation_id.as_bytes() == &[0; 16] || recorded_at <= 0 {
            return Err(CredentialFenceError::InvalidFacts);
        }
        let created_at = OffsetDateTime::from_unix_timestamp(recorded_at)
            .map_err(|_| CredentialFenceError::InvalidFacts)?
            .format(&Rfc3339)
            .map_err(|_| CredentialFenceError::InvalidFacts)?;
        let value =
            serde_json::to_value(&payload).map_err(|_| CredentialFenceError::InvalidWire)?;
        let digest = payload_digest(&value).map_err(|_| CredentialFenceError::InvalidWire)?;
        let envelope = MessageEnvelope {
            message_id: operation_id.to_string(),
            operation_id: operation_id.to_string(),
            message_type: UNIFIED_CREDENTIAL_FENCE_MESSAGE_TYPE.into(),
            schema_version: SCHEMA_VERSION,
            tenant_id: None,
            origin_region: context.origin_region().into(),
            target_region: None,
            ordering_key: Some(format!("unified-credential:{}", payload.credential_id)),
            trace_id: Some(context.trace_id().into()),
            created_at,
            expires_at: None,
            payload_sha256: digest,
            payload: value,
        };
        let result = Self { envelope, payload };
        result.validate()?;
        Ok(result)
    }

    fn validate(&self) -> Result<(), CredentialFenceError> {
        self.envelope
            .validate()
            .map_err(|_| CredentialFenceError::InvalidWire)?;
        self.payload.validate()?;
        let operation: AuthorizationId = self
            .envelope
            .operation_id
            .parse()
            .map_err(|_| CredentialFenceError::InvalidFacts)?;
        SessionFenceContext::new(
            self.envelope.origin_region.clone(),
            self.envelope
                .trace_id
                .clone()
                .ok_or(CredentialFenceError::InvalidFacts)?,
        )
        .map_err(|_| CredentialFenceError::InvalidFacts)?;
        let time = OffsetDateTime::parse(&self.envelope.created_at, &Rfc3339)
            .map_err(|_| CredentialFenceError::InvalidFacts)?;
        if operation.as_bytes() == &[0; 16]
            || operation.to_string() != self.envelope.operation_id
            || self.envelope.message_id != self.envelope.operation_id
            || self.envelope.message_type != UNIFIED_CREDENTIAL_FENCE_MESSAGE_TYPE
            || self.envelope.schema_version != SCHEMA_VERSION
            || self.envelope.tenant_id.is_some()
            || self.envelope.target_region.is_some()
            || self.envelope.expires_at.is_some()
            || self.envelope.ordering_key.as_deref()
                != Some(format!("unified-credential:{}", self.payload.credential_id).as_str())
            || time.unix_timestamp() <= 0
            || time
                .format(&Rfc3339)
                .map_err(|_| CredentialFenceError::InvalidFacts)?
                != self.envelope.created_at
            || serde_json::to_value(&self.payload).map_err(|_| CredentialFenceError::InvalidWire)?
                != self.envelope.payload
        {
            return Err(CredentialFenceError::InvalidFacts);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, CredentialFenceError> {
        self.validate()?;
        let bytes =
            serde_json::to_vec(&self.envelope).map_err(|_| CredentialFenceError::InvalidWire)?;
        if bytes.len() > MAX_CREDENTIAL_FENCE_WIRE_BYTES {
            return Err(CredentialFenceError::InvalidWire);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CredentialFenceError> {
        if bytes.len() > MAX_CREDENTIAL_FENCE_WIRE_BYTES {
            return Err(CredentialFenceError::InvalidWire);
        }
        let envelope: MessageEnvelope =
            serde_json::from_slice(bytes).map_err(|_| CredentialFenceError::InvalidWire)?;
        let payload: UnifiedCredentialFencePayload =
            serde_json::from_value(envelope.payload.clone())
                .map_err(|_| CredentialFenceError::InvalidWire)?;
        let result = Self { envelope, payload };
        if result.encode()? != bytes {
            return Err(CredentialFenceError::InvalidWire);
        }
        Ok(result)
    }

    pub fn payload(&self) -> &UnifiedCredentialFencePayload {
        &self.payload
    }

    pub fn operation_id(&self) -> Result<AuthorizationId, CredentialFenceError> {
        self.envelope
            .operation_id
            .parse()
            .map_err(|_| CredentialFenceError::InvalidFacts)
    }

    pub fn context(&self) -> Result<SessionFenceContext, CredentialFenceError> {
        SessionFenceContext::new(
            self.envelope.origin_region.clone(),
            self.envelope
                .trace_id
                .clone()
                .ok_or(CredentialFenceError::InvalidFacts)?,
        )
        .map_err(|_| CredentialFenceError::InvalidFacts)
    }

    pub fn recorded_at(&self) -> Result<i64, CredentialFenceError> {
        OffsetDateTime::parse(&self.envelope.created_at, &Rfc3339)
            .map(|time| time.unix_timestamp())
            .map_err(|_| CredentialFenceError::InvalidFacts)
    }
}

#[cfg(test)]
mod tests;
