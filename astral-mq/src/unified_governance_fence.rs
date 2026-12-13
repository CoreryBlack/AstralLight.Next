//! Canonical notification of a durable governance barrier transition.
//!
//! PUBLISHED carries signed edits checked against the durable barrier. It cannot
//! prove policy admission, node membership, request drain, source COMMIT or
//! local/database equality. The owner must persist the exact encoded bytes in
//! its outbox transaction and reconcile uncertain delivery by stable message ID.

use astral_types::unified_authorization::{AuthorizationId, FencePlan, SignedRuleDelta};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    envelope::{payload_digest, MessageEnvelope},
    unified_session_fence::SessionFenceContext,
};

pub const UNIFIED_GOVERNANCE_FENCE_MESSAGE_TYPE: &str = "UNIFIED_GOVERNANCE_FENCE";
pub const UNIFIED_GOVERNANCE_FENCE_EXCHANGE: &str = "astral.unified.governance.fence.fanout";
const MAX_WIRE_BYTES: usize = 8 * 1024 * 1024;
const SCHEMA_VERSION: i32 = 2;

mod subscription;
mod transport;
pub use crate::unified_session_fence::SessionFencePublishOutcome as GovernanceFencePublishOutcome;
pub use subscription::{
    declare_governance_fence_node, governance_fence_dead_queue_name, governance_fence_queue_name,
    GovernanceFenceBrokerDelivery, LapinGovernanceFenceSubscription,
};
pub use transport::{GovernanceFenceTransport, LapinGovernanceFencePublisher};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GovernanceFenceNoticeError {
    #[error("invalid governance fence notification facts")]
    InvalidFacts,
    #[error("governance fence notification is oversized or noncanonical")]
    InvalidWire,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GovernanceFenceNoticePhase {
    Prepare,
    Published,
    Cancelled,
}

impl GovernanceFenceNoticePhase {
    fn tag(self) -> u8 {
        match self {
            Self::Prepare => 1,
            Self::Published => 2,
            Self::Cancelled => 3,
        }
    }
}

/// The durable plan determines the exact set of required rule deltas.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernanceFenceNoticePayload {
    pub cluster_id: AuthorizationId,
    pub database_fingerprint: [u8; 32],
    pub membership_generation: u64,
    pub membership_digest: [u8; 32],
    pub batch_id: AuthorizationId,
    pub batch_digest: [u8; 32],
    pub plan_digest: [u8; 32],
    pub transition_generation: u64,
    pub phase: GovernanceFenceNoticePhase,
    pub rule_deltas: Vec<SignedRuleDelta>,
}

impl GovernanceFenceNoticePayload {
    fn validate(&self) -> Result<(), GovernanceFenceNoticeError> {
        if self.rule_deltas.len() > 64
            || (!self.rule_deltas.is_empty() && self.phase != GovernanceFenceNoticePhase::Published)
            || self
                .rule_deltas
                .iter()
                .any(|v| v.signature.len() != 64 || !v.patch.valid())
            || self.rule_deltas.windows(2).any(|pair| {
                let key = |v: &SignedRuleDelta| (v.patch.tenant, v.patch.rule_set);
                key(&pair[0]) >= key(&pair[1])
            })
            || [self.cluster_id, self.batch_id]
                .into_iter()
                .any(|id| id.as_bytes() == &[0; 16])
            || self.database_fingerprint == [0; 32]
            || self.membership_digest == [0; 32]
            || self.batch_digest == [0; 32]
            || self.plan_digest == [0; 32]
            || self.membership_generation == 0
            || self.membership_generation == u64::MAX
            || self.transition_generation == 0
            || self.transition_generation == u64::MAX
        {
            return Err(GovernanceFenceNoticeError::InvalidFacts);
        }
        Ok(())
    }

    fn message_id(&self) -> AuthorizationId {
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance-fence-message/1\0");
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

/// Exact outbox bytes, with a separate hint payload for the consumer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedGovernanceFenceNotice {
    envelope: MessageEnvelope,
    payload: GovernanceFenceNoticePayload,
}

impl UnifiedGovernanceFenceNotice {
    pub fn new(
        plan: &FencePlan,
        phase: GovernanceFenceNoticePhase,
        transition_generation: u64,
        context: &SessionFenceContext,
        recorded_at: i64,
    ) -> Result<Self, GovernanceFenceNoticeError> {
        let membership = plan.membership();
        Self::from_payload(
            GovernanceFenceNoticePayload {
                cluster_id: membership.cluster_id(),
                database_fingerprint: *membership.database_fingerprint(),
                membership_generation: membership.generation().get(),
                membership_digest: *membership.digest(),
                batch_id: plan.batch_id(),
                batch_digest: *plan.batch_digest(),
                plan_digest: *plan.digest(),
                transition_generation,
                phase,
                rule_deltas: Vec::new(),
            },
            context,
            recorded_at,
        )
    }

    pub fn with_rule_deltas(
        mut self,
        deltas: Vec<SignedRuleDelta>,
    ) -> Result<Self, GovernanceFenceNoticeError> {
        self.payload.rule_deltas = deltas;
        self.payload.validate()?;
        self.envelope.payload = serde_json::to_value(&self.payload)
            .map_err(|_| GovernanceFenceNoticeError::InvalidWire)?;
        self.envelope.payload_sha256 = payload_digest(&self.envelope.payload)
            .map_err(|_| GovernanceFenceNoticeError::InvalidWire)?;
        Ok(self)
    }

    pub fn into_rule_deltas(self) -> Vec<SignedRuleDelta> {
        self.payload.rule_deltas
    }

    fn from_payload(
        payload: GovernanceFenceNoticePayload,
        context: &SessionFenceContext,
        recorded_at: i64,
    ) -> Result<Self, GovernanceFenceNoticeError> {
        payload.validate()?;
        if recorded_at <= 0 {
            return Err(GovernanceFenceNoticeError::InvalidFacts);
        }
        let created_at = OffsetDateTime::from_unix_timestamp(recorded_at)
            .map_err(|_| GovernanceFenceNoticeError::InvalidFacts)?
            .format(&Rfc3339)
            .map_err(|_| GovernanceFenceNoticeError::InvalidFacts)?;
        let value =
            serde_json::to_value(&payload).map_err(|_| GovernanceFenceNoticeError::InvalidWire)?;
        let digest = payload_digest(&value).map_err(|_| GovernanceFenceNoticeError::InvalidWire)?;
        let envelope = MessageEnvelope {
            message_id: payload.message_id().to_string(),
            operation_id: payload.batch_id.to_string(),
            message_type: UNIFIED_GOVERNANCE_FENCE_MESSAGE_TYPE.into(),
            schema_version: SCHEMA_VERSION,
            tenant_id: None,
            origin_region: context.origin_region().to_string(),
            target_region: None,
            ordering_key: Some(format!("unified-governance:{}", payload.batch_id)),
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

    fn validate(&self) -> Result<(), GovernanceFenceNoticeError> {
        self.envelope
            .validate()
            .map_err(|_| GovernanceFenceNoticeError::InvalidWire)?;
        self.payload.validate()?;
        SessionFenceContext::new(
            self.envelope.origin_region.clone(),
            self.envelope
                .trace_id
                .clone()
                .ok_or(GovernanceFenceNoticeError::InvalidFacts)?,
        )
        .map_err(|_| GovernanceFenceNoticeError::InvalidFacts)?;
        let time = OffsetDateTime::parse(&self.envelope.created_at, &Rfc3339)
            .map_err(|_| GovernanceFenceNoticeError::InvalidFacts)?;
        if self.envelope.message_id != self.payload.message_id().to_string()
            || self.envelope.operation_id != self.payload.batch_id.to_string()
            || self.envelope.message_type != UNIFIED_GOVERNANCE_FENCE_MESSAGE_TYPE
            || self.envelope.schema_version != SCHEMA_VERSION
            || self.envelope.tenant_id.is_some()
            || self.envelope.target_region.is_some()
            || self.envelope.expires_at.is_some()
            || self.envelope.ordering_key.as_deref()
                != Some(format!("unified-governance:{}", self.payload.batch_id).as_str())
            || time.unix_timestamp() <= 0
            || time
                .format(&Rfc3339)
                .map_err(|_| GovernanceFenceNoticeError::InvalidFacts)?
                != self.envelope.created_at
            || serde_json::to_value(&self.payload)
                .map_err(|_| GovernanceFenceNoticeError::InvalidWire)?
                != self.envelope.payload
        {
            return Err(GovernanceFenceNoticeError::InvalidFacts);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, GovernanceFenceNoticeError> {
        self.validate()?;
        let bytes = serde_json::to_vec(&self.envelope)
            .map_err(|_| GovernanceFenceNoticeError::InvalidWire)?;
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(GovernanceFenceNoticeError::InvalidWire);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, GovernanceFenceNoticeError> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(GovernanceFenceNoticeError::InvalidWire);
        }
        let envelope: MessageEnvelope =
            serde_json::from_slice(bytes).map_err(|_| GovernanceFenceNoticeError::InvalidWire)?;
        let payload = serde_json::from_value(envelope.payload.clone())
            .map_err(|_| GovernanceFenceNoticeError::InvalidWire)?;
        let notice = Self { envelope, payload };
        if notice.encode()? != bytes {
            return Err(GovernanceFenceNoticeError::InvalidWire);
        }
        Ok(notice)
    }

    pub fn message_id(&self) -> AuthorizationId {
        self.payload.message_id()
    }
    pub fn payload(&self) -> &GovernanceFenceNoticePayload {
        &self.payload
    }
    /// Correlation metadata from the canonical envelope; it is not an
    /// authorization or independent proof that the message was published.
    pub fn context(&self) -> Result<SessionFenceContext, GovernanceFenceNoticeError> {
        self.validate()?;
        SessionFenceContext::new(
            self.envelope.origin_region.clone(),
            self.envelope
                .trace_id
                .clone()
                .ok_or(GovernanceFenceNoticeError::InvalidFacts)?,
        )
        .map_err(|_| GovernanceFenceNoticeError::InvalidFacts)
    }
}

#[cfg(test)]
mod tests;
