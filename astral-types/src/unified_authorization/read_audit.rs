//! An audit describes an authorized attempt, never evidence of delivery.
use super::{valid_resource_action_identifiers, AuthorizationId, CandidateIdentity};
use serde::{Deserialize, Serialize};

/// Bounded facts fixed by the caller's authenticated and authorized request.
/// Neither this input nor an eventual row is itself a policy decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensitiveReadAuditInput {
    pub audit_id: AuthorizationId,
    pub actor: CandidateIdentity,
    pub session_id: AuthorizationId,
    pub target_id: AuthorizationId,
    pub resource: String,
    pub action: String,
    pub request_digest: [u8; 32],
    pub output_digest: [u8; 32],
}

impl SensitiveReadAuditInput {
    pub fn valid(&self) -> bool {
        !([
            self.audit_id,
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.session_id,
            self.target_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || self.resource.len() > 64
            || self.action.len() > 64
            || !valid_resource_action_identifiers(&self.resource, &self.action))
    }
}

/// Retain the exact intent when the enclosing commit outcome is unknown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensitiveReadAuditIntent {
    pub input: SensitiveReadAuditInput,
    pub created_at: i64,
}
