//! Same-tenant metadata from an immutable published replica.
use astral_common::unified_gateway::UnifiedTargetCandidate;
use astral_types::unified_authorization::{AuthorizationId, UserCardState, ValidityWindow};
use policy_engine::unified_rules::TenantRelation;
use std::num::NonZeroU64;

#[derive(Clone, Debug)]
pub struct UserCardDetailCandidate {
    pub user_card_id: AuthorizationId,
    pub user_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub state: UserCardState,
    pub binding_set_generation: NonZeroU64,
    pub validity: Option<ValidityWindow>,
}

impl UserCardDetailCandidate {
    pub fn target(&self) -> UnifiedTargetCandidate {
        UnifiedTargetCandidate::Object {
            object_key: self.user_card_id.as_bytes().to_vec(),
            owner: self.user_id,
            tenant: self.tenant_id,
            relation: TenantRelation::Unknown,
            revision: self.binding_set_generation,
            valid_until: None,
        }
    }
}
