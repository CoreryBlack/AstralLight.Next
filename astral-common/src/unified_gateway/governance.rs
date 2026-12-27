//! Bind a signed request body to one complete prepared governance batch.
//!
//! This is an input-integrity boundary, not policy admission. The service must
//! authenticate the Gateway sender, resolve route and every affected target,
//! evaluate each required governance action through PolicyEngine, and recheck
//! authority and source versions inside the eventual committing transaction.

use std::num::NonZeroU64;
mod edit;
pub use edit::{EditResolution, WholeRuleSetEdit};

use astral_types::unified_authorization::{
    canonical_rule_set_version_bytes, AuthorizationId, BindingConfirmationRecord, BindingLayer,
    BindingRecord, CandidateIdentity, ExpectedBindingSet, ExpectedRuleSet, GovernanceAction,
    GovernanceBatch, GovernanceDraft, IntegrityCheckedRuleSetVersion, OwnerScope,
    PreparedGovernanceChange, RuleSetChangeConfirmationRecord, TenantScope, ValidityWindow,
};
use policy_engine::unified_governance::{
    plan_governance_requirements, GovernanceRequirement, GovernanceRequirementPlan,
    GovernanceTarget,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{
    prepare_unified_authorization_request, unified_gateway_body_digest, BoundUnifiedRequest,
    UnifiedTargetCandidate, VerifiedUnifiedGatewayContext,
};

/// A route must apply this bound before buffering, signing or decoding a body.
pub const MAX_UNIFIED_GOVERNANCE_BODY_BYTES: usize = 40 * 1024 * 1024;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedGovernanceRequestError {
    #[error("governance request body is empty or exceeds its bound")]
    InvalidSize,
    #[error("signed request does not bind this governance body or batch")]
    RequestMismatch,
    #[error("governance request is malformed or contains unsupported fields")]
    InvalidBody,
    #[error("governance batch contains invalid or conflicting changes")]
    InvalidBatch,
    #[error("governance action or resolved authorization target is invalid")]
    InvalidAction,
}

/// Exact verified transport and the only batch parsed from its signed body.
/// This value is not authorization, target ownership, or a durable receipt.
pub struct BoundUnifiedGovernanceRequest {
    gateway: VerifiedUnifiedGatewayContext,
    batch: GovernanceBatch,
    edit: Option<WholeRuleSetEdit>,
}

impl BoundUnifiedGovernanceRequest {
    /// Resolve an existing whole-set operation as a protected read. This
    /// returns a scoped read request only. The original action timestamp
    /// cannot be inserted into the mutation path by retrying the POST.
    pub fn receipt_read(
        &self,
        target: UnifiedTargetCandidate,
    ) -> Result<BoundUnifiedRequest, UnifiedGovernanceRequestError> {
        let context = self.gateway.context();
        let edit = self
            .edit
            .as_ref()
            .ok_or(UnifiedGovernanceRequestError::RequestMismatch)?;
        if !matches!(&target,UnifiedTargetCandidate::TenantObject{tenant,object_key,..}
            if *tenant==context.identity.tenant_id && object_key.as_slice()==edit.rule_set.as_bytes())
            || context.method != "POST"
            || !matches!(
                context.path_and_query.as_str(),
                super::UNIFIED_GOVERNANCE_BATCH_PATH | super::UNIFIED_GOVERNANCE_RECONCILE_PATH
            )
            || context.operation_id != Some(self.batch.batch_id())
            || context.identity.tenant_id != self.batch.target_tenant_id()
        {
            return Err(UnifiedGovernanceRequestError::RequestMismatch);
        }
        prepare_unified_authorization_request(&self.gateway, "rule_set", "read", target)
            .map(BoundUnifiedRequest::into_edit_receipt_read)
            .map_err(|_| UnifiedGovernanceRequestError::InvalidAction)
    }

    /// Reconstruct the signed, time-bearing batch only for comparison. Its
    /// digest includes the actor, both cards and the target tenant.
    pub fn original_edit_receipt(
        &self,
        body: &[u8],
        action_at: i64,
        digest: &[u8; 32],
    ) -> Option<Self> {
        self.edit.as_ref()?;
        let old = bind_at(&self.gateway, body, action_at).ok()?;
        (old.batch.digest() == digest && old.batch.batch_id() == self.batch.batch_id())
            .then_some(old)
    }

    pub fn edit(&self) -> Option<&WholeRuleSetEdit> {
        self.edit.as_ref()
    }

    pub fn batch(&self) -> &GovernanceBatch {
        &self.batch
    }

    pub fn gateway(&self) -> &VerifiedUnifiedGatewayContext {
        &self.gateway
    }

    /// Enumerate required actions and affected-scope obligations for the exact
    /// signed batch. This plan does not establish target ownership or permission.
    pub fn requirements(&self) -> GovernanceRequirementPlan {
        plan_governance_requirements(&self.batch)
    }

    /// Bind one planned action to a server-resolved exact target. The caller
    /// must evaluate every applicable item and all affected targets.
    pub fn authorization_request_for(
        &self,
        requirement: &GovernanceRequirement,
        target: UnifiedTargetCandidate,
    ) -> Result<BoundUnifiedGovernanceAction, UnifiedGovernanceRequestError> {
        if !requirement.matches_batch(&self.batch) || !target_matches(requirement.target(), &target)
        {
            return Err(UnifiedGovernanceRequestError::InvalidAction);
        }
        let operation_id = requirement.operation_id();
        let (ordinal, change) = self
            .batch
            .changes()
            .iter()
            .enumerate()
            .find(|(_, change)| change.event().operation_id == operation_id)
            .ok_or(UnifiedGovernanceRequestError::InvalidAction)?;
        let permission = requirement.permission();
        let request = prepare_unified_authorization_request(
            &self.gateway,
            permission.resource(),
            permission.action(),
            target,
        )
        .map_err(|_| UnifiedGovernanceRequestError::InvalidAction)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance/action-request/1\0");
        hash.update(self.batch.batch_id().as_bytes());
        hash.update(self.batch.digest());
        hash.update((ordinal as u16).to_be_bytes());
        hash.update(operation_id.as_bytes());
        hash.update(change.event().message_id.as_bytes());
        hash.update(change.event().change_digest);
        hash.update(request.digest());
        let binding_digest = hash.finalize().into();
        Ok(BoundUnifiedGovernanceAction {
            request: request.bind_governance_action(binding_digest),
            batch_id: self.batch.batch_id(),
            operation_id,
            message_id: change.event().message_id,
        })
    }
}

fn target_matches(expected: GovernanceTarget, actual: &UnifiedTargetCandidate) -> bool {
    match (expected, actual) {
        (
            GovernanceTarget::Confirmation {
                tenant_id,
                confirmation_id: binding_id,
                beneficiary_user_id,
            }
            | GovernanceTarget::UserCard {
                tenant_id,
                user_card_id: binding_id,
                beneficiary_user_id,
            }
            | GovernanceTarget::Binding {
                tenant_id,
                binding_id,
                beneficiary_user_id,
                ..
            },
            UnifiedTargetCandidate::Object {
                object_key,
                owner,
                tenant,
                ..
            },
        ) => {
            object_key.as_slice() == binding_id.as_bytes()
                && *owner == beneficiary_user_id
                && *tenant == tenant_id
        }
        (
            GovernanceTarget::RuleSet {
                tenant_id,
                rule_set_id,
            },
            UnifiedTargetCandidate::TenantObject {
                object_key, tenant, ..
            },
        ) => object_key.as_slice() == rule_set_id.as_bytes() && *tenant == tenant_id,
        _ => false,
    }
}

/// One action in an exact signed batch, bound to its resolved request/target.
/// Its digest is an association only, never a decision or commit receipt.
#[derive(Clone)]
pub struct BoundUnifiedGovernanceAction {
    request: BoundUnifiedRequest,
    batch_id: AuthorizationId,
    operation_id: AuthorizationId,
    message_id: AuthorizationId,
}

impl BoundUnifiedGovernanceAction {
    pub fn request(&self) -> &BoundUnifiedRequest {
        &self.request
    }
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }
    pub fn binding_digest(&self) -> &[u8; 32] {
        self.request.digest()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireBatch {
    schema_version: u16,
    edit_confirmation: Option<edit::Confirmation>,
    batch_id: AuthorizationId,
    target_tenant_id: AuthorizationId,
    changes: Vec<WireChange>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireChange {
    operation_id: AuthorizationId,
    message_id: AuthorizationId,
    expected_rule_set: Option<WireExpectedRuleSet>,
    expected_binding_set: Option<WireExpectedBindingSet>,
    action: WireAction,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireExpectedRuleSet {
    rule_set_id: AuthorizationId,
    generation: NonZeroU64,
    current_version: String,
    current_hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireExpectedBindingSet {
    user_card_id: AuthorizationId,
    generation: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireBinding {
    binding_id: AuthorizationId,
    user_card_id: AuthorizationId,
    rule_set_id: AuthorizationId,
    layer: BindingLayer,
    validity: Option<ValidityWindow>,
    owner_scope: OwnerScope,
    tenant_scope: TenantScope,
}

impl From<WireBinding> for BindingRecord {
    fn from(value: WireBinding) -> Self {
        Self {
            binding_id: value.binding_id,
            user_card_id: value.user_card_id,
            rule_set_id: value.rule_set_id,
            layer: value.layer,
            validity: value.validity,
            owner_scope: value.owner_scope,
            tenant_scope: value.tenant_scope,
            removal: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireBindingConfirmation {
    confirmation_id: AuthorizationId,
    observed_version: String,
    scope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireChangeConfirmation {
    confirmation_id: AuthorizationId,
    affected_scope: String,
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "SCREAMING_SNAKE_CASE",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum WireAction {
    ConfirmBinding {
        beneficiary_user_id: AuthorizationId,
        binding: WireBinding,
        confirmation_set_digest: String,
        confirmation: WireBindingConfirmation,
    },
    RevokeConfirmation {
        beneficiary_user_id: AuthorizationId,
        binding_before: WireBinding,
        confirmation_set_digest: String,
        confirmation_id: AuthorizationId,
    },
    RetireRuleSet {},
    SetUserCardState {
        beneficiary_user_id: AuthorizationId,
        user_card_id: AuthorizationId,
        enable: bool,
        rule_sets: Vec<WireExpectedRuleSet>,
    },
    BindRuleSet {
        beneficiary_user_id: AuthorizationId,
        binding: WireBinding,
        confirmation: WireBindingConfirmation,
    },
    UnbindRuleSet {
        beneficiary_user_id: AuthorizationId,
        binding_before: WireBinding,
        confirmation_set_digest: String,
        affected_scope: String,
    },
    ReplaceRuleSetVersion {
        rule_set_id: AuthorizationId,
        version: String,
        content: String,
        confirmation: WireChangeConfirmation,
    },
}

fn digest(text: &str) -> Result<[u8; 32], UnifiedGovernanceRequestError> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(UnifiedGovernanceRequestError::InvalidBody);
    }
    let mut result = [0; 32];
    hex::decode_to_slice(text, &mut result)
        .map_err(|_| UnifiedGovernanceRequestError::InvalidBody)?;
    Ok(result)
}

impl WireChange {
    fn prepare(
        self,
        prior: &[PreparedGovernanceChange],
        trusted_at: i64,
        actor: CandidateIdentity,
        target_tenant_id: AuthorizationId,
    ) -> Result<PreparedGovernanceChange, UnifiedGovernanceRequestError> {
        let head =
            |set: WireExpectedRuleSet| -> Result<ExpectedRuleSet, UnifiedGovernanceRequestError> {
                // The new version includes the signed gateway time, unknown to
                // the caller. Only resolve an exact earlier publication in this batch.
                let current_hash = if set.current_hash == "PREVIOUS_PUBLICATION" {
                    let change = prior.iter().rev().find(|item| matches!(
                        &item.draft().action,
                        GovernanceAction::ReplaceRuleSetVersion {rule_set_id,..} if *rule_set_id == set.rule_set_id
                    )).ok_or(UnifiedGovernanceRequestError::InvalidBatch)?;
                    match &change.draft().action {
                        GovernanceAction::ReplaceRuleSetVersion { version, .. }
                            if change.event().next_generation == set.generation
                                && version.version() == set.current_version.as_bytes() =>
                        {
                            *version.hash()
                        }
                        _ => return Err(UnifiedGovernanceRequestError::InvalidBatch),
                    }
                } else {
                    digest(&set.current_hash)?
                };
                Ok(ExpectedRuleSet {
                    rule_set_id: set.rule_set_id,
                    generation: set.generation,
                    current_version: set.current_version.into_bytes(),
                    current_hash,
                })
            };
        let expected_rule_set = self.expected_rule_set.map(head).transpose()?;
        let expected_binding_set = self
            .expected_binding_set
            .map(|expected| ExpectedBindingSet {
                user_card_id: expected.user_card_id,
                generation: expected.generation,
            });
        let make_confirmation = |binding: &BindingRecord, confirmation: WireBindingConfirmation| {
            BindingConfirmationRecord {
                confirmation_id: confirmation.confirmation_id,
                binding_id: binding.binding_id,
                rule_set_id: binding.rule_set_id,
                observed_version: confirmation.observed_version.into_bytes(),
                confirmer_user_id: actor.user_id,
                scope: confirmation.scope.into_bytes(),
                operation_id: self.operation_id.as_bytes().to_vec(),
                confirmed_at: trusted_at.to_string().into_bytes(),
                revocation: None,
            }
        };
        let action = match self.action {
            WireAction::RetireRuleSet {} => GovernanceAction::RetireRuleSet,
            WireAction::SetUserCardState {
                beneficiary_user_id,
                user_card_id,
                enable,
                rule_sets,
            } => GovernanceAction::SetUserCardState {
                beneficiary_user_id,
                user_card_id,
                enable,
                rule_sets: rule_sets.into_iter().map(head).collect::<Result<_, _>>()?,
            },
            WireAction::RevokeConfirmation {
                beneficiary_user_id,
                binding_before,
                confirmation_set_digest,
                confirmation_id,
            } => GovernanceAction::RevokeConfirmation {
                beneficiary_user_id,
                binding_before: binding_before.into(),
                confirmation_set_digest: digest(&confirmation_set_digest)?,
                confirmation_id,
                revoked_at: trusted_at,
            },
            WireAction::ConfirmBinding {
                beneficiary_user_id,
                binding,
                confirmation,
                confirmation_set_digest,
            } => {
                let binding = BindingRecord::from(binding);
                GovernanceAction::ConfirmBinding {
                    confirmation_set_digest: digest(&confirmation_set_digest)?,
                    beneficiary_user_id,
                    confirmation: make_confirmation(&binding, confirmation),
                    binding,
                }
            }
            WireAction::BindRuleSet {
                beneficiary_user_id,
                binding,
                confirmation,
            } => {
                let binding = BindingRecord::from(binding);
                GovernanceAction::BindRuleSet {
                    beneficiary_user_id,
                    confirmation: make_confirmation(&binding, confirmation),
                    binding,
                }
            }
            WireAction::UnbindRuleSet {
                beneficiary_user_id,
                binding_before,
                confirmation_set_digest,
                affected_scope,
            } => GovernanceAction::UnbindRuleSet {
                beneficiary_user_id,
                binding_before: binding_before.into(),
                confirmation_set_digest: digest(&confirmation_set_digest)?,
                affected_scope: affected_scope.into_bytes(),
                removed_at: trusted_at,
            },
            WireAction::ReplaceRuleSetVersion {
                rule_set_id,
                version,
                content,
                confirmation,
            } => {
                let version = version.into_bytes();
                let content = content.into_bytes();
                let timestamp = trusted_at.to_string().into_bytes();
                let expected_hash = astral_types::unified_authorization::rule_set_version_digest(
                    &version, &content, &timestamp,
                );
                let hash_input = canonical_rule_set_version_bytes(&version, &content, &timestamp);
                let checked = IntegrityCheckedRuleSetVersion::verify(
                    &version,
                    &content,
                    &timestamp,
                    &hash_input,
                    &expected_hash,
                )
                .map_err(|_| UnifiedGovernanceRequestError::InvalidBatch)?;
                GovernanceAction::ReplaceRuleSetVersion {
                    rule_set_id,
                    version: checked,
                    confirmation: RuleSetChangeConfirmationRecord {
                        confirmation_id: confirmation.confirmation_id,
                        rule_set_id,
                        version,
                        confirmer_user_id: actor.user_id,
                        affected_scope: confirmation.affected_scope.into_bytes(),
                        operation_id: self.operation_id.as_bytes().to_vec(),
                        confirmed_at: trusted_at.to_string().into_bytes(),
                        revocation: None,
                    },
                }
            }
        };
        PreparedGovernanceChange::prepare(GovernanceDraft {
            operation_id: self.operation_id,
            message_id: self.message_id,
            actor,
            target_tenant_id,
            expected_rule_set,
            expected_binding_set,
            action,
        })
        .map_err(|_| UnifiedGovernanceRequestError::InvalidBatch)
    }
}

/// Decode only the exact body covered by the verified Gateway signature.
/// Actor and confirmer are taken from that context; the stable signed request
/// operation ID identifies the whole batch. Per-change IDs remain distinct.
pub fn bind_unified_governance_request(
    gateway: &VerifiedUnifiedGatewayContext,
    body: &[u8],
) -> Result<BoundUnifiedGovernanceRequest, UnifiedGovernanceRequestError> {
    bind_at(gateway, body, gateway.context().issued_at_ms / 1000)
}
/// Only the receipt path can reconstruct a batch at its original signed time.
/// This cannot construct a write request.
pub fn bind_governance_receipt(
    gateway: &VerifiedUnifiedGatewayContext,
    body: &[u8],
    original_time: i64,
) -> Result<BoundUnifiedGovernanceRequest, UnifiedGovernanceRequestError> {
    if gateway.context().path_and_query != super::UNIFIED_GOVERNANCE_RECONCILE_PATH {
        return Err(UnifiedGovernanceRequestError::RequestMismatch);
    }
    bind_at(gateway, body, original_time)
}
fn bind_at(
    gateway: &VerifiedUnifiedGatewayContext,
    body: &[u8],
    trusted_at: i64,
) -> Result<BoundUnifiedGovernanceRequest, UnifiedGovernanceRequestError> {
    if trusted_at <= 0 {
        return Err(UnifiedGovernanceRequestError::RequestMismatch);
    }
    if body.is_empty() || body.len() > MAX_UNIFIED_GOVERNANCE_BODY_BYTES {
        return Err(UnifiedGovernanceRequestError::InvalidSize);
    }
    let context = gateway.context();
    if !matches!(context.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        || unified_gateway_body_digest(body) != context.body_digest
    {
        return Err(UnifiedGovernanceRequestError::RequestMismatch);
    }
    let wire: WireBatch =
        serde_json::from_slice(body).map_err(|_| UnifiedGovernanceRequestError::InvalidBody)?;
    if wire.schema_version != 1 || context.operation_id != Some(wire.batch_id) {
        return Err(UnifiedGovernanceRequestError::RequestMismatch);
    }
    if wire.changes.is_empty()
        || wire.changes.len() > astral_types::unified_authorization::MAX_GOVERNANCE_BATCH
    {
        return Err(UnifiedGovernanceRequestError::InvalidBatch);
    }
    let mut changes = Vec::with_capacity(wire.changes.len());
    for change in wire.changes {
        changes.push(change.prepare(
            &changes,
            trusted_at,
            context.identity,
            wire.target_tenant_id,
        )?);
    }
    let batch = GovernanceBatch::prepare(wire.batch_id, changes)
        .map_err(|_| UnifiedGovernanceRequestError::InvalidBatch)?;
    Ok(BoundUnifiedGovernanceRequest {
        gateway: gateway.clone(),
        edit: edit::bind(&batch, wire.edit_confirmation)?,
        batch,
    })
}

#[cfg(test)]
mod tests;
