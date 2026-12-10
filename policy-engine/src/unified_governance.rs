//! Enumerate governance capabilities and impact obligations for a whole batch.
//!
//! This is deterministic planning, not admission. Target ownership, conditional
//! overlay classification, complete affected scopes and actual post-change
//! permissions must be established by their authoritative owners. Every
//! applicable requirement and impact must pass PolicyEngine before a writer
//! rechecks the same source/authorization dependencies inside its transaction.

use astral_types::unified_authorization::{
    AuthorizationId, BindingLayer, GovernanceAction, GovernanceBatch,
};

mod binding_sequence;
mod confirmation_sequence;
mod delegation_scope;
mod impact_sequence;
mod rule_impacts;
mod rule_set_sequence;
pub use binding_sequence::{
    plan_binding_sequence, BindingSequenceError, BindingSetCandidate, BindingStepCandidate,
    OverlayClassificationCandidate,
};
pub use confirmation_sequence::{
    plan_binding_confirmation_sequence, BindingConfirmationSetCandidate,
    BindingConfirmationStepCandidate, ConfirmationSequenceError,
};
pub use delegation_scope::{
    assess_batch_delegation_candidates, assess_delegation_candidate,
    assess_loaded_batch_delegation_candidates, BatchDelegationCoverageRequest,
    DelegationCoverageCandidate, DelegationCoverageRequest,
};
pub use impact_sequence::{
    plan_governance_impact_sequence, AffectedBindingCandidate, GovernanceImpactStepCandidate,
    ImpactCoverageCandidate, ImpactSequenceError, RuleSetConsumersCandidate,
};
pub use rule_impacts::{
    plan_governance_rule_impacts, GovernanceRuleImpactCandidate, GovernanceRuleImpactPlan,
    RuleImpactError, RuleImpactSide, RuleSetVersionCandidate,
};
pub use rule_set_sequence::{
    plan_rule_set_sequence, RuleSetHeadCandidate, RuleSetSequenceError, RuleSetStepCandidate,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovernancePermission {
    BindingCreate,
    BindingConfirm,
    BindingRemove,
    BindingCreateOverlayOnly,
    RuleSetVersionPublish,
    RuleSetConfirmChange,
}

impl GovernancePermission {
    pub fn resource(self) -> &'static str {
        match self {
            Self::BindingCreate
            | Self::BindingConfirm
            | Self::BindingRemove
            | Self::BindingCreateOverlayOnly => "binding",
            Self::RuleSetVersionPublish | Self::RuleSetConfirmChange => "rule_set",
        }
    }

    pub fn action(self) -> &'static str {
        match self {
            Self::BindingCreate => "create",
            Self::BindingConfirm => "confirm",
            Self::BindingRemove => "remove",
            Self::BindingCreateOverlayOnly => "create-overlay-only",
            Self::RuleSetVersionPublish => "version-publish",
            Self::RuleSetConfirmChange => "confirm-change",
        }
    }
}

/// A conditional row may be skipped only after the authoritative source proves
/// the condition false against the same state that the writer will recheck.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovernanceRequirementCondition {
    Always,
    OverlayOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovernanceTarget {
    Binding {
        tenant_id: AuthorizationId,
        binding_id: AuthorizationId,
        user_card_id: AuthorizationId,
        rule_set_id: AuthorizationId,
        beneficiary_user_id: AuthorizationId,
    },
    RuleSet {
        tenant_id: AuthorizationId,
        rule_set_id: AuthorizationId,
    },
}

/// One mandatory or explicitly conditional check, tied to the exact batch item.
/// Private fields prevent callers from changing its permission or target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceRequirement {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    operation_id: AuthorizationId,
    message_id: AuthorizationId,
    change_digest: [u8; 32],
    permission: GovernancePermission,
    condition: GovernanceRequirementCondition,
    target: GovernanceTarget,
}

impl GovernanceRequirement {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }
    pub fn permission(&self) -> GovernancePermission {
        self.permission
    }
    pub fn condition(&self) -> GovernanceRequirementCondition {
        self.condition
    }
    pub fn target(&self) -> GovernanceTarget {
        self.target
    }

    /// Correlation only; a match does not prove that the check was evaluated.
    pub fn matches_batch(&self, batch: &GovernanceBatch) -> bool {
        self.batch_id == batch.batch_id()
            && self.batch_digest == *batch.digest()
            && batch.changes().iter().any(|change| {
                let event = change.event();
                event.operation_id == self.operation_id
                    && event.message_id == self.message_id
                    && event.change_digest == self.change_digest
            })
    }
}

/// Even removing a binding or DENY can activate other ALLOW branches. A shared
/// version can affect many cards. These obligations require an authoritative,
/// complete before/after scope; a submitted scope string is not sufficient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovernanceImpactKind {
    BindingGrant,
    BindingRemoval,
    SharedVersionChange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GovernanceImpactRequirement {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    operation_id: AuthorizationId,
    message_id: AuthorizationId,
    change_digest: [u8; 32],
    target: GovernanceTarget,
    kind: GovernanceImpactKind,
}

impl GovernanceImpactRequirement {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn target(&self) -> GovernanceTarget {
        self.target
    }
    pub fn kind(&self) -> GovernanceImpactKind {
        self.kind
    }
    pub fn matches_batch(&self, batch: &GovernanceBatch) -> bool {
        self.batch_id == batch.batch_id()
            && self.batch_digest == *batch.digest()
            && batch.changes().iter().any(|change| {
                let event = change.event();
                event.operation_id == self.operation_id
                    && event.message_id == self.message_id
                    && event.change_digest == self.change_digest
            })
    }
}

/// A complete list for the three currently supported batch action types.
/// It carries no proof that any requirement or impact was satisfied.
pub struct GovernanceRequirementPlan {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    requirements: Vec<GovernanceRequirement>,
    impacts: Vec<GovernanceImpactRequirement>,
}

impl GovernanceRequirementPlan {
    pub fn matches_batch(&self, batch: &GovernanceBatch) -> bool {
        self.batch_id == batch.batch_id() && self.batch_digest == *batch.digest()
    }
    pub fn requirements(&self) -> &[GovernanceRequirement] {
        &self.requirements
    }
    pub fn impacts(&self) -> &[GovernanceImpactRequirement] {
        &self.impacts
    }
}

pub fn plan_governance_requirements(batch: &GovernanceBatch) -> GovernanceRequirementPlan {
    let mut requirements = Vec::with_capacity(batch.changes().len() * 2);
    let mut impacts = Vec::with_capacity(batch.changes().len());
    for change in batch.changes() {
        let draft = change.draft();
        let event = change.event();
        let mut push = |permission, condition, target| {
            requirements.push(GovernanceRequirement {
                batch_id: batch.batch_id(),
                batch_digest: *batch.digest(),
                operation_id: event.operation_id,
                message_id: event.message_id,
                change_digest: event.change_digest,
                permission,
                condition,
                target,
            })
        };
        let (target, impact) = match &draft.action {
            GovernanceAction::BindRuleSet {
                beneficiary_user_id,
                binding,
                ..
            } => {
                let target = GovernanceTarget::Binding {
                    tenant_id: draft.target_tenant_id,
                    binding_id: binding.binding_id,
                    user_card_id: binding.user_card_id,
                    rule_set_id: binding.rule_set_id,
                    beneficiary_user_id: *beneficiary_user_id,
                };
                push(
                    GovernancePermission::BindingCreate,
                    GovernanceRequirementCondition::Always,
                    target,
                );
                push(
                    GovernancePermission::BindingConfirm,
                    GovernanceRequirementCondition::Always,
                    target,
                );
                if binding.layer == BindingLayer::Overlay {
                    push(
                        GovernancePermission::BindingCreateOverlayOnly,
                        GovernanceRequirementCondition::OverlayOnly,
                        target,
                    );
                }
                (target, GovernanceImpactKind::BindingGrant)
            }
            GovernanceAction::UnbindRuleSet {
                beneficiary_user_id,
                binding_before,
                ..
            } => {
                let target = GovernanceTarget::Binding {
                    tenant_id: draft.target_tenant_id,
                    binding_id: binding_before.binding_id,
                    user_card_id: binding_before.user_card_id,
                    rule_set_id: binding_before.rule_set_id,
                    beneficiary_user_id: *beneficiary_user_id,
                };
                push(
                    GovernancePermission::BindingRemove,
                    GovernanceRequirementCondition::Always,
                    target,
                );
                (target, GovernanceImpactKind::BindingRemoval)
            }
            GovernanceAction::ReplaceRuleSetVersion { rule_set_id, .. } => {
                let target = GovernanceTarget::RuleSet {
                    tenant_id: draft.target_tenant_id,
                    rule_set_id: *rule_set_id,
                };
                push(
                    GovernancePermission::RuleSetVersionPublish,
                    GovernanceRequirementCondition::Always,
                    target,
                );
                push(
                    GovernancePermission::RuleSetConfirmChange,
                    GovernanceRequirementCondition::Always,
                    target,
                );
                (target, GovernanceImpactKind::SharedVersionChange)
            }
        };
        impacts.push(GovernanceImpactRequirement {
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            operation_id: event.operation_id,
            message_id: event.message_id,
            change_digest: event.change_digest,
            target,
            kind: impact,
        });
    }
    GovernanceRequirementPlan {
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        requirements,
        impacts,
    }
}

#[cfg(test)]
mod tests;
