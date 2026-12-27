//! Conservative, bounded rule scope candidates for governed mutations.
//!
//! Removing a DENY can activate an ALLOW in another binding. Therefore both
//! effects, both sides of a version change, and future/expired windows remain
//! in this enumeration. It is not an actual access diff or policy admission.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use astral_types::unified_authorization::{
    AuthorizationId, GovernanceAction, GovernanceBatch, IntegrityCheckedRuleSetVersion, Rule,
    RuleEffect,
};

use super::{AffectedBindingCandidate, GovernanceImpactKind, GovernanceImpactStepCandidate};

const MAX_SETS: usize = 64;
const MAX_RULE_IMPACTS: usize = 4096;

/// A hash-checked version from a candidate observation, not proof of origin.
#[derive(Clone)]
pub struct RuleSetVersionCandidate {
    pub rule_set_id: AuthorizationId,
    pub version: Arc<IntegrityCheckedRuleSetVersion>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleImpactSide {
    Before,
    After,
}

/// One potentially affected rule and beneficiary. Both binding and rule
/// scopes/windows must be considered by the eventual authorization check.
/// Inclusion does not establish an actual access change or permit a write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceRuleImpactCandidate {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    operation_id: AuthorizationId,
    actor_user_id: AuthorizationId,
    actor_tenant_id: AuthorizationId,
    binding: AffectedBindingCandidate,
    side: RuleImpactSide,
    version_hash: [u8; 32],
    rule: Rule,
}

/// Correlates even an empty rule list with every input step. It is only a
/// candidate enumeration; it does not prove the caller supplied all bindings.
pub struct GovernanceRuleImpactPlan {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    step_digests: Vec<(AuthorizationId, [u8; 32])>,
    impacts: Vec<GovernanceRuleImpactCandidate>,
}

impl GovernanceRuleImpactPlan {
    pub fn impacts(&self) -> &[GovernanceRuleImpactCandidate] {
        &self.impacts
    }
    pub fn matches_inputs(
        &self,
        batch: &GovernanceBatch,
        steps: &[GovernanceImpactStepCandidate],
    ) -> bool {
        self.batch_id == batch.batch_id()
            && self.batch_digest == *batch.digest()
            && self.step_digests.len() == steps.len()
            && self
                .step_digests
                .iter()
                .zip(steps)
                .all(|((id, digest), step)| {
                    *id == step.operation_id()
                        && *digest == *step.digest()
                        && step.matches_batch(batch)
                })
    }
}

impl GovernanceRuleImpactCandidate {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn actor_user_id(&self) -> AuthorizationId {
        self.actor_user_id
    }
    pub fn actor_tenant_id(&self) -> AuthorizationId {
        self.actor_tenant_id
    }
    pub fn binding(&self) -> AffectedBindingCandidate {
        self.binding
    }
    pub fn side(&self) -> RuleImpactSide {
        self.side
    }
    pub fn version_hash(&self) -> &[u8; 32] {
        &self.version_hash
    }
    pub fn rule(&self) -> &Rule {
        &self.rule
    }
    /// Conservative indicator only. Removing a DENY or adding an ALLOW can
    /// enlarge access; unchanged or disjoint rules can still be included.
    pub fn may_expand_access(&self) -> bool {
        matches!(
            (self.side, self.rule.effect),
            (RuleImpactSide::Before, RuleEffect::Deny) | (RuleImpactSide::After, RuleEffect::Allow)
        )
    }
    /// A possible self-expansion needs an independent confirmer. Absence of
    /// this flag is not proof that the supplied impact scope is complete.
    pub fn may_self_expand(&self) -> bool {
        self.may_expand_access() && self.actor_user_id == self.binding.beneficiary_user_id
    }
    pub fn matches_batch(&self, batch: &GovernanceBatch) -> bool {
        self.batch_id == batch.batch_id()
            && self.batch_digest == *batch.digest()
            && batch
                .changes()
                .iter()
                .any(|change| change.event().operation_id == self.operation_id)
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum RuleImpactError {
    #[error("rule-set version or affected step is missing or duplicated")]
    Incomplete,
    #[error("rule-set version, batch or step conflicts")]
    Conflict,
    #[error("rule impact enumeration exceeds its bounded budget")]
    BudgetExceeded,
}

fn append(
    output: &mut Vec<GovernanceRuleImpactCandidate>,
    batch: &GovernanceBatch,
    step: &GovernanceImpactStepCandidate,
    set_id: AuthorizationId,
    version: &IntegrityCheckedRuleSetVersion,
    side: RuleImpactSide,
) -> Result<(), RuleImpactError> {
    let additional = step
        .affected()
        .iter()
        .filter(|b| b.rule_set_id == set_id)
        .count()
        .checked_mul(version.rules().rules().len())
        .ok_or(RuleImpactError::BudgetExceeded)?;
    if output
        .len()
        .checked_add(additional)
        .is_none_or(|n| n > MAX_RULE_IMPACTS)
    {
        return Err(RuleImpactError::BudgetExceeded);
    }
    for binding in step.affected().iter().filter(|b| b.rule_set_id == set_id) {
        for rule in version.rules().rules() {
            output.push(GovernanceRuleImpactCandidate {
                batch_id: batch.batch_id(),
                batch_digest: *batch.digest(),
                operation_id: step.operation_id(),
                actor_user_id: batch.actor().user_id,
                actor_tenant_id: batch.actor().tenant_id,
                binding: *binding,
                side,
                version_hash: *version.hash(),
                rule: rule.as_ref().clone(),
            });
        }
    }
    Ok(())
}

/// Enumerate all potentially relevant before/after rules for each affected
/// binding in batch order. An operator must still be authorized over the full
/// resulting scope and time, with complete source, target and confirmation
/// evidence; caller-supplied versions or lists cannot prove these conditions.
pub fn plan_governance_rule_impacts<'a>(
    batch: &'a GovernanceBatch,
    steps: &[GovernanceImpactStepCandidate],
    versions: &'a [RuleSetVersionCandidate],
) -> Result<GovernanceRuleImpactPlan, RuleImpactError> {
    if versions.len() > MAX_SETS {
        return Err(RuleImpactError::BudgetExceeded);
    }
    if steps.len() != batch.changes().len() {
        return Err(RuleImpactError::Incomplete);
    }
    let mut heads = BTreeMap::new();
    for candidate in versions {
        if candidate.rule_set_id.as_bytes() == &[0; 16]
            || heads
                .insert(candidate.rule_set_id, candidate.version.as_ref())
                .is_some()
        {
            return Err(RuleImpactError::Incomplete);
        }
    }
    let mut used = BTreeSet::new();
    let mut output = Vec::new();
    for (change, step) in batch.changes().iter().zip(steps) {
        let draft = change.draft();
        if !step.matches_batch(batch)
            || step.operation_id() != change.event().operation_id
            || step.affected().iter().any(|row| {
                !draft
                    .rule_sets()
                    .iter()
                    .any(|h| h.rule_set_id == row.rule_set_id)
            })
        {
            return Err(RuleImpactError::Conflict);
        }
        for expected in draft.rule_sets() {
            let set_id = expected.rule_set_id;
            let before = *heads.get(&set_id).ok_or(RuleImpactError::Incomplete)?;
            if before.version() != expected.current_version
                || before.hash() != &expected.current_hash
            {
                return Err(RuleImpactError::Conflict);
            }
            used.insert(set_id);
            match &draft.action {
                GovernanceAction::ConfirmBinding { .. }
                | GovernanceAction::SetUserCardState { enable: true, .. }
                | GovernanceAction::BindRuleSet { .. }
                    if step.kind() == GovernanceImpactKind::BindingGrant =>
                {
                    append(
                        &mut output,
                        batch,
                        step,
                        set_id,
                        before,
                        RuleImpactSide::After,
                    )?;
                }
                GovernanceAction::RevokeConfirmation { .. }
                | GovernanceAction::SetUserCardState { enable: false, .. }
                | GovernanceAction::UnbindRuleSet { .. }
                    if step.kind() == GovernanceImpactKind::BindingRemoval =>
                {
                    append(
                        &mut output,
                        batch,
                        step,
                        set_id,
                        before,
                        RuleImpactSide::Before,
                    )?;
                }
                GovernanceAction::RetireRuleSet
                    if step.kind() == GovernanceImpactKind::SharedVersionChange =>
                {
                    append(
                        &mut output,
                        batch,
                        step,
                        set_id,
                        before,
                        RuleImpactSide::Before,
                    )?
                }
                GovernanceAction::ReplaceRuleSetVersion { version, .. }
                    if step.kind() == GovernanceImpactKind::SharedVersionChange =>
                {
                    append(
                        &mut output,
                        batch,
                        step,
                        set_id,
                        before,
                        RuleImpactSide::Before,
                    )?;
                    append(
                        &mut output,
                        batch,
                        step,
                        set_id,
                        version,
                        RuleImpactSide::After,
                    )?;
                    heads.insert(set_id, version);
                }
                _ => return Err(RuleImpactError::Conflict),
            }
        }
    }
    if used.len() != heads.len() {
        return Err(RuleImpactError::Incomplete);
    }
    Ok(GovernanceRuleImpactPlan {
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        step_digests: steps
            .iter()
            .map(|step| (step.operation_id(), *step.digest()))
            .collect(),
        impacts: output,
    })
}

#[cfg(test)]
mod tests;
