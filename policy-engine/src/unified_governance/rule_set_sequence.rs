//! Simulate rule-set dependencies in the exact order of a governance batch.

use std::collections::{BTreeMap, BTreeSet};

use astral_types::unified_authorization::{
    AuthorizationId, ExpectedRuleSet, GovernanceAction, GovernanceBatch, RuleSetState,
};

const MAX_RULE_SETS: usize = 64;
const MAX_VERSION_BYTES: usize = 255;

/// A caller-supplied source head. It does not establish owner, completeness,
/// publication, confirmation authority or current database state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetHeadCandidate {
    pub owner_tenant_id: AuthorizationId,
    pub state: RuleSetState,
    pub expected: ExpectedRuleSet,
}

/// One dependency observation and its simulated successor. This is neither an
/// authorization decision nor a durable write or publication receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetStepCandidate {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    operation_id: AuthorizationId,
    before: ExpectedRuleSet,
    after: ExpectedRuleSet,
}

impl RuleSetStepCandidate {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn before(&self) -> &ExpectedRuleSet {
        &self.before
    }
    pub fn after(&self) -> &ExpectedRuleSet {
        &self.after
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
pub enum RuleSetSequenceError {
    #[error("rule-set candidate has invalid identity or version")]
    Invalid,
    #[error("required rule-set head is missing or duplicated")]
    Incomplete,
    #[error("rule-set owner, state, generation or version conflicts")]
    Conflict,
    #[error("rule-set candidate count exceeds its budget")]
    BudgetExceeded,
}

/// Check each operation against the head produced by preceding operations.
/// Newly introduced version names cannot be repeated within this simulation;
/// the caller must independently check the entire durable version history.
pub fn plan_rule_set_sequence(
    batch: &GovernanceBatch,
    candidates: &[RuleSetHeadCandidate],
) -> Result<Vec<RuleSetStepCandidate>, RuleSetSequenceError> {
    if candidates.len() > MAX_RULE_SETS {
        return Err(RuleSetSequenceError::BudgetExceeded);
    }
    let mut heads = BTreeMap::new();
    let mut seen_versions = BTreeSet::new();
    for candidate in candidates {
        let expected = &candidate.expected;
        if candidate.owner_tenant_id.as_bytes() == &[0; 16]
            || expected.rule_set_id.as_bytes() == &[0; 16]
            || expected.generation.get() == u64::MAX
            || expected.current_version.is_empty()
            || expected.current_version.len() > MAX_VERSION_BYTES
        {
            return Err(RuleSetSequenceError::Invalid);
        }
        if heads
            .insert(expected.rule_set_id, candidate.clone())
            .is_some()
        {
            return Err(RuleSetSequenceError::Incomplete);
        }
        seen_versions.insert((expected.rule_set_id, expected.current_version.clone()));
    }
    let mut used = BTreeSet::new();
    let mut steps = Vec::with_capacity(batch.changes().len());
    for change in batch.changes() {
        let draft = change.draft();
        for expected in draft.rule_sets() {
            let set_id = expected.rule_set_id;
            let head = heads
                .get_mut(&set_id)
                .ok_or(RuleSetSequenceError::Incomplete)?;
            used.insert(set_id);
            if head.owner_tenant_id != draft.target_tenant_id
                || (head.state != RuleSetState::Active
                    && !matches!(
                        draft.action,
                        GovernanceAction::UnbindRuleSet { .. }
                            | GovernanceAction::RevokeConfirmation { .. }
                    ))
                || head.expected != *expected
            {
                return Err(RuleSetSequenceError::Conflict);
            }
            let before = head.expected.clone();
            if let GovernanceAction::ReplaceRuleSetVersion { version, .. } = &draft.action {
                if change.event().previous_generation != before.generation
                    || !seen_versions.insert((set_id, version.version().to_vec()))
                {
                    return Err(RuleSetSequenceError::Conflict);
                }
                head.expected = ExpectedRuleSet {
                    rule_set_id: set_id,
                    generation: change.event().next_generation,
                    current_version: version.version().to_vec(),
                    current_hash: *version.hash(),
                };
            }
            if matches!(draft.action, GovernanceAction::RetireRuleSet) {
                head.state = RuleSetState::Retired;
                head.expected.generation = change.event().next_generation;
            }
            steps.push(RuleSetStepCandidate {
                batch_id: batch.batch_id(),
                batch_digest: *batch.digest(),
                operation_id: change.event().operation_id,
                before,
                after: head.expected.clone(),
            });
        }
    }
    if used.len() != heads.len() {
        return Err(RuleSetSequenceError::Incomplete);
    }
    Ok(steps)
}

#[cfg(test)]
mod tests;
