//! Simulate binding-confirmation before-images in governance batch order.

use std::collections::{BTreeMap, BTreeSet};

use astral_types::unified_authorization::{
    binding_confirmation_set_digest, AuthorizationId, BindingConfirmationRecord, GovernanceAction,
    GovernanceBatch,
};

const MAX_SETS: usize = 64;
const MAX_CONFIRMATIONS: usize = 4096;
const MAX_VARIABLE_BYTES: usize = 64 * 1024 * 1024;

fn account_confirmation(
    used: &mut usize,
    confirmation: &BindingConfirmationRecord,
) -> Result<(), ConfirmationSequenceError> {
    for length in [
        confirmation.observed_version.len(),
        confirmation.scope.len(),
        confirmation.operation_id.len(),
        confirmation.confirmed_at.len(),
    ] {
        *used = used
            .checked_add(length)
            .filter(|total| *total <= MAX_VARIABLE_BYTES)
            .ok_or(ConfirmationSequenceError::BudgetExceeded)?;
    }
    Ok(())
}

/// Caller-provided confirmation history for an existing binding. It carries no
/// completeness, authority, source, policy or publication proof.
#[derive(Clone, Debug)]
pub struct BindingConfirmationSetCandidate {
    pub binding_id: AuthorizationId,
    pub rule_set_id: AuthorizationId,
    pub confirmations: Vec<BindingConfirmationRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingConfirmationStepCandidate {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    operation_id: AuthorizationId,
    binding_id: AuthorizationId,
    before_digest: [u8; 32],
    after_digest: [u8; 32],
}

impl BindingConfirmationStepCandidate {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn binding_id(&self) -> AuthorizationId {
        self.binding_id
    }
    pub fn before_digest(&self) -> &[u8; 32] {
        &self.before_digest
    }
    pub fn after_digest(&self) -> &[u8; 32] {
        &self.after_digest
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
pub enum ConfirmationSequenceError {
    #[error("confirmation source row or identity is invalid")]
    Invalid,
    #[error("a required confirmation set is missing or duplicated")]
    Incomplete,
    #[error("confirmation before-image or batch identity conflicts")]
    Conflict,
    #[error("confirmation source exceeds its bounded budget")]
    BudgetExceeded,
}

struct State {
    rule_set_id: AuthorizationId,
    confirmations: Vec<BindingConfirmationRecord>,
    removed: bool,
}

/// Check exact confirmation histories in input order. A newly bound identity
/// starts with its proposed confirmation only after its binding ID and
/// confirmation ID are independently proven unused by the database owner.
/// Unbinding preserves confirmation history and does not itself revoke it.
pub fn plan_binding_confirmation_sequence(
    batch: &GovernanceBatch,
    candidates: &[BindingConfirmationSetCandidate],
) -> Result<Vec<BindingConfirmationStepCandidate>, ConfirmationSequenceError> {
    if candidates.len() > MAX_SETS {
        return Err(ConfirmationSequenceError::BudgetExceeded);
    }
    let mut states = BTreeMap::new();
    let mut identities = BTreeSet::new();
    let mut total = 0usize;
    let mut used_bytes = 0usize;
    for candidate in candidates {
        total = total
            .checked_add(candidate.confirmations.len())
            .ok_or(ConfirmationSequenceError::BudgetExceeded)?;
        if total > MAX_CONFIRMATIONS {
            return Err(ConfirmationSequenceError::BudgetExceeded);
        }
        binding_confirmation_set_digest(
            candidate.binding_id,
            candidate.rule_set_id,
            &candidate.confirmations,
        )
        .map_err(|_| ConfirmationSequenceError::Invalid)?;
        for confirmation in &candidate.confirmations {
            account_confirmation(&mut used_bytes, confirmation)?;
            if !identities.insert(confirmation.confirmation_id) {
                return Err(ConfirmationSequenceError::Conflict);
            }
        }
        if states
            .insert(
                candidate.binding_id,
                State {
                    rule_set_id: candidate.rule_set_id,
                    confirmations: candidate.confirmations.clone(),
                    removed: false,
                },
            )
            .is_some()
        {
            return Err(ConfirmationSequenceError::Incomplete);
        }
    }
    let initial: BTreeSet<_> = states.keys().copied().collect();
    let mut used = BTreeSet::new();
    let mut steps = Vec::new();
    for change in batch.changes() {
        let (binding_id, before_digest, after_digest) = match &change.draft().action {
            GovernanceAction::BindRuleSet {
                binding,
                confirmation,
                ..
            } => {
                account_confirmation(&mut used_bytes, confirmation)?;
                if states.contains_key(&binding.binding_id)
                    || !identities.insert(confirmation.confirmation_id)
                {
                    return Err(ConfirmationSequenceError::Conflict);
                }
                total = total
                    .checked_add(1)
                    .ok_or(ConfirmationSequenceError::BudgetExceeded)?;
                if total > MAX_CONFIRMATIONS {
                    return Err(ConfirmationSequenceError::BudgetExceeded);
                }
                let before =
                    binding_confirmation_set_digest(binding.binding_id, binding.rule_set_id, &[])
                        .map_err(|_| ConfirmationSequenceError::Invalid)?;
                let confirmations = vec![confirmation.clone()];
                let after = binding_confirmation_set_digest(
                    binding.binding_id,
                    binding.rule_set_id,
                    &confirmations,
                )
                .map_err(|_| ConfirmationSequenceError::Invalid)?;
                states.insert(
                    binding.binding_id,
                    State {
                        rule_set_id: binding.rule_set_id,
                        confirmations,
                        removed: false,
                    },
                );
                (binding.binding_id, before, after)
            }
            GovernanceAction::UnbindRuleSet {
                binding_before,
                confirmation_set_digest,
                ..
            } => {
                let state = states
                    .get_mut(&binding_before.binding_id)
                    .ok_or(ConfirmationSequenceError::Incomplete)?;
                if state.removed || state.rule_set_id != binding_before.rule_set_id {
                    return Err(ConfirmationSequenceError::Conflict);
                }
                let digest = binding_confirmation_set_digest(
                    binding_before.binding_id,
                    state.rule_set_id,
                    &state.confirmations,
                )
                .map_err(|_| ConfirmationSequenceError::Invalid)?;
                if digest != *confirmation_set_digest {
                    return Err(ConfirmationSequenceError::Conflict);
                }
                state.removed = true;
                used.insert(binding_before.binding_id);
                (binding_before.binding_id, digest, digest)
            }
            GovernanceAction::SetUserCardState { .. }
            | GovernanceAction::RetireRuleSet
            | GovernanceAction::ReplaceRuleSetVersion { .. } => continue,
            GovernanceAction::ConfirmBinding {
                binding,
                confirmation,
                confirmation_set_digest,
                beneficiary_user_id,
            } => {
                use astral_types::unified_authorization::{
                    classify_binding_confirmations, parse_confirmation_time,
                    BindingConfirmationState,
                };
                let state = states
                    .get_mut(&binding.binding_id)
                    .ok_or(ConfirmationSequenceError::Incomplete)?;
                let before = binding_confirmation_set_digest(
                    binding.binding_id,
                    binding.rule_set_id,
                    &state.confirmations,
                )
                .map_err(|_| ConfirmationSequenceError::Invalid)?;
                if before != *confirmation_set_digest
                    || state.removed
                    || state.rule_set_id != binding.rule_set_id
                    || state.confirmations.iter().any(|c| {
                        c.revocation.is_none_or(|r| {
                            parse_confirmation_time(&confirmation.confirmed_at)
                                .is_none_or(|t| t < r.removed_at)
                        })
                    })
                    || !identities.insert(confirmation.confirmation_id)
                {
                    return Err(ConfirmationSequenceError::Conflict);
                }
                account_confirmation(&mut used_bytes, confirmation)?;
                total += 1;
                if total > MAX_CONFIRMATIONS || state.confirmations.len() >= 64 {
                    return Err(ConfirmationSequenceError::BudgetExceeded);
                }
                state.confirmations.push(confirmation.clone());
                if classify_binding_confirmations(
                    &state.confirmations,
                    binding.binding_id,
                    binding.rule_set_id,
                    *beneficiary_user_id,
                ) != BindingConfirmationState::Active
                {
                    return Err(ConfirmationSequenceError::Conflict);
                }
                let after = binding_confirmation_set_digest(
                    binding.binding_id,
                    binding.rule_set_id,
                    &state.confirmations,
                )
                .map_err(|_| ConfirmationSequenceError::Invalid)?;
                used.insert(binding.binding_id);
                (binding.binding_id, before, after)
            }
            GovernanceAction::RevokeConfirmation {
                binding_before: b,
                confirmation_id,
                confirmation_set_digest,
                beneficiary_user_id,
                revoked_at,
            } => {
                use astral_types::unified_authorization::{
                    prepare_binding_confirmation_revocation, BindingConfirmationRevocationInput,
                };
                let state = states
                    .get_mut(&b.binding_id)
                    .ok_or(ConfirmationSequenceError::Incomplete)?;
                if state.removed || state.rule_set_id != b.rule_set_id {
                    return Err(ConfirmationSequenceError::Conflict);
                }
                let rev =
                    prepare_binding_confirmation_revocation(BindingConfirmationRevocationInput {
                        binding_id: b.binding_id,
                        rule_set_id: b.rule_set_id,
                        beneficiary_user_id: *beneficiary_user_id,
                        confirmation_id: *confirmation_id,
                        expected_set_digest: *confirmation_set_digest,
                        confirmations: &state.confirmations,
                        revoked_by: batch.actor().user_id,
                        revoked_at: *revoked_at,
                        observed_at: *revoked_at,
                    })
                    .map_err(|_| ConfirmationSequenceError::Conflict)?;
                state.confirmations = rev.confirmations().to_vec();
                used.insert(b.binding_id);
                (b.binding_id, *rev.before_digest(), *rev.after_digest())
            }
        };
        steps.push(BindingConfirmationStepCandidate {
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            operation_id: change.event().operation_id,
            binding_id,
            before_digest,
            after_digest,
        });
    }
    if !initial.is_subset(&used) {
        return Err(ConfirmationSequenceError::Incomplete);
    }
    Ok(steps)
}

#[cfg(test)]
mod tests;
