//! Simulate ordered card-binding changes without granting or writing anything.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use astral_types::unified_authorization::{
    validate_card_binding_rows, AuthorizationId, BindingLayer, BindingRecord, GovernanceAction,
    GovernanceBatch, OwnerScope, Removal, TenantScope, ValidityWindow,
};
use sha2::{Digest, Sha256};

const MAX_CARDS: usize = 64;
const MAX_BINDINGS: usize = 4096;

/// Caller-provided snapshot of one card. Completeness, ownership, provenance,
/// confirmation authority and current DB state are not established here.
#[derive(Clone, Debug)]
pub struct BindingSetCandidate {
    pub user_card_id: AuthorizationId,
    pub owner_user_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub generation: NonZeroU64,
    pub bindings: Vec<BindingRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayClassificationCandidate {
    NotOverlay,
    OverlayOnly,
    HasBase,
}

/// Exact local simulation step, not an authority or commit proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingStepCandidate {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    operation_id: AuthorizationId,
    user_card_id: AuthorizationId,
    previous_generation: NonZeroU64,
    next_generation: NonZeroU64,
    before_digest: [u8; 32],
    after_digest: [u8; 32],
    overlay: OverlayClassificationCandidate,
}

impl BindingStepCandidate {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn user_card_id(&self) -> AuthorizationId {
        self.user_card_id
    }
    pub fn previous_generation(&self) -> NonZeroU64 {
        self.previous_generation
    }
    pub fn next_generation(&self) -> NonZeroU64 {
        self.next_generation
    }
    pub fn before_digest(&self) -> &[u8; 32] {
        &self.before_digest
    }
    pub fn after_digest(&self) -> &[u8; 32] {
        &self.after_digest
    }
    pub fn overlay(&self) -> OverlayClassificationCandidate {
        self.overlay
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
pub enum BindingSequenceError {
    #[error("candidate card or binding scope is invalid")]
    Invalid,
    #[error("required candidate card state is missing or duplicated")]
    Incomplete,
    #[error("candidate identity, generation or before-image conflicts")]
    Conflict,
    #[error("candidate batch exceeds its bounded input budget")]
    BudgetExceeded,
}

fn field(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}
fn optional_time(hash: &mut Sha256, value: Option<i64>) {
    match value {
        None => field(hash, &[0]),
        Some(value) => {
            field(hash, &[1]);
            field(hash, &value.to_be_bytes());
        }
    }
}
fn window(hash: &mut Sha256, value: Option<ValidityWindow>) {
    match value {
        None => field(hash, &[0]),
        Some(value) => {
            field(hash, &[1]);
            optional_time(hash, value.from);
            optional_time(hash, value.until);
        }
    }
}

fn state_digest(state: &BindingSetCandidate) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance/binding-state/1\0");
    for id in [state.user_card_id, state.owner_user_id, state.tenant_id] {
        field(&mut hash, id.as_bytes());
    }
    field(&mut hash, &state.generation.get().to_be_bytes());
    // The source reader captures live bindings; a removed row retained for
    // in-batch validation must not make the next database observation hash
    // differently. Historical identity uniqueness is checked separately.
    let mut bindings: Vec<_> = state
        .bindings
        .iter()
        .filter(|binding| binding.removal.is_none())
        .collect();
    bindings.sort_unstable_by_key(|binding| binding.binding_id);
    field(&mut hash, &(bindings.len() as u64).to_be_bytes());
    for binding in bindings {
        for id in [
            binding.binding_id,
            binding.user_card_id,
            binding.rule_set_id,
        ] {
            field(&mut hash, id.as_bytes());
        }
        field(
            &mut hash,
            &[match binding.layer {
                BindingLayer::Base => 1,
                BindingLayer::Overlay => 2,
            }],
        );
        window(&mut hash, binding.validity);
        field(
            &mut hash,
            &[match binding.owner_scope {
                OwnerScope::SelfUser => 1,
                OwnerScope::AllUsers => 2,
            }],
        );
        field(
            &mut hash,
            &[match binding.tenant_scope {
                TenantScope::SelfTenant => 1,
                TenantScope::SelfAndDescendants => 2,
            }],
        );
        match binding.removal {
            None => field(&mut hash, &[0]),
            Some(removal) => {
                field(&mut hash, &[1]);
                field(&mut hash, &removal.removed_at.to_be_bytes());
                field(&mut hash, removal.removed_by.as_bytes());
            }
        }
    }
    hash.finalize().into()
}

/// Simulate every binding mutation in order against bounded candidate sets.
/// Existing unremoved BASE bindings count even if expired or unconfirmed, as
/// in the unified source model. Missing sets never mean empty sets. Results do
/// not prove source completeness, version/confirmation authority, target
/// eligibility, impact coverage, policy admission, or transaction commit.
pub fn plan_binding_sequence(
    batch: &GovernanceBatch,
    candidates: &[BindingSetCandidate],
) -> Result<Vec<BindingStepCandidate>, BindingSequenceError> {
    if candidates.len() > MAX_CARDS {
        return Err(BindingSequenceError::BudgetExceeded);
    }
    let mut states = BTreeMap::new();
    let mut total = 0usize;
    for candidate in candidates {
        total = total
            .checked_add(candidate.bindings.len())
            .ok_or(BindingSequenceError::BudgetExceeded)?;
        if total > MAX_BINDINGS {
            return Err(BindingSequenceError::BudgetExceeded);
        }
        if [
            candidate.user_card_id,
            candidate.owner_user_id,
            candidate.tenant_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || candidate.generation.get() == u64::MAX
            || validate_card_binding_rows(candidate.user_card_id, &candidate.bindings).is_err()
        {
            return Err(BindingSequenceError::Invalid);
        }
        let mut normalized = candidate.clone();
        for binding in &mut normalized.bindings {
            binding.validity = ValidityWindow::normalize_optional(binding.validity);
        }
        if states.insert(candidate.user_card_id, normalized).is_some() {
            return Err(BindingSequenceError::Incomplete);
        }
    }
    let mut used = BTreeSet::new();
    let mut result = Vec::new();
    for change in batch.changes() {
        let draft = change.draft();
        let (card, beneficiary) = match &draft.action {
            GovernanceAction::SetUserCardState {
                beneficiary_user_id,
                user_card_id,
                ..
            } => (*user_card_id, *beneficiary_user_id),
            GovernanceAction::ConfirmBinding {
                beneficiary_user_id,
                binding,
                ..
            }
            | GovernanceAction::BindRuleSet {
                beneficiary_user_id,
                binding,
                ..
            } => (binding.user_card_id, *beneficiary_user_id),
            GovernanceAction::RevokeConfirmation {
                beneficiary_user_id,
                binding_before,
                ..
            }
            | GovernanceAction::UnbindRuleSet {
                beneficiary_user_id,
                binding_before,
                ..
            } => (binding_before.user_card_id, *beneficiary_user_id),
            GovernanceAction::RetireRuleSet | GovernanceAction::ReplaceRuleSetVersion { .. } => {
                continue
            }
        };
        let state = states
            .get_mut(&card)
            .ok_or(BindingSequenceError::Incomplete)?;
        used.insert(card);
        let expected = draft
            .expected_binding_set
            .ok_or(BindingSequenceError::Invalid)?;
        if expected.user_card_id != card
            || state.owner_user_id != beneficiary
            || state.tenant_id != draft.target_tenant_id
            || state.generation != expected.generation
            || change.event().previous_generation != state.generation
        {
            return Err(BindingSequenceError::Conflict);
        }
        let before_digest = state_digest(state);
        let overlay = match &draft.action {
            GovernanceAction::ConfirmBinding { binding, .. }
            | GovernanceAction::RevokeConfirmation {
                binding_before: binding,
                ..
            } => {
                if !state.bindings.contains(binding) {
                    return Err(BindingSequenceError::Conflict);
                }
                OverlayClassificationCandidate::NotOverlay
            }
            GovernanceAction::SetUserCardState { rule_sets, .. } => {
                let ids: BTreeSet<_> = state
                    .bindings
                    .iter()
                    .filter(|b| b.removal.is_none())
                    .map(|b| b.rule_set_id)
                    .collect();
                if ids.into_iter().ne(rule_sets.iter().map(|s| s.rule_set_id)) {
                    return Err(BindingSequenceError::Incomplete);
                }
                OverlayClassificationCandidate::NotOverlay
            }
            GovernanceAction::BindRuleSet { binding, .. } => {
                let overlay = if binding.layer != BindingLayer::Overlay {
                    OverlayClassificationCandidate::NotOverlay
                } else if state
                    .bindings
                    .iter()
                    .any(|row| row.removal.is_none() && row.layer == BindingLayer::Base)
                {
                    OverlayClassificationCandidate::HasBase
                } else {
                    OverlayClassificationCandidate::OverlayOnly
                };
                total = total
                    .checked_add(1)
                    .ok_or(BindingSequenceError::BudgetExceeded)?;
                if total > MAX_BINDINGS {
                    return Err(BindingSequenceError::BudgetExceeded);
                }
                state.bindings.push(binding.clone());
                overlay
            }
            GovernanceAction::UnbindRuleSet {
                binding_before,
                removed_at,
                ..
            } => {
                let row = state
                    .bindings
                    .iter_mut()
                    .find(|row| row.binding_id == binding_before.binding_id)
                    .ok_or(BindingSequenceError::Conflict)?;
                if row != binding_before {
                    return Err(BindingSequenceError::Conflict);
                }
                row.removal = Some(Removal {
                    removed_at: *removed_at,
                    removed_by: draft.actor.user_id,
                });
                OverlayClassificationCandidate::NotOverlay
            }
            GovernanceAction::RetireRuleSet | GovernanceAction::ReplaceRuleSetVersion { .. } => {
                unreachable!()
            }
        };
        if validate_card_binding_rows(card, &state.bindings).is_err() {
            return Err(BindingSequenceError::Conflict);
        }
        state.generation = change.event().next_generation;
        result.push(BindingStepCandidate {
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            operation_id: change.event().operation_id,
            user_card_id: card,
            previous_generation: expected.generation,
            next_generation: state.generation,
            before_digest,
            after_digest: state_digest(state),
            overlay,
        });
    }
    if used.len() != states.len() {
        return Err(BindingSequenceError::Incomplete);
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
