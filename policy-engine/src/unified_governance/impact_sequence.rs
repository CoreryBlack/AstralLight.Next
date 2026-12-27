//! Track candidate affected bindings in governance batch order.

use std::collections::{BTreeMap, BTreeSet};

use astral_types::unified_authorization::{
    AuthorizationId, GovernanceAction, GovernanceBatch, OwnerScope, TenantScope, ValidityWindow,
};
use sha2::{Digest, Sha256};

use super::GovernanceImpactKind;

const MAX_SETS: usize = 64;
const MAX_CONSUMERS: usize = 4096;
const MAX_IMPACT_ROWS: usize = 4096;

/// One possible beneficiary of a shared rule set. The source owner must prove
/// ownership, tenant, completeness, confirmation and current state separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AffectedBindingCandidate {
    pub binding_id: AuthorizationId,
    pub rule_set_id: AuthorizationId,
    pub user_card_id: AuthorizationId,
    pub beneficiary_user_id: AuthorizationId,
    pub tenant_id: AuthorizationId,
    pub owner_scope: OwnerScope,
    pub tenant_scope: TenantScope,
    pub validity: Option<ValidityWindow>,
}

/// Explicit reverse-index observation, including an empty candidate.
/// The supplied list alone is not proof of completeness or publication.
#[derive(Clone, Debug)]
pub struct RuleSetConsumersCandidate {
    pub rule_set_id: AuthorizationId,
    pub coverage: ImpactCoverageCandidate,
    pub bindings: Vec<AffectedBindingCandidate>,
}

/// A caller's scan shape, not proof that the scan actually covered its range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImpactCoverageCandidate {
    ChangedBindingsOnly,
    FullRuleSet,
}

/// Bounded per-operation list and its batch-bound digest. It does not cover
/// resource targets, rule effects, time windows or actor authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceImpactStepCandidate {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    operation_id: AuthorizationId,
    kind: GovernanceImpactKind,
    affected: Vec<AffectedBindingCandidate>,
    digest: [u8; 32],
}

impl GovernanceImpactStepCandidate {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn kind(&self) -> GovernanceImpactKind {
        self.kind
    }
    pub fn affected(&self) -> &[AffectedBindingCandidate] {
        &self.affected
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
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
pub enum ImpactSequenceError {
    #[error("affected binding or identity is invalid")]
    Invalid,
    #[error("required reverse-index candidate is missing or duplicated")]
    Incomplete,
    #[error("affected binding or tenant conflicts with the batch")]
    Conflict,
    #[error("candidate impact scope exceeds its bounded budget")]
    BudgetExceeded,
}

fn valid(binding: AffectedBindingCandidate) -> bool {
    [
        binding.binding_id,
        binding.rule_set_id,
        binding.user_card_id,
        binding.beneficiary_user_id,
        binding.tenant_id,
    ]
    .into_iter()
    .all(|id| id.as_bytes() != &[0; 16])
        && binding.validity.is_none_or(|window| window.is_valid())
}

fn optional_time(hash: &mut Sha256, value: Option<i64>) {
    match value {
        Some(value) => {
            hash.update([1]);
            hash.update(value.to_be_bytes());
        }
        None => hash.update([0]),
    }
}

fn impact_digest(
    batch: &GovernanceBatch,
    operation_id: AuthorizationId,
    kind: GovernanceImpactKind,
    affected: &[AffectedBindingCandidate],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance/affected-bindings/2\0");
    hash.update(batch.batch_id().as_bytes());
    hash.update(batch.digest());
    hash.update(operation_id.as_bytes());
    hash.update([match kind {
        GovernanceImpactKind::BindingGrant => 1,
        GovernanceImpactKind::BindingRemoval => 2,
        GovernanceImpactKind::SharedVersionChange => 3,
    }]);
    hash.update((affected.len() as u64).to_be_bytes());
    for row in affected {
        for id in [
            row.binding_id,
            row.rule_set_id,
            row.user_card_id,
            row.beneficiary_user_id,
            row.tenant_id,
        ] {
            hash.update(id.as_bytes());
        }
        hash.update([match row.owner_scope {
            OwnerScope::SelfUser => 1,
            OwnerScope::AllUsers => 2,
        }]);
        hash.update([match row.tenant_scope {
            TenantScope::SelfTenant => 1,
            TenantScope::SelfAndDescendants => 2,
        }]);
        let window = ValidityWindow::normalize_optional(row.validity);
        optional_time(&mut hash, window.and_then(|value| value.from));
        optional_time(&mut hash, window.and_then(|value| value.until));
    }
    hash.finalize().into()
}

/// Simulate all bindings in input order. Unconfirmed and expired but unremoved
/// bindings must be included because later changes may reactivate them. Missing
/// reverse indexes never mean empty. Only same-tenant consumers are supported;
/// cross-tenant sharing requires a separately proven scope contract.
pub fn plan_governance_impact_sequence(
    batch: &GovernanceBatch,
    candidates: &[RuleSetConsumersCandidate],
) -> Result<Vec<GovernanceImpactStepCandidate>, ImpactSequenceError> {
    if candidates.len() > MAX_SETS {
        return Err(ImpactSequenceError::BudgetExceeded);
    }
    let full_sets: BTreeSet<_> = batch
        .changes()
        .iter()
        .filter(|change| {
            matches!(
                change.draft().action,
                GovernanceAction::ReplaceRuleSetVersion { .. }
                    | GovernanceAction::RetireRuleSet
                    | GovernanceAction::SetUserCardState { .. }
            )
        })
        .flat_map(|change| change.draft().rule_sets().iter().map(|h| h.rule_set_id))
        .collect();
    let mut sets = BTreeMap::new();
    let mut seen_bindings = BTreeSet::new();
    let mut total = 0usize;
    for candidate in candidates {
        if full_sets.contains(&candidate.rule_set_id)
            && candidate.coverage != ImpactCoverageCandidate::FullRuleSet
        {
            return Err(ImpactSequenceError::Incomplete);
        }
        if candidate.rule_set_id.as_bytes() == &[0; 16] {
            return Err(ImpactSequenceError::Invalid);
        }
        total = total
            .checked_add(candidate.bindings.len())
            .ok_or(ImpactSequenceError::BudgetExceeded)?;
        if total > MAX_CONSUMERS {
            return Err(ImpactSequenceError::BudgetExceeded);
        }
        let mut cards = BTreeSet::new();
        let mut bindings = BTreeMap::new();
        for source in &candidate.bindings {
            let mut row = *source;
            row.validity = ValidityWindow::normalize_optional(row.validity);
            if !valid(row) {
                return Err(ImpactSequenceError::Invalid);
            }
            if row.rule_set_id != candidate.rule_set_id
                || row.tenant_id != batch.target_tenant_id()
                || !seen_bindings.insert(row.binding_id)
                || !cards.insert(row.user_card_id)
            {
                return Err(ImpactSequenceError::Conflict);
            }
            bindings.insert(row.binding_id, row);
        }
        if sets.insert(candidate.rule_set_id, bindings).is_some() {
            return Err(ImpactSequenceError::Incomplete);
        }
    }
    let mut used = BTreeSet::new();
    let mut impact_count = 0usize;
    let mut steps = Vec::with_capacity(batch.changes().len());
    for change in batch.changes() {
        let draft = change.draft();
        let (kind, affected) = if let GovernanceAction::SetUserCardState {
            user_card_id,
            beneficiary_user_id,
            enable,
            rule_sets,
        } = &draft.action
        {
            let mut rows = Vec::new();
            for h in rule_sets {
                used.insert(h.rule_set_id);
                let row = sets
                    .get(&h.rule_set_id)
                    .and_then(|bs| {
                        bs.values().find(|b| {
                            b.user_card_id == *user_card_id
                                && b.beneficiary_user_id == *beneficiary_user_id
                        })
                    })
                    .ok_or(ImpactSequenceError::Incomplete)?;
                rows.push(*row);
            }
            (
                if *enable {
                    GovernanceImpactKind::BindingGrant
                } else {
                    GovernanceImpactKind::BindingRemoval
                },
                rows,
            )
        } else {
            let set_id = draft
                .expected_rule_set
                .as_ref()
                .ok_or(ImpactSequenceError::Incomplete)?
                .rule_set_id;
            let bindings = sets
                .get_mut(&set_id)
                .ok_or(ImpactSequenceError::Incomplete)?;
            used.insert(set_id);
            match &draft.action {
                GovernanceAction::SetUserCardState { .. } => unreachable!(),
                GovernanceAction::BindRuleSet {
                    beneficiary_user_id,
                    binding,
                    ..
                } => {
                    let row = AffectedBindingCandidate {
                        binding_id: binding.binding_id,
                        rule_set_id: set_id,
                        user_card_id: binding.user_card_id,
                        beneficiary_user_id: *beneficiary_user_id,
                        tenant_id: draft.target_tenant_id,
                        owner_scope: binding.owner_scope,
                        tenant_scope: binding.tenant_scope,
                        validity: ValidityWindow::normalize_optional(binding.validity),
                    };
                    if !valid(row)
                        || !seen_bindings.insert(row.binding_id)
                        || bindings
                            .values()
                            .any(|existing| existing.user_card_id == row.user_card_id)
                    {
                        return Err(ImpactSequenceError::Conflict);
                    }
                    total = total
                        .checked_add(1)
                        .ok_or(ImpactSequenceError::BudgetExceeded)?;
                    if total > MAX_CONSUMERS {
                        return Err(ImpactSequenceError::BudgetExceeded);
                    }
                    bindings.insert(row.binding_id, row);
                    (GovernanceImpactKind::BindingGrant, vec![row])
                }
                GovernanceAction::ConfirmBinding {
                    binding: binding_before,
                    beneficiary_user_id,
                    ..
                }
                | GovernanceAction::RevokeConfirmation {
                    binding_before,
                    beneficiary_user_id,
                    ..
                }
                | GovernanceAction::UnbindRuleSet {
                    beneficiary_user_id,
                    binding_before,
                    ..
                } => {
                    let expected = AffectedBindingCandidate {
                        binding_id: binding_before.binding_id,
                        rule_set_id: set_id,
                        user_card_id: binding_before.user_card_id,
                        beneficiary_user_id: *beneficiary_user_id,
                        tenant_id: draft.target_tenant_id,
                        owner_scope: binding_before.owner_scope,
                        tenant_scope: binding_before.tenant_scope,
                        validity: ValidityWindow::normalize_optional(binding_before.validity),
                    };
                    if bindings.get(&expected.binding_id).copied() != Some(expected) {
                        return Err(ImpactSequenceError::Conflict);
                    }
                    if matches!(draft.action, GovernanceAction::UnbindRuleSet { .. }) {
                        bindings.remove(&expected.binding_id);
                    }
                    (
                        if matches!(draft.action, GovernanceAction::ConfirmBinding { .. }) {
                            GovernanceImpactKind::BindingGrant
                        } else {
                            GovernanceImpactKind::BindingRemoval
                        },
                        vec![expected],
                    )
                }
                GovernanceAction::RetireRuleSet
                | GovernanceAction::ReplaceRuleSetVersion { .. } => {
                    impact_count = impact_count
                        .checked_add(bindings.len())
                        .ok_or(ImpactSequenceError::BudgetExceeded)?;
                    if impact_count > MAX_IMPACT_ROWS {
                        return Err(ImpactSequenceError::BudgetExceeded);
                    }
                    (
                        GovernanceImpactKind::SharedVersionChange,
                        bindings.values().copied().collect(),
                    )
                }
            }
        };
        if kind != GovernanceImpactKind::SharedVersionChange {
            impact_count = impact_count
                .checked_add(affected.len())
                .ok_or(ImpactSequenceError::BudgetExceeded)?;
            if impact_count > MAX_IMPACT_ROWS {
                return Err(ImpactSequenceError::BudgetExceeded);
            }
        }
        let digest = impact_digest(batch, change.event().operation_id, kind, &affected);
        steps.push(GovernanceImpactStepCandidate {
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            operation_id: change.event().operation_id,
            kind,
            affected,
            digest,
        });
    }
    if used.len() != sets.len() {
        return Err(ImpactSequenceError::Incomplete);
    }
    Ok(steps)
}
