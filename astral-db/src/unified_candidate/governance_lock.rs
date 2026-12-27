//! Lock bounded card-binding state for a future governed source transaction.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, BindingRecord, GovernanceAction, GovernanceBatch, UserCardState,
    ValidityWindow,
};
use policy_engine::unified_governance::{
    plan_binding_sequence, BindingSequenceError, BindingSetCandidate, BindingStepCandidate,
};
use sqlx::{MySql, Row, Transaction};

use super::{binding_layer, generation, id, owner_scope, removal, tenant_scope};
use crate::UnifiedDatabaseAuthority;

const MAX_CARDS: usize = 64;
const MAX_BINDINGS: usize = 4096;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum GovernanceBindingLockError {
    #[error("invalid governance lock budget")]
    InvalidRequest,
    #[error("governance source facts are missing or inconsistent")]
    Conflict,
    #[error("governance source exceeds its bounded lock budget")]
    BudgetExceeded,
    #[error("governance lock or database result is unknown")]
    Unknown,
}

/// Holds the caller's transaction and all obtained row locks. This guard and
/// its steps are candidates only: they do not authorize a change, establish
/// confirmation authority or prove a complete published state.
pub struct LockedGovernanceBindingCandidates<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    steps: Vec<BindingStepCandidate>,
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    observed_at: i64,
}

impl<'db> LockedGovernanceBindingCandidates<'_, 'db> {
    pub fn steps(&self) -> &[BindingStepCandidate] {
        &self.steps
    }

    /// Reuses the same caller-owned transaction and locks. The caller must
    /// still obtain PolicyEngine admission and recheck every other owner.
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    /// Lock rule-set dependencies after the tenant, cards and binding IDs in
    /// this same transaction. Other authority and admission checks remain.
    pub async fn lock_rule_sets<'b>(
        &'b mut self,
        authority: &UnifiedDatabaseAuthority,
        batch: &GovernanceBatch,
        timeout: Duration,
    ) -> Result<super::LockedGovernanceRuleSetCandidates<'b, 'db>, GovernanceBindingLockError> {
        if self.batch_id != batch.batch_id() || self.batch_digest != *batch.digest() {
            return Err(GovernanceBindingLockError::Conflict);
        }
        super::governance_rule_set_lock::lock(
            self.transaction,
            authority,
            batch,
            self.observed_at,
            timeout,
        )
        .await
    }
}

fn unknown<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Unknown
}
fn invalid<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Conflict
}

fn target_cards(
    batch: &GovernanceBatch,
) -> Result<
    (
        BTreeMap<AuthorizationId, AuthorizationId>,
        BTreeSet<AuthorizationId>,
    ),
    GovernanceBindingLockError,
> {
    let mut cards = BTreeMap::new();
    let mut new_bindings = BTreeSet::new();
    for change in batch.changes() {
        let (card, beneficiary) = match &change.draft().action {
            GovernanceAction::BindRuleSet {
                beneficiary_user_id,
                binding,
                ..
            } => {
                if !new_bindings.insert(binding.binding_id) {
                    return Err(GovernanceBindingLockError::Conflict);
                }
                (binding.user_card_id, *beneficiary_user_id)
            }
            GovernanceAction::SetUserCardState {
                user_card_id,
                beneficiary_user_id,
                ..
            } => (*user_card_id, *beneficiary_user_id),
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
            } => (binding_before.user_card_id, *beneficiary_user_id),
            GovernanceAction::RetireRuleSet | GovernanceAction::ReplaceRuleSetVersion { .. } => {
                continue
            }
        };
        if cards
            .insert(card, beneficiary)
            .is_some_and(|previous| previous != beneficiary)
        {
            return Err(GovernanceBindingLockError::Conflict);
        }
    }
    if cards.len() > MAX_CARDS {
        return Err(GovernanceBindingLockError::BudgetExceeded);
    }
    Ok((cards, new_bindings))
}

/// Locks tenant, cards and current card bindings in sorted order, checks that
/// new binding IDs were never used, then simulates the exact batch sequence.
/// All writers must follow compatible locks and generation advancement before
/// this can contribute to a real commit guard. The caller bounds the *entire*
/// transaction, performs no network/MQ inside it, and must roll back and
/// discard its connection on any error, cancellation or timeout.
pub async fn lock_governance_binding_candidates<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    batch: &GovernanceBatch,
    observed_at: i64,
    timeout: Duration,
) -> Result<LockedGovernanceBindingCandidates<'a, 'db>, GovernanceBindingLockError> {
    if observed_at <= 0 || timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(GovernanceBindingLockError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        lock_inner(transaction, authority, batch, observed_at),
    )
    .await
    .unwrap_or(Err(GovernanceBindingLockError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(GovernanceBindingLockError::InvalidRequest) => "invalid",
        Err(GovernanceBindingLockError::Conflict) => "conflict",
        Err(GovernanceBindingLockError::BudgetExceeded) => "budget",
        Err(GovernanceBindingLockError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_governance_binding_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_binding_lock_total", "outcome" => outcome)
        .increment(1);
    let steps = result?;
    Ok(LockedGovernanceBindingCandidates {
        transaction,
        steps,
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        observed_at,
    })
}

async fn lock_inner(
    transaction: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    batch: &GovernanceBatch,
    observed_at: i64,
) -> Result<Vec<BindingStepCandidate>, GovernanceBindingLockError> {
    authority.verify_in_tx(transaction).await.map_err(unknown)?;
    let rows = lock_rows(transaction, batch, observed_at).await?;
    authority.verify_in_tx(transaction).await.map_err(unknown)?;
    Ok(rows)
}

pub(super) async fn lock_rows(
    transaction: &mut Transaction<'_, MySql>,
    batch: &GovernanceBatch,
    observed_at: i64,
) -> Result<Vec<BindingStepCandidate>, GovernanceBindingLockError> {
    let (cards, new_bindings) = target_cards(batch)?;
    {
        let tenant = sqlx::query("SELECT LEFT(tenant_id,17) AS tenant_id FROM memory_tenant WHERE tenant_id=? AND tenant_state='ACTIVE' FOR UPDATE")
            .bind(batch.target_tenant_id().as_bytes().as_slice()).fetch_optional(&mut **transaction).await.map_err(unknown)?
            .ok_or(GovernanceBindingLockError::Conflict)?;
        let tenant_id = id(tenant.try_get("tenant_id").map_err(unknown)?).map_err(invalid)?;
        if tenant_id != batch.target_tenant_id() {
            return Err(GovernanceBindingLockError::Conflict);
        }
    }
    let mut candidates = Vec::with_capacity(cards.len());
    let mut total = 0usize;
    for (card, beneficiary) in cards {
        let row = sqlx::query("SELECT LEFT(user_id,17) AS user_id, LEFT(tenant_id,17) AS tenant_id,status, binding_set_generation \
             FROM memory_user_card WHERE user_card_id=? FOR UPDATE")
            .bind(card.as_bytes().as_slice()).fetch_optional(&mut **transaction).await.map_err(unknown)?
            .ok_or(GovernanceBindingLockError::Conflict)?;
        let owner = id(row.try_get("user_id").map_err(unknown)?).map_err(invalid)?;
        let tenant = id(row.try_get("tenant_id").map_err(unknown)?).map_err(invalid)?;
        let revision =
            generation(row.try_get("binding_set_generation").map_err(unknown)?).map_err(invalid)?;
        let state = super::card_state(&row.try_get::<Vec<u8>, _>("status").map_err(unknown)?)
            .map_err(invalid)?;
        for change in batch.changes() {
            if let GovernanceAction::SetUserCardState {
                user_card_id,
                enable,
                ..
            } = &change.draft().action
            {
                if *user_card_id == card
                    && state
                        != if *enable {
                            UserCardState::Disabled
                        } else {
                            UserCardState::Active
                        }
                {
                    return Err(GovernanceBindingLockError::Conflict);
                }
            }
        }
        if owner != beneficiary || tenant != batch.target_tenant_id() {
            return Err(GovernanceBindingLockError::Conflict);
        }
        let remaining = MAX_BINDINGS
            .checked_sub(total)
            .ok_or(GovernanceBindingLockError::BudgetExceeded)?;
        let rows = sqlx::query("SELECT LEFT(binding_id,17) AS binding_id, LEFT(user_card_id,17) AS user_card_id, \
            LEFT(rule_set_id,17) AS rule_set_id, LEFT(binding_layer,8) AS binding_layer, valid_from, valid_until, \
            LEFT(owner_scope,25) AS owner_scope, LEFT(tenant_scope,25) AS tenant_scope, removed_at, \
            LEFT(removed_by,17) AS removed_by FROM memory_card_rule_set_binding WHERE user_card_id=? \
            AND (removed_at IS NULL OR removed_at <= 0 OR removed_at > ? OR removed_by IS NULL OR removed_by=X'00000000000000000000000000000000') \
            ORDER BY binding_id LIMIT ? FOR UPDATE")
            .bind(card.as_bytes().as_slice()).bind(observed_at).bind((remaining + 1) as i64)
            .fetch_all(&mut **transaction).await.map_err(unknown)?;
        if rows.len() > remaining {
            return Err(GovernanceBindingLockError::BudgetExceeded);
        }
        total += rows.len();
        let mut bindings = Vec::with_capacity(rows.len());
        for row in rows {
            let removed = removal(
                row.try_get("removed_at").map_err(unknown)?,
                row.try_get("removed_by").map_err(unknown)?,
            )
            .map_err(invalid)?;
            if removed.is_some_and(|value| !value.is_effective_at(observed_at)) {
                return Err(GovernanceBindingLockError::Conflict);
            }
            bindings.push(BindingRecord {
                binding_id: id(row.try_get("binding_id").map_err(unknown)?).map_err(invalid)?,
                user_card_id: id(row.try_get("user_card_id").map_err(unknown)?).map_err(invalid)?,
                rule_set_id: id(row.try_get("rule_set_id").map_err(unknown)?).map_err(invalid)?,
                layer: binding_layer(
                    &row.try_get::<Vec<u8>, _>("binding_layer")
                        .map_err(unknown)?,
                )
                .map_err(invalid)?,
                validity: ValidityWindow::normalize_optional(Some(ValidityWindow {
                    from: row.try_get("valid_from").map_err(unknown)?,
                    until: row.try_get("valid_until").map_err(unknown)?,
                })),
                owner_scope: owner_scope(
                    &row.try_get::<Vec<u8>, _>("owner_scope").map_err(unknown)?,
                )
                .map_err(invalid)?,
                tenant_scope: tenant_scope(
                    &row.try_get::<Vec<u8>, _>("tenant_scope").map_err(unknown)?,
                )
                .map_err(invalid)?,
                removal: removed,
            });
        }
        candidates.push(BindingSetCandidate {
            user_card_id: card,
            owner_user_id: owner,
            tenant_id: tenant,
            generation: revision,
            bindings,
        });
    }
    for binding_id in new_bindings {
        let existing = sqlx::query(
            "SELECT binding_id FROM memory_card_rule_set_binding WHERE binding_id=? FOR UPDATE",
        )
        .bind(binding_id.as_bytes().as_slice())
        .fetch_optional(&mut **transaction)
        .await
        .map_err(unknown)?;
        if existing.is_some() {
            return Err(GovernanceBindingLockError::Conflict);
        }
    }
    let steps = plan_binding_sequence(batch, &candidates).map_err(|error| match error {
        BindingSequenceError::BudgetExceeded => GovernanceBindingLockError::BudgetExceeded,
        BindingSequenceError::Invalid
        | BindingSequenceError::Incomplete
        | BindingSequenceError::Conflict => GovernanceBindingLockError::Conflict,
    })?;
    Ok(steps)
}
