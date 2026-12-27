//! Rule-set head locks following the binding candidate lock order.

use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, ExpectedRuleSet, GovernanceAction, GovernanceBatch,
    IntegrityCheckedRuleSetVersion, RuleSetState,
};
use policy_engine::unified_governance::{
    plan_rule_set_sequence, RuleSetHeadCandidate, RuleSetSequenceError, RuleSetStepCandidate,
    RuleSetVersionCandidate,
};
use sqlx::{MySql, Row, Transaction};

use crate::UnifiedDatabaseAuthority;

use super::{generation, id, GovernanceBindingLockError};

const MAX_RULE_SETS: usize = 64;
const MAX_CONTENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_HASH_INPUT_BYTES: usize = MAX_CONTENT_BYTES + 1024;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Holds the same transaction and its rule-set locks. Steps describe only
/// observed source candidates, never admission, confirmation or publication.
pub struct LockedGovernanceRuleSetCandidates<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    steps: Vec<RuleSetStepCandidate>,
    versions: Vec<RuleSetVersionCandidate>,
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    observed_at: i64,
}

impl<'db> LockedGovernanceRuleSetCandidates<'_, 'db> {
    pub fn steps(&self) -> &[RuleSetStepCandidate] {
        &self.steps
    }

    /// Hash-checked before-images from these locks, not authority proof.
    pub fn versions(&self) -> &[RuleSetVersionCandidate] {
        &self.versions
    }

    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    /// Lock exact binding-confirmation before-images for this same batch.
    /// The time is only a candidate until the deployment's clock is proven.
    pub async fn lock_binding_confirmations<'b>(
        &'b mut self,
        authority: &UnifiedDatabaseAuthority,
        batch: &GovernanceBatch,
        observed_at: i64,
        timeout: Duration,
    ) -> Result<super::LockedGovernanceConfirmationCandidates<'b, 'db>, GovernanceBindingLockError>
    {
        if self.batch_id != batch.batch_id()
            || self.batch_digest != *batch.digest()
            || self.observed_at != observed_at
        {
            return Err(GovernanceBindingLockError::Conflict);
        }
        super::governance_confirmation_lock::lock(
            self.transaction,
            authority,
            batch,
            observed_at,
            timeout,
        )
        .await
    }
}

fn unknown<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Unknown
}
fn conflict<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Conflict
}

/// Only callable through the binding guard, which has already locked the same
/// batch's tenant, cards and new binding IDs. The caller must bound the entire
/// transaction and discard its connection on error, cancellation or timeout.
pub(super) async fn lock<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    batch: &GovernanceBatch,
    observed_at: i64,
    timeout: Duration,
) -> Result<LockedGovernanceRuleSetCandidates<'a, 'db>, GovernanceBindingLockError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(GovernanceBindingLockError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, lock_inner(transaction, authority, batch))
        .await
        .unwrap_or(Err(GovernanceBindingLockError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(GovernanceBindingLockError::InvalidRequest) => "invalid",
        Err(GovernanceBindingLockError::Conflict) => "conflict",
        Err(GovernanceBindingLockError::BudgetExceeded) => "budget",
        Err(GovernanceBindingLockError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_governance_rule_set_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_rule_set_lock_total", "outcome" => outcome)
        .increment(1);
    let (steps, versions) = result?;
    Ok(LockedGovernanceRuleSetCandidates {
        transaction,
        steps,
        versions,
        batch_id: batch.batch_id(),
        batch_digest: *batch.digest(),
        observed_at,
    })
}

async fn lock_inner(
    transaction: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    batch: &GovernanceBatch,
) -> Result<(Vec<RuleSetStepCandidate>, Vec<RuleSetVersionCandidate>), GovernanceBindingLockError> {
    authority.verify_in_tx(transaction).await.map_err(unknown)?;
    let rows = lock_rows(transaction, batch).await?;
    authority.verify_in_tx(transaction).await.map_err(unknown)?;
    Ok(rows)
}

pub(super) async fn lock_rows(
    transaction: &mut Transaction<'_, MySql>,
    batch: &GovernanceBatch,
) -> Result<(Vec<RuleSetStepCandidate>, Vec<RuleSetVersionCandidate>), GovernanceBindingLockError> {
    let mut sets = BTreeSet::new();
    let mut new_versions = BTreeSet::new();
    for change in batch.changes() {
        sets.extend(change.draft().rule_sets().iter().map(|h| h.rule_set_id));
        if let GovernanceAction::ReplaceRuleSetVersion {
            rule_set_id,
            version,
            ..
        } = &change.draft().action
        {
            if !new_versions.insert((*rule_set_id, version.version().to_vec())) {
                return Err(GovernanceBindingLockError::Conflict);
            }
        }
    }
    if sets.len() > MAX_RULE_SETS {
        return Err(GovernanceBindingLockError::BudgetExceeded);
    }
    let mut candidates = Vec::with_capacity(sets.len());
    let mut versions = Vec::with_capacity(sets.len());
    let mut remaining_bytes = MAX_TOTAL_BYTES;
    for set_id in sets {
        let row = sqlx::query("SELECT LEFT(owner_tenant_id,17) AS owner_tenant_id, LEFT(current_version_bytes,256) AS current_version_bytes, LEFT(status,17) AS status, r.generation,LEFT(version_bytes,256) AS version_bytes, LEFT(content_bytes,16777217) AS content_bytes, LEFT(timestamp_bytes,256) AS timestamp_bytes, LEFT(hash_input_bytes,16778241) AS hash_input_bytes, LEFT(hash_bytes,33) AS hash_bytes
         FROM memory_rule_set r STRAIGHT_JOIN memory_rule_set_version v
         ON v.rule_set_id=r.rule_set_id AND v.version_bytes=r.current_version_bytes WHERE r.rule_set_id=? FOR UPDATE")
            .bind(set_id.as_bytes().as_slice())
            .fetch_optional(&mut **transaction).await.map_err(unknown)?
            .ok_or(GovernanceBindingLockError::Conflict)?;
        let owner = id(row.try_get("owner_tenant_id").map_err(unknown)?).map_err(conflict)?;
        let version: Vec<u8> = row.try_get("current_version_bytes").map_err(unknown)?;
        let state: Vec<u8> = row.try_get("status").map_err(unknown)?;
        let revision = generation(row.try_get("generation").map_err(unknown)?).map_err(conflict)?;
        if owner != batch.target_tenant_id() || version.is_empty() || version.len() > 255 {
            return Err(GovernanceBindingLockError::Conflict);
        }
        let state = match state.as_slice() {
            b"ACTIVE" => RuleSetState::Active,
            b"RETIRED" => RuleSetState::Retired,
            _ => return Err(GovernanceBindingLockError::Conflict),
        };
        let stored_version: Vec<u8> = row.try_get("version_bytes").map_err(unknown)?;
        let content: Vec<u8> = row.try_get("content_bytes").map_err(unknown)?;
        let timestamp: Vec<u8> = row.try_get("timestamp_bytes").map_err(unknown)?;
        let hash_input: Vec<u8> = row.try_get("hash_input_bytes").map_err(unknown)?;
        let hash: Vec<u8> = row.try_get("hash_bytes").map_err(unknown)?;
        if stored_version != version
            || content.len() > MAX_CONTENT_BYTES
            || timestamp.len() > 255
            || hash_input.len() > MAX_HASH_INPUT_BYTES
            || hash.len() != 32
        {
            return Err(GovernanceBindingLockError::Conflict);
        }
        for length in [
            version.len(),
            content.len(),
            timestamp.len(),
            hash_input.len(),
            hash.len(),
        ] {
            remaining_bytes = remaining_bytes
                .checked_sub(length)
                .ok_or(GovernanceBindingLockError::BudgetExceeded)?;
        }
        let checked = IntegrityCheckedRuleSetVersion::verify(
            &version,
            &content,
            &timestamp,
            &hash_input,
            &hash,
        )
        .map_err(conflict)?;
        candidates.push(RuleSetHeadCandidate {
            owner_tenant_id: owner,
            state,
            expected: ExpectedRuleSet {
                rule_set_id: set_id,
                generation: revision,
                current_version: version,
                current_hash: *checked.hash(),
            },
        });
        versions.push(RuleSetVersionCandidate {
            rule_set_id: set_id,
            version: Arc::new(checked),
        });
    }
    for (set_id, version) in new_versions {
        let existing = sqlx::query("SELECT version_bytes FROM memory_rule_set_version WHERE rule_set_id=? AND version_bytes=? FOR UPDATE")
            .bind(set_id.as_bytes().as_slice()).bind(version)
            .fetch_optional(&mut **transaction).await.map_err(unknown)?;
        if existing.is_some() {
            return Err(GovernanceBindingLockError::Conflict);
        }
    }
    let steps = plan_rule_set_sequence(batch, &candidates).map_err(|error| match error {
        RuleSetSequenceError::BudgetExceeded => GovernanceBindingLockError::BudgetExceeded,
        RuleSetSequenceError::Invalid
        | RuleSetSequenceError::Incomplete
        | RuleSetSequenceError::Conflict => GovernanceBindingLockError::Conflict,
    })?;
    Ok((steps, versions))
}
