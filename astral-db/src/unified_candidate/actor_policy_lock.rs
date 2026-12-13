//! Lock one governance actor's published-policy dependencies in its transaction.
//!
//! Locks are candidates, never authorization. The caller must also lock the
//! session/identity, prove target ownership and complete writer discipline, run
//! PolicyEngine, and retain the same transaction through commit or rollback.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::unified_rules::CandidateTokenSession;
use sqlx::{MySql, Row, Transaction};

use super::{generation, id, GovernanceBindingLockError};
use crate::UnifiedDatabaseAuthority;

const MAX_BINDINGS: usize = 64;
const MAX_CONFIRMATIONS: usize = 4096;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Holds the caller's transaction and candidate locks, not a decision.
pub struct LockedActorPolicyScope<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    actor: CandidateIdentity,
    rule_sets: Vec<AuthorizationId>,
}

impl<'db> LockedActorPolicyScope<'_, 'db> {
    pub fn actor(&self) -> CandidateIdentity {
        self.actor
    }
    pub fn rule_sets(&self) -> &[AuthorizationId] {
        &self.rule_sets
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }
}

/// Scope additionally obtained through the locked access-session owner.
/// It is still not an authorization or complete writer/target proof.
pub struct LockedAuthenticatedActorPolicyScope<'a, 'db> {
    pub(crate) scope: LockedActorPolicyScope<'a, 'db>,
    pub(crate) token: CandidateTokenSession,
}

impl<'db> LockedAuthenticatedActorPolicyScope<'_, 'db> {
    pub fn actor(&self) -> CandidateIdentity {
        self.scope.actor()
    }
    pub fn token(&self) -> CandidateTokenSession {
        self.token
    }
    pub fn rule_sets(&self) -> &[AuthorizationId] {
        self.scope.rule_sets()
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.scope.transaction()
    }
}

fn unknown<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Unknown
}
fn conflict<T>(_: T) -> GovernanceBindingLockError {
    GovernanceBindingLockError::Conflict
}

/// A bounded lock operation on an already owned transaction. On error or
/// timeout the owner must roll back and discard its connection; the guard
/// does not prove that unrelated writers respect these locks/generations.
pub async fn lock_actor_policy_scope<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    actor: CandidateIdentity,
    timeout: Duration,
) -> Result<LockedActorPolicyScope<'a, 'db>, GovernanceBindingLockError> {
    if timeout.is_zero()
        || timeout > MAX_TIMEOUT
        || [
            actor.user_id,
            actor.identity_card_id,
            actor.user_card_id,
            actor.tenant_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
    {
        return Err(GovernanceBindingLockError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, lock_inner(transaction, authority, actor))
        .await
        .unwrap_or(Err(GovernanceBindingLockError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(GovernanceBindingLockError::InvalidRequest) => "invalid",
        Err(GovernanceBindingLockError::Conflict) => "conflict",
        Err(GovernanceBindingLockError::BudgetExceeded) => "budget",
        Err(GovernanceBindingLockError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_governance_actor_policy_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_actor_policy_lock_total", "outcome" => outcome)
        .increment(1);
    Ok(LockedActorPolicyScope {
        transaction,
        actor,
        rule_sets: result?,
    })
}

async fn lock_inner(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    actor: CandidateIdentity,
) -> Result<Vec<AuthorizationId>, GovernanceBindingLockError> {
    authority.verify_in_tx(tx).await.map_err(unknown)?;
    let observed_at = crate::unified_authority::database_time(tx)
        .await
        .map_err(unknown)?;
    for sql in [
        "SELECT generation FROM unified_auth_registry_head WHERE singleton_id=1 FOR SHARE",
        "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1 FOR SHARE",
    ] {
        let value: u64 = sqlx::query_scalar(sql)
            .fetch_optional(&mut **tx)
            .await
            .map_err(unknown)?
            .ok_or(GovernanceBindingLockError::Conflict)?;
        generation(value).map_err(conflict)?;
    }
    let card = sqlx::query("SELECT user_id,tenant_id,card_state,binding_set_generation FROM unified_auth_user_card WHERE user_card_id=? FOR UPDATE")
        .bind(actor.user_card_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
        .ok_or(GovernanceBindingLockError::Conflict)?;
    if id(card.try_get("user_id").map_err(unknown)?).map_err(conflict)? != actor.user_id
        || id(card.try_get("tenant_id").map_err(unknown)?).map_err(conflict)? != actor.tenant_id
        || card.try_get::<Vec<u8>, _>("card_state").map_err(unknown)? != b"ACTIVE"
    {
        return Err(GovernanceBindingLockError::Conflict);
    }
    let card_generation =
        generation(card.try_get("binding_set_generation").map_err(unknown)?).map_err(conflict)?;
    let rows = sqlx::query("SELECT binding_id,rule_set_id FROM unified_auth_card_rule_set_binding WHERE user_card_id=? AND (removed_at IS NULL OR removed_at<=0 OR removed_at>? OR removed_by IS NULL OR removed_by=X'00000000000000000000000000000000') ORDER BY binding_id LIMIT ? FOR UPDATE")
        .bind(actor.user_card_id.as_bytes().as_slice()).bind(observed_at).bind((MAX_BINDINGS + 1) as i64).fetch_all(&mut **tx).await.map_err(unknown)?;
    if rows.len() > MAX_BINDINGS {
        return Err(GovernanceBindingLockError::BudgetExceeded);
    }
    let mut bindings = Vec::with_capacity(rows.len());
    let mut sets = BTreeSet::new();
    for row in rows {
        let binding = id(row.try_get("binding_id").map_err(unknown)?).map_err(conflict)?;
        let set = id(row.try_get("rule_set_id").map_err(unknown)?).map_err(conflict)?;
        if binding.as_bytes() == &[0; 16] || set.as_bytes() == &[0; 16] || !sets.insert(set) {
            return Err(GovernanceBindingLockError::Conflict);
        }
        bindings.push(binding);
    }
    let mut set_generations = BTreeMap::new();
    for set in &sets {
        let row = sqlx::query("SELECT owner_tenant_id,current_version,rule_set_state,generation FROM unified_auth_rule_set WHERE rule_set_id=? FOR UPDATE")
            .bind(set.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?.ok_or(GovernanceBindingLockError::Conflict)?;
        let tenant = id(row.try_get("owner_tenant_id").map_err(unknown)?).map_err(conflict)?;
        let state: Vec<u8> = row.try_get("rule_set_state").map_err(unknown)?;
        let version: Vec<u8> = row.try_get("current_version").map_err(unknown)?;
        if tenant != actor.tenant_id
            || state != b"ACTIVE"
            || version.is_empty()
            || version.len() > 255
        {
            return Err(GovernanceBindingLockError::Conflict);
        }
        let source_generation =
            generation(row.try_get("generation").map_err(unknown)?).map_err(conflict)?;
        let version_exists: Option<Vec<u8>> = sqlx::query_scalar("SELECT version_bytes FROM unified_auth_rule_set_version WHERE rule_set_id=? AND version_bytes=? FOR UPDATE")
            .bind(set.as_bytes().as_slice()).bind(&version).fetch_optional(&mut **tx).await.map_err(unknown)?;
        if version_exists.as_deref() != Some(version.as_slice()) {
            return Err(GovernanceBindingLockError::Conflict);
        }
        set_generations.insert(*set, source_generation);
    }
    let mut remaining = MAX_CONFIRMATIONS;
    for binding in &bindings {
        let rows: Vec<Vec<u8>> = sqlx::query_scalar("SELECT confirmation_id FROM unified_auth_binding_confirmation WHERE binding_id=? ORDER BY confirmation_id LIMIT ? FOR UPDATE")
            .bind(binding.as_bytes().as_slice()).bind((remaining + 1) as i64).fetch_all(&mut **tx).await.map_err(unknown)?;
        if rows.len() > remaining {
            return Err(GovernanceBindingLockError::BudgetExceeded);
        }
        for bytes in &rows {
            if id(bytes.clone()).map_err(conflict)?.as_bytes() == &[0; 16] {
                return Err(GovernanceBindingLockError::Conflict);
            }
        }
        remaining -= rows.len();
    }
    for set in &sets {
        let rows: Vec<Vec<u8>> = sqlx::query_scalar("SELECT confirmation_id FROM unified_auth_rule_set_change_confirmation WHERE rule_set_id=? ORDER BY confirmation_id LIMIT ? FOR UPDATE")
            .bind(set.as_bytes().as_slice()).bind((remaining + 1) as i64).fetch_all(&mut **tx).await.map_err(unknown)?;
        if rows.len() > remaining {
            return Err(GovernanceBindingLockError::BudgetExceeded);
        }
        for bytes in &rows {
            if id(bytes.clone()).map_err(conflict)?.as_bytes() == &[0; 16] {
                return Err(GovernanceBindingLockError::Conflict);
            }
        }
        remaining -= rows.len();
    }
    lock_head(
        tx,
        actor.tenant_id,
        "CARD_BINDING_CHANGED",
        actor.user_card_id,
        card_generation,
    )
    .await?;
    for (set, source_generation) in &set_generations {
        lock_head(
            tx,
            actor.tenant_id,
            "RULE_SET_VERSION_CHANGED",
            *set,
            *source_generation,
        )
        .await?;
    }
    authority.verify_in_tx(tx).await.map_err(unknown)?;
    Ok(sets.into_iter().collect())
}

async fn lock_head(
    tx: &mut Transaction<'_, MySql>,
    tenant: AuthorizationId,
    kind: &'static str,
    aggregate: AuthorizationId,
    expected: NonZeroU64,
) -> Result<(), GovernanceBindingLockError> {
    let actual: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind=? AND aggregate_id=? FOR SHARE")
        .bind(tenant.as_bytes().as_slice()).bind(kind).bind(aggregate.as_bytes().as_slice())
        .fetch_optional(&mut **tx).await.map_err(unknown)?.ok_or(GovernanceBindingLockError::Conflict)?;
    if generation(actual).map_err(conflict)? != expected {
        return Err(GovernanceBindingLockError::Conflict);
    }
    Ok(())
}
