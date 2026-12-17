//! Bounded, read-only MySQL capture of unified dual-card and binding candidates.
//!
//! This is not an authoritative reader and cannot authorize requests. It does
//! not prove registry authority, publication, session or audit. A matching row or
//! empty list is never proof of complete,
//! durable or current authorization. The matching schema is currently an
//! offline candidate, not an adopted migration.

use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use astral_types::unified_authorization::{
    AuthorizationId, BindingLayer, BindingRecord, CandidateIdentity, IdentityCardRecord,
    LifecycleState, OwnerScope, RegistrySnapshot, Removal, TenantRecord, TenantScope,
    UserCardRecord, UserCardState, UserRecord, ValidityWindow,
};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

mod actor_policy_lock;
mod binding_candidate;
mod card_creation;
mod delegation;
mod dependency;
mod dependency_digest;
mod governance_confirmation_lock;
mod governance_impact_lock;
mod governance_lock;
mod governance_rule_set_lock;
mod governance_scope;
mod identity_creation;
mod plan;
mod projection;
mod publisher_source;
mod registry;
mod rule_rows;
mod rule_set_collection;
mod rule_set_creation;
mod rule_set_read;
mod user_card_read;
pub use actor_policy_lock::{
    lock_actor_policy_scope, LockedActorPolicyScope, LockedAuthenticatedActorPolicyScope,
};
pub use binding_candidate::CapturedBindingSetCandidate;
pub use card_creation::LockedCardCreationScope;
pub use delegation::{CapturedGovernanceDelegationCandidate, GovernanceDelegationCaptureRequest};
pub use dependency::{CandidateDependencyBuildError, CapturedDependencyCandidate};
pub(crate) use dependency_digest::{empty_card_relation_hash, shared_rule_set_hash};
pub use governance_confirmation_lock::LockedGovernanceConfirmationCandidates;
pub use governance_impact_lock::LockedGovernanceImpactCandidates;
pub use governance_lock::{
    lock_governance_binding_candidates, GovernanceBindingLockError,
    LockedGovernanceBindingCandidates,
};
pub use governance_rule_set_lock::LockedGovernanceRuleSetCandidates;
pub use governance_scope::{LockedDelegationObservation, LockedGovernanceScope};
pub use identity_creation::{IdentityCreationTarget, LockedIdentityCreationScope};
pub(crate) use plan::CapturedRules;
pub use plan::CardCandidatePlan;
pub use projection::{CardProjectionCandidate, SharedRuleSetReferenceCandidate};
pub(crate) use publisher_source::capture_publication_source_in_tx;
pub use rule_rows::{RuleSetCandidateCapture, SourceRulesCapture};
pub use rule_set_collection::{
    collection_tree_generation, rule_set_collection_target, LockedRuleSetCollectionScope,
    LockedRuleSetPage,
};
pub use rule_set_creation::LockedRuleSetCreationScope;
pub use rule_set_read::{LockedRuleSetReadScope, PublishedRuleSetDetail, RuleSetDetailCandidate};
pub use user_card_read::{LockedUserCardReadScope, UserCardDetailCandidate};

const MAX_BINDINGS: usize = 4096;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

fn identity_lock_error(
    error: crate::unified_session_candidate::SessionCandidateError,
) -> GovernanceBindingLockError {
    use crate::unified_session_candidate::SessionCandidateError;
    match error {
        SessionCandidateError::InvalidBudget
        | SessionCandidateError::Missing
        | SessionCandidateError::Inactive
        | SessionCandidateError::Invalid => GovernanceBindingLockError::Conflict,
        SessionCandidateError::Timeout
        | SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Database(_) => GovernanceBindingLockError::Unknown,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureBudget {
    max_bindings: usize,
    timeout: Duration,
}

impl CaptureBudget {
    pub fn new(max_bindings: usize, timeout: Duration) -> Result<Self, CaptureError> {
        if max_bindings == 0
            || max_bindings > MAX_BINDINGS
            || timeout.is_zero()
            || timeout > MAX_TIMEOUT
        {
            return Err(CaptureError::InvalidBudget);
        }
        Ok(Self {
            max_bindings,
            timeout,
        })
    }
}

/// The capture cannot establish that all writers, tables and source facts are covered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureCoverage {
    Unknown,
}

#[derive(Debug)]
pub struct CardCandidateCapture {
    /// Caller-supplied candidate time used to select these rows, not a trusted clock.
    pub observed_at: i64,
    pub requested: CandidateIdentity,
    pub user: Option<UserRecord>,
    pub identity_card: Option<IdentityCardRecord>,
    pub user_card: Option<UserCardRecord>,
    pub tenant: Option<TenantRecord>,
    pub bindings: Vec<BindingRecord>,
    pub rules: SourceRulesCapture,
    pub registry: Option<RegistrySnapshot>,
    pub generations: CandidateSourceGenerations,
    pub coverage: CaptureCoverage,
}

/// Values observed in the same snapshot; these are not a freshness proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateSourceGenerations {
    pub identity: Option<NonZeroU64>,
    pub binding_set: Option<NonZeroU64>,
    pub registry: Option<NonZeroU64>,
    pub tenant_tree: Option<NonZeroU64>,
}

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("invalid candidate capture budget")]
    InvalidBudget,
    #[error("candidate capture exceeded its time budget")]
    Timeout,
    #[error("candidate capture exceeded its binding budget")]
    TooManyBindings,
    #[error("candidate capture exceeded its confirmation budget")]
    TooManyConfirmations,
    #[error("candidate capture exceeded its registry budget")]
    TooManyRegistryRows,
    #[error("candidate capture exceeded its variable data budget")]
    TooManyBytes,
    #[error("candidate source field has an invalid representation")]
    InvalidField,
    #[error("candidate database read failed")]
    Database(#[source] sqlx::Error),
}

impl From<sqlx::Error> for CaptureError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, CaptureError> {
    let array: [u8; 16] = bytes.try_into().map_err(|_| CaptureError::InvalidField)?;
    Ok(AuthorizationId::from_bytes(array))
}

fn optional_id(bytes: Option<Vec<u8>>) -> Result<Option<AuthorizationId>, CaptureError> {
    bytes.map(id).transpose()
}

fn generation(value: u64) -> Result<NonZeroU64, CaptureError> {
    if value == u64::MAX {
        return Err(CaptureError::InvalidField);
    }
    NonZeroU64::new(value).ok_or(CaptureError::InvalidField)
}

/// Read the bounded registry and its head in the caller's consistent snapshot.
/// The caller must verify the writer and deployment pins; this is not a permit.
pub async fn capture_registry_candidate_in_tx(
    tx: &mut Transaction<'_, MySql>,
) -> Result<RegistrySnapshot, CaptureError> {
    let row =
        sqlx::query("SELECT generation FROM unified_auth_registry_head WHERE singleton_id = 1")
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(CaptureError::InvalidField)?;
    let generation = generation(row.try_get("generation")?)?;
    registry::capture(tx, generation).await
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum RegistryPreflightError {
    #[error("invalid registry preflight inputs")]
    Invalid,
    #[error("registry preflight is unavailable or does not match its pins")]
    Unavailable,
}

/// Compare one read-only, bounded writer snapshot with independent pins.
/// This is a startup observation, not proof that the registry stays current.
pub async fn read_pinned_registry_candidate(
    pool: &MySqlPool,
    authority: &crate::UnifiedDatabaseAuthority,
    expected_generation: NonZeroU64,
    expected_hash: [u8; 32],
    timeout: Duration,
) -> Result<RegistrySnapshot, RegistryPreflightError> {
    use RegistryPreflightError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || expected_generation.get() == u64::MAX
        || expected_hash == [0; 32]
    {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unavailable)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| Error::Unavailable)?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        let registry = capture_registry_candidate_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        if registry.generation() != expected_generation || registry.content_hash() != &expected_hash
        {
            return Err(Error::Unavailable);
        }
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        tx.rollback().await.map_err(|_| Error::Unavailable)?;
        Ok(registry)
    })
    .await
    .unwrap_or(Err(Error::Unavailable));
    metrics::histogram!("astral_unified_registry_preflight_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_registry_preflight_total", "outcome" => if result.is_ok() { "matched" } else { "unavailable" }).increment(1);
    result
}

fn card_state(value: &[u8]) -> Result<UserCardState, CaptureError> {
    match value {
        b"ACTIVE" => Ok(UserCardState::Active),
        b"DISABLED" => Ok(UserCardState::Disabled),
        b"REVOKED" => Ok(UserCardState::Revoked),
        _ => Err(CaptureError::InvalidField),
    }
}

fn lifecycle_state(value: &[u8]) -> Result<LifecycleState, CaptureError> {
    match value {
        b"ACTIVE" => Ok(LifecycleState::Active),
        b"DISABLED" => Ok(LifecycleState::Disabled),
        b"REVOKED" => Ok(LifecycleState::Revoked),
        _ => Err(CaptureError::InvalidField),
    }
}

fn binding_layer(value: &[u8]) -> Result<BindingLayer, CaptureError> {
    match value {
        b"BASE" => Ok(BindingLayer::Base),
        b"OVERLAY" => Ok(BindingLayer::Overlay),
        _ => Err(CaptureError::InvalidField),
    }
}

fn owner_scope(value: &[u8]) -> Result<OwnerScope, CaptureError> {
    match value {
        b"self" => Ok(OwnerScope::SelfUser),
        b"all" => Ok(OwnerScope::AllUsers),
        _ => Err(CaptureError::InvalidField),
    }
}

fn tenant_scope(value: &[u8]) -> Result<TenantScope, CaptureError> {
    match value {
        b"self" => Ok(TenantScope::SelfTenant),
        b"self+descendants" => Ok(TenantScope::SelfAndDescendants),
        _ => Err(CaptureError::InvalidField),
    }
}

fn removal(at: Option<i64>, by: Option<Vec<u8>>) -> Result<Option<Removal>, CaptureError> {
    match (at, by) {
        (None, None) => Ok(None),
        (Some(removed_at), Some(removed_by)) => {
            let removal = Removal {
                removed_at,
                removed_by: id(removed_by)?,
            };
            if !removal.is_valid() {
                return Err(CaptureError::InvalidField);
            }
            Ok(Some(removal))
        }
        _ => Err(CaptureError::InvalidField),
    }
}

/// Capture bounded source rows in one repeatable-read, read-only snapshot.
///
/// The connection retains its pool permit and is closed on drop so the
/// one-transaction isolation setting cannot leak back into the shared pool on
/// failure or timeout. A timed-out capture is not retried and is never proof
/// that a fact is absent. The caller's positive observation time controls the
/// removal filter and is carried through candidate evaluation. It is not a
/// trusted clock or an authority proof; a formal path needs both separately.
pub async fn capture_card_candidates(
    pool: &MySqlPool,
    requested: CandidateIdentity,
    observed_at: i64,
    budget: CaptureBudget,
) -> Result<CardCandidateCapture, CaptureError> {
    if observed_at <= 0 {
        return Err(CaptureError::InvalidField);
    }
    tokio::time::timeout(
        budget.timeout,
        capture_inner(pool, requested, observed_at, budget),
    )
    .await
    .map_err(|_| CaptureError::Timeout)?
}

async fn capture_inner(
    pool: &MySqlPool,
    requested: CandidateIdentity,
    observed_at: i64,
    budget: CaptureBudget,
) -> Result<CardCandidateCapture, CaptureError> {
    let mut connection = pool.acquire().await?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await?;
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await?;
    let capture = capture_card_candidates_in_tx(&mut tx, requested, budget, observed_at).await?;
    tx.rollback().await?;
    Ok(capture)
}

/// Capture in the caller's consistent snapshot; the caller owns the deadline,
/// database authority checks, transaction lifetime and final freshness gate.
pub(crate) async fn capture_card_candidates_in_tx(
    tx: &mut Transaction<'_, MySql>,
    requested: CandidateIdentity,
    budget: CaptureBudget,
    observed_at: i64,
) -> Result<CardCandidateCapture, CaptureError> {
    capture_card_for_observation(
        tx,
        requested,
        budget,
        observed_at,
        astral_types::unified_authorization::RuleVersionRead::Full,
    )
    .await
}

pub(crate) async fn capture_card_for_observation(
    tx: &mut Transaction<'_, MySql>,
    requested: CandidateIdentity,
    budget: CaptureBudget,
    observed_at: i64,
    read: impl Into<policy_engine::UnifiedRuleReadPlan>,
) -> Result<CardCandidateCapture, CaptureError> {
    if observed_at <= 0 {
        return Err(CaptureError::InvalidField);
    }
    let user =
        sqlx::query("SELECT LEFT(user_id, 17) AS user_id, LEFT(user_state,17) AS user_state FROM unified_auth_user WHERE user_id = ?")
            .bind(requested.user_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await?
            .map(|row| {
                Ok::<_, CaptureError>(UserRecord {
                    user_id: id(row.try_get("user_id")?)?,
                    state: lifecycle_state(&row.try_get::<Vec<u8>, _>("user_state")?)?,
                })
            })
            .transpose()?;

    let identity_card = sqlx::query(
        "SELECT LEFT(identity_card_id, 17) AS identity_card_id, LEFT(user_id, 17) AS user_id, generation, \
         LEFT(identity_state,17) AS identity_state, valid_from, valid_until \
         FROM unified_auth_identity_card \
         WHERE identity_card_id = ? AND user_id = ?",
    )
    .bind(requested.identity_card_id.as_bytes().as_slice())
    .bind(requested.user_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .map(|row| {
        Ok::<_, CaptureError>((
            IdentityCardRecord {
                identity_card_id: id(row.try_get("identity_card_id")?)?,
                user_id: id(row.try_get("user_id")?)?,
                state: lifecycle_state(&row.try_get::<Vec<u8>, _>("identity_state")?)?,
                validity: ValidityWindow::normalize_optional(Some(ValidityWindow {
                    from: row.try_get("valid_from")?,
                    until: row.try_get("valid_until")?,
                })),
            },
            generation(row.try_get("generation")?)?,
        ))
    })
    .transpose()?
    .unzip();

    let user_card = sqlx::query(
        "SELECT LEFT(user_card_id, 17) AS user_card_id, LEFT(user_id, 17) AS user_id, \
         LEFT(tenant_id, 17) AS tenant_id, LEFT(card_state, 17) AS card_state, \
         binding_set_generation, valid_from, valid_until \
         FROM unified_auth_user_card WHERE user_card_id = ? AND user_id = ? AND tenant_id = ?",
    )
    .bind(requested.user_card_id.as_bytes().as_slice())
    .bind(requested.user_id.as_bytes().as_slice())
    .bind(requested.tenant_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .map(|row| {
        Ok::<_, CaptureError>((
            UserCardRecord {
                user_card_id: id(row.try_get("user_card_id")?)?,
                user_id: id(row.try_get("user_id")?)?,
                tenant_id: id(row.try_get("tenant_id")?)?,
                state: card_state(&row.try_get::<Vec<u8>, _>("card_state")?)?,
                validity: ValidityWindow::normalize_optional(Some(ValidityWindow {
                    from: row.try_get("valid_from")?,
                    until: row.try_get("valid_until")?,
                })),
            },
            generation(row.try_get("binding_set_generation")?)?,
        ))
    })
    .transpose()?
    .unzip();

    let registry_generation =
        sqlx::query("SELECT generation FROM unified_auth_registry_head WHERE singleton_id = 1")
            .fetch_optional(&mut **tx)
            .await?
            .map(|row| generation(row.try_get("generation")?))
            .transpose()?;
    let tenant_tree_generation =
        sqlx::query("SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id = 1")
            .fetch_optional(&mut **tx)
            .await?
            .map(|row| generation(row.try_get("generation")?))
            .transpose()?;
    let registry = match registry_generation {
        Some(generation) => Some(registry::capture(tx, generation).await?),
        None => None,
    };

    let tenant = sqlx::query(
        "SELECT LEFT(t.tenant_id, 17) AS tenant_id, LEFT(t.parent_tenant_id, 17) AS parent_tenant_id, \
         LEFT(t.tenant_state,17) AS tenant_state \
         FROM unified_auth_tenant t \
         WHERE t.tenant_id = ? AND EXISTS (SELECT 1 FROM unified_auth_user_card c \
         WHERE c.user_card_id = ? AND c.user_id = ? AND c.tenant_id = t.tenant_id)",
    )
    .bind(requested.tenant_id.as_bytes().as_slice())
    .bind(requested.user_card_id.as_bytes().as_slice())
    .bind(requested.user_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await?
    .map(|row| {
        Ok::<_, CaptureError>(TenantRecord {
            tenant_id: id(row.try_get("tenant_id")?)?,
            parent_tenant_id: optional_id(row.try_get("parent_tenant_id")?)?,
            state: lifecycle_state(&row.try_get::<Vec<u8>, _>("tenant_state")?)?,
        })
    })
    .transpose()?;

    let rows = sqlx::query(
        "SELECT LEFT(b.binding_id, 17) AS binding_id, LEFT(b.user_card_id, 17) AS user_card_id, \
         LEFT(b.rule_set_id, 17) AS rule_set_id, LEFT(b.binding_layer, 8) AS binding_layer, \
         b.valid_from, b.valid_until, LEFT(b.owner_scope, 25) AS owner_scope, \
         LEFT(b.tenant_scope, 25) AS tenant_scope, b.removed_at, LEFT(b.removed_by, 17) AS removed_by \
         FROM unified_auth_card_rule_set_binding b \
         JOIN unified_auth_user_card c ON c.user_card_id = b.user_card_id \
         WHERE b.user_card_id = ? AND c.user_id = ? AND c.tenant_id = ? \
         AND (b.removed_at IS NULL OR b.removed_at <= 0 OR b.removed_at > ? OR b.removed_by IS NULL \
              OR b.removed_by = X'00000000000000000000000000000000') \
         ORDER BY b.binding_id LIMIT ?",
    )
    .bind(requested.user_card_id.as_bytes().as_slice())
    .bind(requested.user_id.as_bytes().as_slice())
    .bind(requested.tenant_id.as_bytes().as_slice())
    .bind(observed_at)
    .bind((budget.max_bindings + 1) as i64)
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() > budget.max_bindings {
        return Err(CaptureError::TooManyBindings);
    }
    let mut bindings = Vec::with_capacity(rows.len());
    for row in rows {
        let removal = removal(row.try_get("removed_at")?, row.try_get("removed_by")?)?;
        if removal.is_some_and(|removal| !removal.is_effective_at(observed_at)) {
            return Err(CaptureError::InvalidField);
        }
        bindings.push(BindingRecord {
            binding_id: id(row.try_get("binding_id")?)?,
            user_card_id: id(row.try_get("user_card_id")?)?,
            rule_set_id: id(row.try_get("rule_set_id")?)?,
            layer: binding_layer(&row.try_get::<Vec<u8>, _>("binding_layer")?)?,
            validity: ValidityWindow::normalize_optional(Some(ValidityWindow {
                from: row.try_get("valid_from")?,
                until: row.try_get("valid_until")?,
            })),
            owner_scope: owner_scope(&row.try_get::<Vec<u8>, _>("owner_scope")?)?,
            tenant_scope: tenant_scope(&row.try_get::<Vec<u8>, _>("tenant_scope")?)?,
            removal,
        });
    }
    let rules = rule_rows::capture(tx, requested.tenant_id, &bindings, read.into()).await?;
    Ok(CardCandidateCapture {
        observed_at,
        requested,
        user,
        identity_card: identity_card.0,
        user_card: user_card.0,
        tenant,
        bindings,
        rules,
        registry,
        generations: CandidateSourceGenerations {
            identity: identity_card.1,
            binding_set: user_card.1,
            registry: registry_generation,
            tenant_tree: tenant_tree_generation,
        },
        coverage: CaptureCoverage::Unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_limits_are_finite_and_nonzero() {
        assert!(CaptureBudget::new(1, Duration::from_secs(1)).is_ok());
        assert!(matches!(
            CaptureBudget::new(0, Duration::from_secs(1)),
            Err(CaptureError::InvalidBudget)
        ));
        assert!(matches!(
            CaptureBudget::new(MAX_BINDINGS + 1, Duration::from_secs(1)),
            Err(CaptureError::InvalidBudget)
        ));
        assert!(matches!(
            CaptureBudget::new(1, Duration::ZERO),
            Err(CaptureError::InvalidBudget)
        ));
        assert!(matches!(
            CaptureBudget::new(1, MAX_TIMEOUT + Duration::from_secs(1)),
            Err(CaptureError::InvalidBudget)
        ));
    }

    #[test]
    fn bad_identifiers_scopes_and_partial_removals_are_not_decoded() {
        assert!(id(vec![1; 15]).is_err());
        assert!(id(vec![1; 16]).is_ok());
        assert!(generation(0).is_err());
        assert!(generation(u64::MAX).is_err());
        assert!(generation(1).is_ok());
        assert!(owner_scope(b"ALL").is_err());
        assert!(tenant_scope(b"descendants").is_err());
        assert!(binding_layer(b"TEMPLATE").is_err());
        assert!(removal(Some(1), None).is_err());
        assert!(removal(None, Some(vec![1; 16])).is_err());
        assert!(removal(Some(1), Some(vec![1; 16])).is_ok());
    }
}
