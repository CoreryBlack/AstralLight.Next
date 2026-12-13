//! One-time genesis anchoring for an authorization source scope.
//!
//! Governance changes update source facts and their signed atomic scope version
//! in the owning transaction. This module only installs and checks the initial
//! independently approved anchor; it does not project committed events.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    PublicationBootstrapAnchor, PublicationBoundary, PublicationScope, PublicationScopeKind,
};
use sqlx::{MySql, MySqlPool, Transaction};

use super::{PublicationReadBudget, PublicationReadError};
use crate::{
    unified_candidate::{CaptureBudget, CaptureError},
    UnifiedDatabaseAuthority,
};

mod bootstrap;
pub(crate) use bootstrap::stage as stage_scope_bootstrap_in_tx;

const MAX_TIMEOUT: Duration = Duration::from_secs(30);

fn kind_text(kind: PublicationScopeKind) -> &'static str {
    match kind {
        PublicationScopeKind::CardBindings => "CARD_BINDING_CHANGED",
        PublicationScopeKind::SharedRuleSet => "RULE_SET_VERSION_CHANGED",
    }
}

async fn lock_source(
    tx: &mut Transaction<'_, MySql>,
    scope: PublicationScope,
) -> Result<Option<u64>, ScopeBootstrapError> {
    match scope.kind {
        PublicationScopeKind::CardBindings => {
            sqlx::query_scalar(
                "SELECT binding_set_generation FROM unified_auth_user_card \
                 WHERE user_card_id=? AND tenant_id=? FOR UPDATE",
            )
            .bind(scope.aggregate_id.as_bytes().as_slice())
            .bind(scope.tenant_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
        }
        PublicationScopeKind::SharedRuleSet => {
            sqlx::query_scalar(
                "SELECT generation FROM unified_auth_rule_set \
                 WHERE rule_set_id=? AND owner_tenant_id=? FOR UPDATE",
            )
            .bind(scope.aggregate_id.as_bytes().as_slice())
            .bind(scope.tenant_id.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
        }
    }
    .map_err(|_| ScopeBootstrapError::Unknown)
}

pub(super) async fn database_time(
    tx: &mut Transaction<'_, MySql>,
) -> Result<i64, ScopeBootstrapError> {
    crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| ScopeBootstrapError::Unknown)
}

#[derive(Clone, Copy, Debug)]
pub struct ScopeBootstrapBudget {
    pub(super) read: PublicationReadBudget,
    pub(super) max_bindings: usize,
    pub(super) timeout: Duration,
}

impl ScopeBootstrapBudget {
    pub fn new(
        read: PublicationReadBudget,
        max_bindings: usize,
        timeout: Duration,
    ) -> Result<Self, ScopeBootstrapError> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(ScopeBootstrapError::InvalidRequest);
        }
        CaptureBudget::new(max_bindings, timeout)
            .map_err(|_| ScopeBootstrapError::InvalidRequest)?;
        Ok(Self {
            read,
            max_bindings,
            timeout,
        })
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScopeBootstrapError {
    #[error("invalid scope bootstrap parameters")]
    InvalidRequest,
    #[error("scope source or signed genesis is incomplete")]
    Incomplete,
    #[error("scope source or signed genesis conflicts")]
    Conflict,
    #[error("scope genesis was already established")]
    Stale,
    #[error("scope bootstrap exceeds its bounded read or capture budget")]
    BudgetExceeded,
    #[error("scope bootstrap outcome is unknown; reconcile the same anchor")]
    Unknown,
}

/// An observed initial source artifact. Its hash is not approval or writer
/// coverage; an independent owner must validate and sign the exact anchor.
pub struct ScopeBootstrapCandidate {
    scope: PublicationScope,
    generation: NonZeroU64,
    artifact_hash: [u8; 32],
}

impl ScopeBootstrapCandidate {
    pub fn scope(&self) -> PublicationScope {
        self.scope
    }
    pub fn generation(&self) -> NonZeroU64 {
        self.generation
    }
    pub fn artifact_hash(&self) -> &[u8; 32] {
        &self.artifact_hash
    }
}

/// The exact scope genesis was observed after its one-time commit.
pub struct CommittedScopeBootstrap {
    boundary: PublicationBoundary,
}

impl CommittedScopeBootstrap {
    pub fn boundary(&self) -> &PublicationBoundary {
        &self.boundary
    }
}

fn read_error(error: PublicationReadError) -> ScopeBootstrapError {
    match error {
        PublicationReadError::InvalidRequest => ScopeBootstrapError::InvalidRequest,
        PublicationReadError::Missing | PublicationReadError::Incomplete => {
            ScopeBootstrapError::Incomplete
        }
        PublicationReadError::Conflict => ScopeBootstrapError::Conflict,
        PublicationReadError::BudgetExceeded => ScopeBootstrapError::BudgetExceeded,
        PublicationReadError::Unknown => ScopeBootstrapError::Unknown,
    }
}

fn source_error(error: CaptureError) -> ScopeBootstrapError {
    match error {
        CaptureError::InvalidBudget => ScopeBootstrapError::InvalidRequest,
        CaptureError::TooManyBindings
        | CaptureError::TooManyConfirmations
        | CaptureError::TooManyRegistryRows
        | CaptureError::TooManyBytes => ScopeBootstrapError::BudgetExceeded,
        CaptureError::InvalidField => ScopeBootstrapError::Conflict,
        CaptureError::Timeout | CaptureError::Database(_) => ScopeBootstrapError::Unknown,
    }
}

fn record<T>(operation: &'static str, started: Instant, result: &Result<T, ScopeBootstrapError>) {
    let outcome = match result {
        Ok(_) => "ok",
        Err(ScopeBootstrapError::InvalidRequest) => "invalid",
        Err(ScopeBootstrapError::Incomplete) => "incomplete",
        Err(ScopeBootstrapError::Conflict) => "conflict",
        Err(ScopeBootstrapError::Stale) => "stale",
        Err(ScopeBootstrapError::BudgetExceeded) => "budget",
        Err(ScopeBootstrapError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_scope_bootstrap_seconds", "operation" => operation)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_scope_bootstrap_total", "operation" => operation, "outcome" => outcome).increment(1);
}

/// Inspect an uninitialized source so an independent governance owner can
/// approve and pin a signed bootstrap anchor.
pub async fn inspect_uninitialized_scope(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    budget: ScopeBootstrapBudget,
) -> Result<ScopeBootstrapCandidate, ScopeBootstrapError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        bootstrap::inspect(pool, authority, scope, budget),
    )
    .await
    .unwrap_or(Err(ScopeBootstrapError::Unknown));
    record("inspect", started, &result);
    result
}

/// Install one independently approved genesis anchor. A timeout or commit
/// error is UNKNOWN and must be reconciled with this exact anchor.
pub async fn bootstrap_unified_scope(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: ScopeBootstrapBudget,
) -> Result<CommittedScopeBootstrap, ScopeBootstrapError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        bootstrap::commit(pool, authority, anchor, budget),
    )
    .await
    .unwrap_or(Err(ScopeBootstrapError::Unknown));
    record("commit", started, &result);
    result
}

/// Reconcile the exact scope genesis without replaying its source mutation.
pub async fn reconcile_unified_scope_bootstrap(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: ScopeBootstrapBudget,
) -> Result<CommittedScopeBootstrap, ScopeBootstrapError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        bootstrap::reconcile(pool, authority, anchor, budget),
    )
    .await
    .unwrap_or(Err(ScopeBootstrapError::Unknown));
    record("reconcile", started, &result);
    result
}
