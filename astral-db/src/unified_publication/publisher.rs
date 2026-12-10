//! Durable publication of already committed unified-governance changes.
//!
//! A publisher materializes source facts and their existing ledger only; it
//! does not authorize a mutation or prove that every source writer is covered.
//! The source snapshot and plan are built outside the short fenced commit.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    GovernanceEvent, GovernanceEventKind, PublicationBootstrapAnchor, PublicationBoundary,
    PublicationPlan, PublicationScope, PublicationScopeKind,
};
use sqlx::{MySql, MySqlPool, Transaction};

use super::{PublicationReadBudget, PublicationReadError};
use crate::{
    unified_candidate::{CaptureBudget, CaptureError},
    unified_governance_ledger::BatchLedgerError,
    unified_publication_lease::{PublicationLeaseError, PublicationLeaseGrant},
    UnifiedDatabaseAuthority,
};

mod bootstrap;
mod commit;
mod event;
mod prepare;
pub(crate) use bootstrap::stage as stage_unified_bootstrap_in_tx;

const MAX_TIMEOUT: Duration = Duration::from_secs(30);

fn kind_text(kind: PublicationScopeKind) -> &'static str {
    match kind {
        PublicationScopeKind::CardBindings => "CARD_BINDING_CHANGED",
        PublicationScopeKind::SharedRuleSet => "RULE_SET_VERSION_CHANGED",
    }
}

fn event_kind(kind: PublicationScopeKind) -> GovernanceEventKind {
    match kind {
        PublicationScopeKind::CardBindings => GovernanceEventKind::CardBindingChanged,
        PublicationScopeKind::SharedRuleSet => GovernanceEventKind::RuleSetVersionChanged,
    }
}

async fn lock_source(
    tx: &mut Transaction<'_, MySql>,
    scope: PublicationScope,
) -> Result<Option<u64>, PublicationWriteError> {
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
    .map_err(|_| PublicationWriteError::Unknown)
}

#[derive(Clone, Copy, Debug)]
pub struct PublicationWriteBudget {
    read: PublicationReadBudget,
    max_bindings: usize,
    timeout: Duration,
}

impl PublicationWriteBudget {
    pub fn new(
        read: PublicationReadBudget,
        max_bindings: usize,
        timeout: Duration,
    ) -> Result<Self, PublicationWriteError> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(PublicationWriteError::InvalidRequest);
        }
        CaptureBudget::new(max_bindings, timeout)
            .map_err(|_| PublicationWriteError::InvalidRequest)?;
        Ok(Self {
            read,
            max_bindings,
            timeout,
        })
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublicationWriteError {
    #[error("invalid publication parameters")]
    InvalidRequest,
    #[error("the scope is already published at the observed generation")]
    NoChanges,
    #[error("publication source or ledger is incomplete")]
    Incomplete,
    #[error("publication source, ledger or committed record conflicts")]
    Conflict,
    #[error("source, head or lease changed before commit")]
    Stale,
    #[error("publication exceeds its bounded read or write budget")]
    BudgetExceeded,
    #[error("publication outcome is unknown; reconcile before retry")]
    Unknown,
}

/// Immutable output from a checked database snapshot. Retain this value when
/// commit returns UNKNOWN so the same exact plan can be reconciled.
pub struct PreparedPublication {
    authority: UnifiedDatabaseAuthority,
    anchor: PublicationBootstrapAnchor,
    plan: PublicationPlan,
    events: Vec<GovernanceEvent>,
    observed_at: i64,
    latest_source_at: i64,
    budget: PublicationWriteBudget,
    authorized_key: Option<[u8; 32]>,
    batch_ids: Vec<astral_types::unified_authorization::AuthorizationId>,
}

impl PreparedPublication {
    pub fn plan(&self) -> &PublicationPlan {
        &self.plan
    }
}

/// The specified publication record and its complete chain were observed
/// after COMMIT. This is neither a policy decision nor proof of current source.
pub struct CommittedPublication {
    boundary: PublicationBoundary,
}

impl CommittedPublication {
    pub fn boundary(&self) -> &PublicationBoundary {
        &self.boundary
    }
}

/// An observed initial source artifact for an external approval workflow.
/// Its hash is not approval, authorization, or proof of writer coverage.
pub struct PublicationBootstrapCandidate {
    scope: PublicationScope,
    generation: NonZeroU64,
    artifact_hash: [u8; 32],
}

impl PublicationBootstrapCandidate {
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

fn read_error(error: PublicationReadError) -> PublicationWriteError {
    match error {
        PublicationReadError::InvalidRequest => PublicationWriteError::InvalidRequest,
        PublicationReadError::Missing | PublicationReadError::Incomplete => {
            PublicationWriteError::Incomplete
        }
        PublicationReadError::Conflict => PublicationWriteError::Conflict,
        PublicationReadError::BudgetExceeded => PublicationWriteError::BudgetExceeded,
        PublicationReadError::Unknown => PublicationWriteError::Unknown,
    }
}

fn source_error(error: CaptureError) -> PublicationWriteError {
    match error {
        CaptureError::InvalidBudget => PublicationWriteError::InvalidRequest,
        CaptureError::TooManyBindings
        | CaptureError::TooManyConfirmations
        | CaptureError::TooManyRegistryRows
        | CaptureError::TooManyBytes => PublicationWriteError::BudgetExceeded,
        CaptureError::InvalidField => PublicationWriteError::Conflict,
        CaptureError::Timeout | CaptureError::Database(_) => PublicationWriteError::Unknown,
    }
}

fn ledger_error(error: BatchLedgerError) -> PublicationWriteError {
    match error {
        BatchLedgerError::InvalidRequest
        | BatchLedgerError::Conflict
        | BatchLedgerError::InvalidField => PublicationWriteError::Conflict,
        BatchLedgerError::Missing | BatchLedgerError::Incomplete => {
            PublicationWriteError::Incomplete
        }
        BatchLedgerError::BudgetExceeded => PublicationWriteError::BudgetExceeded,
        BatchLedgerError::Timeout | BatchLedgerError::Database(_) => PublicationWriteError::Unknown,
    }
}

fn lease_error(error: PublicationLeaseError) -> PublicationWriteError {
    match error {
        PublicationLeaseError::InvalidRequest => PublicationWriteError::InvalidRequest,
        PublicationLeaseError::MissingHead => PublicationWriteError::Incomplete,
        PublicationLeaseError::Busy | PublicationLeaseError::Stale => PublicationWriteError::Stale,
        PublicationLeaseError::Conflict | PublicationLeaseError::Exhausted => {
            PublicationWriteError::Conflict
        }
        PublicationLeaseError::Unknown => PublicationWriteError::Unknown,
    }
}

fn record<T>(operation: &'static str, started: Instant, result: &Result<T, PublicationWriteError>) {
    let outcome = match result {
        Ok(_) => "ok",
        Err(PublicationWriteError::InvalidRequest) => "invalid",
        Err(PublicationWriteError::NoChanges) => "unchanged",
        Err(PublicationWriteError::Incomplete) => "incomplete",
        Err(PublicationWriteError::Conflict) => "conflict",
        Err(PublicationWriteError::Stale) => "stale",
        Err(PublicationWriteError::BudgetExceeded) => "budget",
        Err(PublicationWriteError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_publication_write_seconds", "operation" => operation)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_publication_write_total", "operation" => operation, "outcome" => outcome).increment(1);
}

/// Read a complete committed source/event range and its prior publication from
/// one authoritative snapshot. This does not mutate or authorize anything.
pub async fn prepare_unified_publication(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationWriteBudget,
) -> Result<PreparedPublication, PublicationWriteError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        prepare::prepare(pool, authority, anchor, budget, None),
    )
    .await
    .unwrap_or(Err(PublicationWriteError::Unknown));
    record("prepare", started, &result);
    result
}

/// Prepare only when every previously published and newly selected batch has
/// a valid admission under the deployment-pinned key. The commit phase repeats
/// the verification while holding the selected batch rows.
pub async fn prepare_authorized_unified_publication(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationWriteBudget,
    verifier: &crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
) -> Result<PreparedPublication, PublicationWriteError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        prepare::prepare(pool, authority, anchor, budget, Some(verifier)),
    )
    .await
    .unwrap_or(Err(PublicationWriteError::Unknown));
    record("prepare_authorized", started, &result);
    result
}

/// Inspect a source to be independently approved and pinned for bootstrap.
pub async fn inspect_unified_bootstrap_source(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    budget: PublicationWriteBudget,
) -> Result<PublicationBootstrapCandidate, PublicationWriteError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        bootstrap::inspect(pool, authority, scope, budget),
    )
    .await
    .unwrap_or(Err(PublicationWriteError::Unknown));
    record("bootstrap_inspect", started, &result);
    result
}

/// Install one independently approved bootstrap on its exact source. The
/// caller must verify and pin approval outside this function. UNKNOWN must be
/// reconciled using the original anchor before another attempt.
pub async fn bootstrap_unified_publication(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationWriteBudget,
) -> Result<CommittedPublication, PublicationWriteError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        bootstrap::commit(pool, authority, anchor, budget),
    )
    .await
    .unwrap_or(Err(PublicationWriteError::Unknown));
    record("bootstrap_commit", started, &result);
    result
}

/// Reconcile the exact bootstrap without replaying the original mutation.
pub async fn reconcile_unified_bootstrap(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationWriteBudget,
) -> Result<CommittedPublication, PublicationWriteError> {
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        bootstrap::reconcile(pool, authority, anchor, budget),
    )
    .await
    .unwrap_or(Err(PublicationWriteError::Unknown));
    record("bootstrap_reconcile", started, &result);
    result
}

/// Commit at most once under the exact lease, head and source fences. A timeout
/// or COMMIT error is UNKNOWN: reconcile this same plan before retrying.
pub async fn commit_unified_publication(
    pool: &MySqlPool,
    lease: &PublicationLeaseGrant,
    prepared: &PreparedPublication,
    timeout: Duration,
) -> Result<CommittedPublication, PublicationWriteError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT || lease.scope() != prepared.plan.previous.scope {
        return Err(PublicationWriteError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, commit::commit(pool, lease, prepared, timeout))
        .await
        .unwrap_or(Err(PublicationWriteError::Unknown));
    record("commit", started, &result);
    result
}

/// Independently verify the exact record and complete committed chain. Missing
/// data stays UNKNOWN; a durable but different record is a conflict.
pub async fn reconcile_unified_publication(
    pool: &MySqlPool,
    prepared: &PreparedPublication,
    timeout: Duration,
) -> Result<CommittedPublication, PublicationWriteError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(PublicationWriteError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, commit::reconcile(pool, prepared))
        .await
        .unwrap_or(Err(PublicationWriteError::Unknown));
    record("reconcile", started, &result);
    result
}

/// After a worker restart, use the original durable event identity to find a
/// matching published record and independently verify its structural chain.
/// This function does not verify governance signatures; use the authorized
/// transaction variant for a signed admission check. Absence is UNKNOWN and
/// must not by itself trigger a replay.
pub async fn reconcile_unified_publication_event(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    event: &GovernanceEvent,
    budget: PublicationWriteBudget,
) -> Result<CommittedPublication, PublicationWriteError> {
    if event.encode_json().is_err()
        || event.tenant_id != anchor.scope().tenant_id
        || event.aggregate_id != anchor.scope().aggregate_id
        || event.kind != event_kind(anchor.scope().kind)
    {
        return Err(PublicationWriteError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(
        budget.timeout,
        event::reconcile(pool, authority, anchor, event, budget),
    )
    .await
    .unwrap_or(Err(PublicationWriteError::Unknown));
    record("reconcile_event", started, &result);
    result
}

/// Verify one exact event and all governance admissions in the caller's
/// consistent transaction. The caller supplies a deployment-pinned anchor and
/// verifier and owns transaction freshness, rollback and the total deadline.
pub async fn reconcile_authorized_publication_event_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    event: &GovernanceEvent,
    verifier: &crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    budget: PublicationWriteBudget,
) -> Result<CommittedPublication, PublicationWriteError> {
    if event.encode_json().is_err()
        || event.tenant_id != anchor.scope().tenant_id
        || event.aggregate_id != anchor.scope().aggregate_id
        || event.kind != event_kind(anchor.scope().kind)
    {
        return Err(PublicationWriteError::InvalidRequest);
    }
    tokio::time::timeout(
        budget.timeout,
        event::reconcile_in_tx(tx, authority, anchor, event, budget, Some(verifier)),
    )
    .await
    .unwrap_or(Err(PublicationWriteError::Unknown))
}
