//! Coherent, bounded observations for the distributed unified model.
//!
//! A successful observation is not a policy admission or a freshness proof.
//! Gateway sender identity, authority topology, bootstrap approval, all source
//! writers, governance admission, target ownership, trusted time and a final
//! cross-owner recheck must still be established before a formal decision.

use std::{
    collections::BTreeMap,
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{BoundUnifiedRequest, VerifiedUnifiedGatewayContext};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
    RuleVersionRead,
};
use policy_engine::unified_rules::{CandidateTarget, TenantRelation};
use sqlx::{MySql, MySqlPool, Transaction};

use crate::{
    unified_candidate::{
        capture_card_for_observation, CaptureBudget, CaptureCoverage, CaptureError,
        CardCandidateCapture, CardProjectionCandidate,
    },
    unified_publication::{
        current_heads, verify_current_scope, CurrentAtomicScopeProof, PublicationReadAuthority,
        PublicationReadBudget, PublicationReadError,
    },
    unified_session_candidate::{
        capture_session_candidate_in_tx, SessionCandidateError, SessionDependencyCandidate,
    },
    unified_tenant_tree::{
        capture_in_tx as capture_tenant_relation_in_tx, UnifiedTenantRelationError,
        UnifiedTenantRelationObservation, UnifiedTenantRelationship,
    },
};

mod evaluation;
mod policy_candidate;
pub use evaluation::{
    compare_bound_candidate_evaluations, BoundCandidateError, BoundCandidateEvaluation,
};
pub use policy_candidate::{validate_bound_policy_request, UnifiedCandidatePolicyRepository};

const MAX_SCOPES: usize = 64;

/// All limits cover the entire combined snapshot, rather than each scope.
#[derive(Clone, Copy, Debug)]
pub struct UnifiedSnapshotLimits {
    pub max_bindings: usize,
    pub max_scopes: usize,
    pub max_revisions: usize,
    pub max_events: usize,
    pub max_batches: usize,
    pub max_batch_items: usize,
    pub timeout: Duration,
}

impl UnifiedSnapshotLimits {
    pub fn validate(self) -> Result<(), UnifiedSnapshotError> {
        if !(1..=MAX_SCOPES).contains(&self.max_scopes) {
            return Err(UnifiedSnapshotError::InvalidRequest);
        }
        CaptureBudget::new(self.max_bindings, self.timeout)
            .map_err(|_| UnifiedSnapshotError::InvalidRequest)?;
        PublicationReadBudget::new(
            self.max_revisions,
            self.max_events,
            self.max_batches,
            self.max_batch_items,
            self.timeout,
        )
        .map_err(|_| UnifiedSnapshotError::InvalidRequest)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedSnapshotError {
    #[error("invalid combined snapshot request or limits")]
    InvalidRequest,
    #[error("the candidate facts, session or publication are incomplete")]
    Incomplete,
    #[error("the candidate facts or publication do not match")]
    Conflict,
    #[error("the combined snapshot exceeds a configured limit")]
    BudgetExceeded,
    #[error("database, authority or snapshot result is unknown")]
    Unknown,
}

/// The contained facts and current signed scope proofs all came from one
/// database snapshot. Historical continuity is supplied by the independent
/// rollback witness at the request boundary. Coverage remains Unknown, and
/// none of these fields conveys permission.
pub struct UnifiedSnapshotCandidate {
    source: CardCandidateCapture,
    session: SessionDependencyCandidate,
    projection: CardProjectionCandidate,
    publications: Vec<CurrentAtomicScopeProof>,
    coverage: CaptureCoverage,
    authority: PublicationReadAuthority,
    capture_started_at: Instant,
    observed_at: i64,
    database_time_read_started: Option<Instant>,
    tenant_relation: Option<BoundTenantRelation>,
}

struct BoundTenantRelation {
    request_digest: [u8; 32],
    observed: UnifiedTenantRelationObservation,
}

impl UnifiedSnapshotCandidate {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn into_locked_source(self) -> CardCandidateCapture {
        self.source
    }

    pub fn source(&self) -> &CardCandidateCapture {
        &self.source
    }
    pub fn session(&self) -> &SessionDependencyCandidate {
        &self.session
    }
    pub fn projection(&self) -> &CardProjectionCandidate {
        &self.projection
    }
    pub fn publications(&self) -> &[CurrentAtomicScopeProof] {
        &self.publications
    }
    pub fn coverage(&self) -> CaptureCoverage {
        self.coverage
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    /// Local time immediately before the final database-clock query. A
    /// candidate supplied with a caller-selected clock has no such observation.
    pub fn database_time_read_started(&self) -> Option<Instant> {
        self.database_time_read_started
    }
}

enum ObservationClock {
    Candidate(i64),
    Database(policy_engine::UnifiedRuleReadPlan),
}

struct CaptureInput<'a> {
    locked: Option<(
        &'a mut crate::unified_policy_snapshot::LockedActorRows,
        RuleVersionRead,
    )>,
    authority: &'a PublicationReadAuthority,
    gateway: &'a VerifiedUnifiedGatewayContext,
    bound: Option<&'a BoundUnifiedRequest>,
    anchors: &'a [PublicationBootstrapAnchor],
    clock: ObservationClock,
    limits: UnifiedSnapshotLimits,
    capture_started_at: Instant,
}

type ScopeKey = (u8, AuthorizationId, AuthorizationId);

fn scope_key(scope: PublicationScope) -> ScopeKey {
    (
        match scope.kind {
            PublicationScopeKind::CardBindings => 1,
            PublicationScopeKind::SharedRuleSet => 2,
        },
        scope.tenant_id,
        scope.aggregate_id,
    )
}

fn source_error(error: CaptureError) -> UnifiedSnapshotError {
    match error {
        CaptureError::InvalidBudget => UnifiedSnapshotError::InvalidRequest,
        CaptureError::TooManyBindings
        | CaptureError::TooManyConfirmations
        | CaptureError::TooManyRegistryRows
        | CaptureError::TooManyBytes => UnifiedSnapshotError::BudgetExceeded,
        CaptureError::InvalidField => UnifiedSnapshotError::Conflict,
        CaptureError::Timeout | CaptureError::Database(_) => UnifiedSnapshotError::Unknown,
    }
}

fn session_error(error: SessionCandidateError) -> UnifiedSnapshotError {
    match error {
        SessionCandidateError::InvalidBudget => UnifiedSnapshotError::InvalidRequest,
        SessionCandidateError::Missing | SessionCandidateError::Inactive => {
            UnifiedSnapshotError::Incomplete
        }
        SessionCandidateError::Invalid => UnifiedSnapshotError::Conflict,
        SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Timeout
        | SessionCandidateError::Database(_) => UnifiedSnapshotError::Unknown,
    }
}

fn publication_error(error: PublicationReadError) -> UnifiedSnapshotError {
    match error {
        PublicationReadError::InvalidRequest => UnifiedSnapshotError::InvalidRequest,
        PublicationReadError::Missing | PublicationReadError::Incomplete => {
            UnifiedSnapshotError::Incomplete
        }
        PublicationReadError::Conflict => UnifiedSnapshotError::Conflict,
        PublicationReadError::BudgetExceeded => UnifiedSnapshotError::BudgetExceeded,
        PublicationReadError::Unknown => UnifiedSnapshotError::Unknown,
    }
}

fn tenant_relation_error(error: UnifiedTenantRelationError) -> UnifiedSnapshotError {
    match error {
        UnifiedTenantRelationError::InvalidRequest => UnifiedSnapshotError::InvalidRequest,
        UnifiedTenantRelationError::Incomplete => UnifiedSnapshotError::Incomplete,
        UnifiedTenantRelationError::Conflict => UnifiedSnapshotError::Conflict,
        UnifiedTenantRelationError::BudgetExceeded => UnifiedSnapshotError::BudgetExceeded,
        UnifiedTenantRelationError::Unknown => UnifiedSnapshotError::Unknown,
    }
}

/// Match one independently pinned anchor per card/rule-set scope. An anchor
/// supplied by the request or copied unverified from the database is untrusted.
pub async fn capture_unified_snapshot_candidate(
    pool: &MySqlPool,
    authority: &PublicationReadAuthority,
    gateway: &VerifiedUnifiedGatewayContext,
    anchors: &[PublicationBootstrapAnchor],
    observed_at: i64,
    limits: UnifiedSnapshotLimits,
) -> Result<UnifiedSnapshotCandidate, UnifiedSnapshotError> {
    capture_snapshot(
        pool,
        authority,
        gateway,
        None,
        anchors,
        ObservationClock::Candidate(observed_at),
        limits,
    )
    .await
}

/// Capture an exact request's tenant relation in the same database snapshot as
/// its session, source and publications. Target ownership and writer coverage
/// are still independent requirements, and coverage remains Unknown.
pub async fn capture_bound_unified_snapshot_candidate(
    pool: &MySqlPool,
    authority: &PublicationReadAuthority,
    request: &BoundUnifiedRequest,
    anchors: &[PublicationBootstrapAnchor],
    observed_at: i64,
    limits: UnifiedSnapshotLimits,
) -> Result<UnifiedSnapshotCandidate, UnifiedSnapshotError> {
    capture_snapshot(
        pool,
        authority,
        request.gateway(),
        Some(request),
        anchors,
        ObservationClock::Candidate(observed_at),
        limits,
    )
    .await
}

/// Capture the exact request using the configured writer's clock. The clock,
/// endpoint and both observations are checked on the same database connection;
/// deployment must still establish trustworthy time and single-writer topology.
pub async fn capture_bound_unified_snapshot_at_database_time(
    pool: &MySqlPool,
    authority: &PublicationReadAuthority,
    request: &BoundUnifiedRequest,
    anchors: &[PublicationBootstrapAnchor],
    read: impl Into<policy_engine::UnifiedRuleReadPlan>,
    limits: UnifiedSnapshotLimits,
) -> Result<UnifiedSnapshotCandidate, UnifiedSnapshotError> {
    capture_snapshot(
        pool,
        authority,
        request.gateway(),
        Some(request),
        anchors,
        ObservationClock::Database(read.into()),
        limits,
    )
    .await
}

/// Capture inside the caller's transaction, without committing it. This is an
/// unverified candidate, not authorization or evidence of locks, isolation,
/// writer coverage or target ownership. The caller must start an appropriate
/// consistent transaction and roll it back on any error or timeout.
pub async fn capture_bound_unified_snapshot_in_transaction(
    transaction: &mut Transaction<'_, MySql>,
    authority: &PublicationReadAuthority,
    request: &BoundUnifiedRequest,
    anchors: &[PublicationBootstrapAnchor],
    read: impl Into<policy_engine::UnifiedRuleReadPlan>,
    limits: UnifiedSnapshotLimits,
) -> Result<UnifiedSnapshotCandidate, UnifiedSnapshotError> {
    capture_with_locked_rows(transaction, authority, request, anchors, read, limits, None).await
}

pub(crate) async fn capture_with_locked_rows(
    transaction: &mut Transaction<'_, MySql>,
    authority: &PublicationReadAuthority,
    request: &BoundUnifiedRequest,
    anchors: &[PublicationBootstrapAnchor],
    read: impl Into<policy_engine::UnifiedRuleReadPlan>,
    limits: UnifiedSnapshotLimits,
    locked: Option<(
        &mut crate::unified_policy_snapshot::LockedActorRows,
        RuleVersionRead,
    )>,
) -> Result<UnifiedSnapshotCandidate, UnifiedSnapshotError> {
    limits.validate()?;
    if anchors.is_empty() || anchors.len() > limits.max_scopes {
        return Err(UnifiedSnapshotError::InvalidRequest);
    }
    let started = Instant::now();
    let input = CaptureInput {
        locked,
        authority,
        gateway: request.gateway(),
        bound: Some(request),
        anchors,
        clock: ObservationClock::Database(read.into()),
        limits,
        capture_started_at: started,
    };
    let result = tokio::time::timeout(limits.timeout, capture_in_transaction(transaction, input))
        .await
        .unwrap_or(Err(UnifiedSnapshotError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(UnifiedSnapshotError::InvalidRequest) => "invalid",
        Err(UnifiedSnapshotError::Incomplete) => "incomplete",
        Err(UnifiedSnapshotError::Conflict) => "conflict",
        Err(UnifiedSnapshotError::BudgetExceeded) => "budget",
        Err(UnifiedSnapshotError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_transaction_snapshot_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_transaction_snapshot_total", "outcome" => outcome)
        .increment(1);
    result
}

async fn capture_snapshot(
    pool: &MySqlPool,
    authority: &PublicationReadAuthority,
    gateway: &VerifiedUnifiedGatewayContext,
    bound: Option<&BoundUnifiedRequest>,
    anchors: &[PublicationBootstrapAnchor],
    clock: ObservationClock,
    limits: UnifiedSnapshotLimits,
) -> Result<UnifiedSnapshotCandidate, UnifiedSnapshotError> {
    limits.validate()?;
    if matches!(clock, ObservationClock::Candidate(at) if at <= 0)
        || anchors.is_empty()
        || anchors.len() > limits.max_scopes
    {
        return Err(UnifiedSnapshotError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(
        limits.timeout,
        capture_inner(pool, authority, gateway, bound, anchors, clock, limits),
    )
    .await
    .unwrap_or(Err(UnifiedSnapshotError::Unknown));
    let outcome = match &result {
        Ok(_) => "ok",
        Err(UnifiedSnapshotError::InvalidRequest) => "invalid",
        Err(UnifiedSnapshotError::Incomplete) => "incomplete",
        Err(UnifiedSnapshotError::Conflict) => "conflict",
        Err(UnifiedSnapshotError::BudgetExceeded) => "budget",
        Err(UnifiedSnapshotError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_snapshot_read_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_snapshot_read_total", "outcome" => outcome).increment(1);
    result
}

async fn capture_inner(
    pool: &MySqlPool,
    authority: &PublicationReadAuthority,
    gateway: &VerifiedUnifiedGatewayContext,
    bound: Option<&BoundUnifiedRequest>,
    anchors: &[PublicationBootstrapAnchor],
    clock: ObservationClock,
    limits: UnifiedSnapshotLimits,
) -> Result<UnifiedSnapshotCandidate, UnifiedSnapshotError> {
    let mut connection = crate::UnifiedConnection::acquire(pool)
        .await
        .map_err(|_| UnifiedSnapshotError::Unknown)?;
    // Local monotonic ordering only: this is not trusted wall time or a DB fence.
    let capture_started_at = Instant::now();
    let mut tx = connection
        .snapshot()
        .await
        .map_err(|_| UnifiedSnapshotError::Unknown)?;
    let snapshot = capture_in_transaction(
        &mut tx,
        CaptureInput {
            locked: None,
            authority,
            gateway,
            bound,
            anchors,
            clock,
            limits,
            capture_started_at,
        },
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| UnifiedSnapshotError::Unknown)?;
    connection.release();
    Ok(snapshot)
}

async fn capture_in_transaction(
    transaction: &mut Transaction<'_, MySql>,
    input: CaptureInput<'_>,
) -> Result<UnifiedSnapshotCandidate, UnifiedSnapshotError> {
    let CaptureInput {
        mut locked,
        authority,
        gateway,
        bound,
        anchors,
        clock,
        limits,
        capture_started_at,
    } = input;
    let mut observed_at = match clock {
        ObservationClock::Candidate(at) => {
            authority
                .verify_in_tx(transaction)
                .await
                .map_err(|_| UnifiedSnapshotError::Unknown)?;
            at
        }
        ObservationClock::Database(_) => authority
            .verified_time(transaction)
            .await
            .map_err(|_| UnifiedSnapshotError::Unknown)?,
    };
    let identity = gateway.context().identity;
    // Only the read-only borrow of an authenticated, locked governance
    // scope can supply rows. Rebuild the dependencies for this challenge.
    let session_capture = match locked.as_mut().and_then(|(rows, _)| rows.session.take()) {
        Some(session)
            if session.identity == identity
                && session.token == gateway.candidate_token_session() =>
        {
            session
        }
        Some(_) => return Err(UnifiedSnapshotError::Conflict),
        None => Box::new(
            capture_session_candidate_in_tx(
                transaction,
                identity,
                gateway.candidate_token_session(),
            )
            .await
            .map_err(session_error)?,
        ),
    };
    let mut session = session_capture
        .dependency_candidate(observed_at)
        .map_err(session_error)?;
    let mut source = if let Some(mut rows) = locked
        .as_mut()
        .and_then(|(rows, mode)| rows.slot(*mode).take())
    {
        if rows.requested != identity
            || rows.observed_at > observed_at
            || rows.bindings.len() > limits.max_bindings.min(limits.max_scopes)
        {
            return Err(UnifiedSnapshotError::Conflict);
        }
        rows.observed_at = observed_at;
        *rows
    } else {
        capture_card_for_observation(
            transaction,
            identity,
            // Each live binding needs its own rule-set scope. Stop oversized scans
            // before loading thousands of rules that cannot fit the scope budget.
            CaptureBudget::new(limits.max_bindings.min(limits.max_scopes), limits.timeout)
                .map_err(source_error)?,
            observed_at,
            match &clock {
                ObservationClock::Database(read) => read.clone(),
                ObservationClock::Candidate(_) => RuleVersionRead::Full.into(),
            },
        )
        .await
        .map_err(source_error)?
    };
    let tenant_relation = match bound {
        None => None,
        Some(request) => {
            if request.identity() != identity || request.token() != session.dependency.token {
                return Err(UnifiedSnapshotError::Conflict);
            }
            let target = request
                .candidate_request(observed_at)
                .map_err(|_| UnifiedSnapshotError::InvalidRequest)?
                .target;
            let (target_tenant, claimed) = match target {
                CandidateTarget::TypeOnly => (None, TenantRelation::Unknown),
                CandidateTarget::Object {
                    tenant, relation, ..
                }
                | CandidateTarget::TenantObject { tenant, relation } => (tenant, relation),
            };
            match target_tenant {
                None if matches!(target, CandidateTarget::TypeOnly) => None,
                None => return Err(UnifiedSnapshotError::Incomplete),
                Some(target_tenant) => {
                    let observed = match locked.as_mut().and_then(|(rows, _)| rows.relation.take())
                    {
                        Some(relation)
                            if relation.actor_tenant() == identity.tenant_id
                                && relation.target_tenant() == target_tenant =>
                        {
                            relation
                        }
                        _ => capture_tenant_relation_in_tx(
                            transaction,
                            identity.tenant_id,
                            target_tenant,
                        )
                        .await
                        .map_err(tenant_relation_error)?,
                    };
                    if source.generations.tenant_tree != Some(observed.tree_generation()) {
                        return Err(UnifiedSnapshotError::Conflict);
                    }
                    if observed.relationship() != UnifiedTenantRelationship::Same
                        && claimed == TenantRelation::Unknown
                    {
                        return Err(UnifiedSnapshotError::Incomplete);
                    }
                    if claimed != observed.candidate_relation() {
                        return Err(UnifiedSnapshotError::Conflict);
                    }
                    Some(BoundTenantRelation {
                        request_digest: *request.digest(),
                        observed,
                    })
                }
            }
        }
    };
    let mut projection = source
        .projection_candidate(observed_at)
        .map_err(|_| UnifiedSnapshotError::Incomplete)?;

    let mut expected = BTreeMap::<ScopeKey, (NonZeroU64, [u8; 32])>::new();
    expected.insert(
        scope_key(PublicationScope {
            tenant_id: identity.tenant_id,
            aggregate_id: identity.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        }),
        (projection.binding_set_generation, projection.relation_hash),
    );
    for rule_set in &projection.shared_rule_sets {
        let scope = PublicationScope {
            tenant_id: identity.tenant_id,
            aggregate_id: rule_set.rule_set_id,
            kind: PublicationScopeKind::SharedRuleSet,
        };
        if expected
            .insert(
                scope_key(scope),
                (rule_set.version.generation, rule_set.facts_hash),
            )
            .is_some()
        {
            return Err(UnifiedSnapshotError::Conflict);
        }
    }
    if expected.len() > limits.max_scopes {
        return Err(UnifiedSnapshotError::BudgetExceeded);
    }
    if anchors.len() != expected.len() {
        return Err(UnifiedSnapshotError::Incomplete);
    }
    // Match each requested anchor once before SQL IN coalesces duplicates.
    // Keep request order for the head proofs returned by current_heads.
    let ordered = anchors
        .iter()
        .map(|anchor| {
            expected
                .remove(&scope_key(anchor.scope()))
                .ok_or(UnifiedSnapshotError::Conflict)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut remaining_revisions = limits.max_revisions;
    let mut remaining_events = limits.max_events;
    let mut remaining_batches = limits.max_batches;
    let mut remaining_items = limits.max_batch_items;
    let mut remaining_audit_bytes = crate::unified_publication::MAX_AUDIT_CHANGE_BYTES;
    let mut publications = Vec::with_capacity(anchors.len());
    let heads = current_heads(
        transaction,
        anchors,
        matches!(clock, ObservationClock::Database(_)).then_some(observed_at),
    )
    .await
    .map_err(publication_error)?;
    for ((anchor, (head, now)), (generation, artifact_hash)) in
        anchors.iter().zip(heads).zip(ordered)
    {
        if remaining_revisions == 0 {
            return Err(UnifiedSnapshotError::BudgetExceeded);
        }
        // PublicationReadBudget requires nonzero values; a zero remaining event
        // or batch allowance still permits an event-free bootstrap, then the
        // checked subtraction below rejects any actual additional item.
        let budget = PublicationReadBudget::new(
            remaining_revisions,
            remaining_events.max(1),
            remaining_batches.max(1),
            remaining_items.max(1),
            limits.timeout,
        )
        .map_err(publication_error)?
        .limit_audit_change_bytes(remaining_audit_bytes);
        let current = verify_current_scope(transaction, anchor, budget, head, now)
            .await
            .map_err(publication_error)?;
        if current.head().source_generation != generation
            || current.head().artifact_hash != artifact_hash
        {
            return Err(UnifiedSnapshotError::Conflict);
        }
        remaining_revisions = remaining_revisions
            .checked_sub(current.revision_count())
            .ok_or(UnifiedSnapshotError::BudgetExceeded)?;
        remaining_events = remaining_events
            .checked_sub(current.event_count())
            .ok_or(UnifiedSnapshotError::BudgetExceeded)?;
        remaining_items = remaining_items
            .checked_sub(current.batch_item_count())
            .ok_or(UnifiedSnapshotError::BudgetExceeded)?;
        remaining_audit_bytes = remaining_audit_bytes
            .checked_sub(current.audit_change_bytes())
            .ok_or(UnifiedSnapshotError::BudgetExceeded)?;
        remaining_batches = remaining_batches
            .checked_sub(current.batch_count())
            .ok_or(UnifiedSnapshotError::BudgetExceeded)?;
        publications.push(current);
    }
    let mut database_time_read_started = None;
    if matches!(clock, ObservationClock::Database(_)) {
        let time_read_started = Instant::now();
        let completed_at = authority
            .verified_time(transaction)
            .await
            .map_err(|_| UnifiedSnapshotError::Unknown)?;
        database_time_read_started = Some(time_read_started);
        if completed_at < observed_at {
            return Err(UnifiedSnapshotError::Unknown);
        }
        session = session_capture
            .dependency_candidate(completed_at)
            .map_err(session_error)?;
        if let Some(request) = bound {
            request
                .candidate_request(completed_at)
                .map_err(|_| UnifiedSnapshotError::Incomplete)?;
        }
        source.observed_at = completed_at;
        let current_projection = source
            .projection_candidate(completed_at)
            .map_err(|_| UnifiedSnapshotError::Incomplete)?;
        if current_projection.user_card_id != projection.user_card_id
            || current_projection.tenant_id != projection.tenant_id
            || current_projection.binding_set_generation != projection.binding_set_generation
            || current_projection.relation_hash != projection.relation_hash
            || current_projection.shared_rule_sets != projection.shared_rule_sets
        {
            return Err(UnifiedSnapshotError::Conflict);
        }
        projection = current_projection;
        observed_at = completed_at;
    } else {
        authority
            .verify_in_tx(transaction)
            .await
            .map_err(|_| UnifiedSnapshotError::Unknown)?;
    }
    if let Some((rows, _)) = locked {
        rows.session = Some(session_capture);
        rows.relation = tenant_relation.as_ref().map(|bound| bound.observed.clone());
    }
    Ok(UnifiedSnapshotCandidate {
        source,
        session,
        projection,
        publications,
        coverage: CaptureCoverage::Unknown,
        authority: authority.clone(),
        capture_started_at,
        observed_at,
        database_time_read_started,
        tenant_relation,
    })
}

#[cfg(test)]
mod tests;
