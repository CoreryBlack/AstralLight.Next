//! One-snapshot verification of the publication history and its ledger links.

use std::{collections::BTreeMap, num::NonZeroU64};

use astral_types::unified_authorization::{
    plan_publication, AuthorizationId, GovernanceEvent, GovernanceEventKind,
    PublicationBootstrapAnchor, PublicationBoundary, PublicationScope, PublicationScopeKind,
};
use sqlx::{mysql::MySqlRow, Connection, MySql, MySqlPool, Row, Transaction};

use super::{
    DurablePublicationChain, PublicationAdmission, PublicationReadAuthority, PublicationReadBudget,
    PublicationReadError as Error,
};
use crate::unified_governance_ledger::{
    capture_batch_ledger_in_tx_with_budget, BatchLedgerCapture, BatchLedgerError,
};

type Tx<'a> = Transaction<'a, MySql>;

struct Record {
    boundary: PublicationBoundary,
    previous_generation: u64,
    event_count: usize,
    previous_commitment: [u8; 32],
    events_hash: [u8; 32],
    bootstrap_id: Option<AuthorizationId>,
    last_operation_id: Option<AuthorizationId>,
    last_message_id: Option<AuthorizationId>,
    committed_at: i64,
}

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

fn bytes<const N: usize>(value: Vec<u8>) -> Result<[u8; N], Error> {
    value.try_into().map_err(|_| Error::Conflict)
}

fn id(value: Vec<u8>) -> Result<AuthorizationId, Error> {
    let value = bytes::<16>(value)?;
    if value == [0; 16] {
        return Err(Error::Conflict);
    }
    Ok(AuthorizationId::from_bytes(value))
}

fn optional_id(value: Option<Vec<u8>>) -> Result<Option<AuthorizationId>, Error> {
    value.map(id).transpose()
}

fn generation(value: u64) -> Result<NonZeroU64, Error> {
    if value == u64::MAX {
        return Err(Error::Conflict);
    }
    NonZeroU64::new(value).ok_or(Error::Conflict)
}

fn boundary(row: &MySqlRow, scope: PublicationScope) -> Result<PublicationBoundary, Error> {
    Ok(PublicationBoundary {
        scope,
        publication_revision: generation(
            row.try_get("publication_revision")
                .map_err(|_| Error::Unknown)?,
        )?,
        source_generation: generation(
            row.try_get("source_generation")
                .map_err(|_| Error::Unknown)?,
        )?,
        artifact_hash: bytes(row.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?,
        commitment_hash: bytes(row.try_get("commitment_hash").map_err(|_| Error::Unknown)?)?,
    })
}

fn record(row: &MySqlRow, scope: PublicationScope) -> Result<Record, Error> {
    Ok(Record {
        boundary: boundary(row, scope)?,
        previous_generation: row
            .try_get("previous_source_generation")
            .map_err(|_| Error::Unknown)?,
        event_count: usize::from(
            row.try_get::<u16, _>("event_count")
                .map_err(|_| Error::Unknown)?,
        ),
        previous_commitment: bytes(
            row.try_get("previous_commitment_hash")
                .map_err(|_| Error::Unknown)?,
        )?,
        events_hash: bytes(row.try_get("events_hash").map_err(|_| Error::Unknown)?)?,
        bootstrap_id: optional_id(row.try_get("bootstrap_id").map_err(|_| Error::Unknown)?)?,
        last_operation_id: optional_id(
            row.try_get("last_operation_id")
                .map_err(|_| Error::Unknown)?,
        )?,
        last_message_id: optional_id(row.try_get("last_message_id").map_err(|_| Error::Unknown)?)?,
        committed_at: row.try_get("committed_at").map_err(|_| Error::Unknown)?,
    })
}

fn ledger_error(error: BatchLedgerError) -> Error {
    match error {
        BatchLedgerError::Missing | BatchLedgerError::Incomplete => Error::Incomplete,
        BatchLedgerError::InvalidRequest
        | BatchLedgerError::Conflict
        | BatchLedgerError::InvalidField => Error::Conflict,
        BatchLedgerError::BudgetExceeded => Error::BudgetExceeded,
        BatchLedgerError::Timeout | BatchLedgerError::Database(_) => Error::Unknown,
    }
}

async fn check_bootstrap(
    tx: &mut Tx<'_>,
    anchor: &PublicationBootstrapAnchor,
) -> Result<(), Error> {
    let scope = anchor.scope();
    let row = sqlx::query(
        "SELECT initial_source_generation, LEFT(artifact_hash,33) AS artifact_hash, \
         LEFT(approval_digest,33) AS approval_digest, LEFT(evidence_reference,256) AS evidence_reference, created_at \
         FROM unified_auth_publication_bootstrap WHERE bootstrap_id=? AND tenant_id=? AND event_kind=? AND aggregate_id=?",
    )
    .bind(anchor.bootstrap_id().as_bytes().as_slice())
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
    .ok_or(Error::Incomplete)?;
    let generation: u64 = row
        .try_get("initial_source_generation")
        .map_err(|_| Error::Unknown)?;
    let artifact: [u8; 32] = bytes(row.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?;
    let approval: [u8; 32] = bytes(row.try_get("approval_digest").map_err(|_| Error::Unknown)?)?;
    let reference: Vec<u8> = row
        .try_get("evidence_reference")
        .map_err(|_| Error::Unknown)?;
    let time: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
    if generation != 1
        || artifact != anchor.boundary().artifact_hash
        || approval != *anchor.approval_digest()
        || reference != anchor.evidence_reference()
        || time != anchor.created_at()
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

async fn event_rows(
    tx: &mut Tx<'_>,
    scope: PublicationScope,
    revision: u64,
    limit: usize,
) -> Result<Vec<MySqlRow>, Error> {
    sqlx::query(
        "SELECT e.event_ordinal, LEFT(e.operation_id,17) AS operation_id, LEFT(e.message_id,17) AS message_id, \
         e.previous_generation, e.next_generation, LEFT(e.change_digest,33) AS change_digest, \
         LEFT(o.batch_id,17) AS batch_id, o.event_schema_version \
         FROM unified_auth_publication_event e LEFT JOIN unified_auth_operation o \
         ON o.operation_id=e.operation_id AND o.message_id=e.message_id AND o.target_tenant_id=e.tenant_id \
         AND o.event_kind=e.event_kind AND o.aggregate_id=e.aggregate_id \
         AND o.previous_generation=e.previous_generation AND o.next_generation=e.next_generation AND o.change_digest=e.change_digest \
         WHERE e.tenant_id=? AND e.event_kind=? AND e.aggregate_id=? AND e.publication_revision=? \
         ORDER BY e.event_ordinal LIMIT ?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind(revision)
    .bind(limit as u64)
    .fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)
}

#[derive(Default)]
struct ScanTotals {
    events: usize,
    batch_items: usize,
    audit_change_bytes: usize,
}

async fn checked_events(
    tx: &mut Tx<'_>,
    scope: PublicationScope,
    current: &Record,
    budget: PublicationReadBudget,
    totals: &mut ScanTotals,
    batches: &mut BTreeMap<AuthorizationId, BatchLedgerCapture>,
) -> Result<Vec<GovernanceEvent>, Error> {
    let remaining = budget.max_events - totals.events;
    if current.event_count > remaining {
        return Err(Error::BudgetExceeded);
    }
    let rows = event_rows(
        tx,
        scope,
        current.boundary.publication_revision.get(),
        remaining + 1,
    )
    .await?;
    if rows.len() > remaining {
        return Err(Error::BudgetExceeded);
    }
    if rows.len() != current.event_count {
        return Err(Error::Incomplete);
    }
    let mut events = Vec::with_capacity(rows.len());
    for (ordinal, row) in rows.into_iter().enumerate() {
        let observed_ordinal: u16 = row.try_get("event_ordinal").map_err(|_| Error::Unknown)?;
        if usize::from(observed_ordinal) != ordinal {
            return Err(Error::Incomplete);
        }
        let batch_id = id(row
            .try_get::<Option<Vec<u8>>, _>("batch_id")
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Incomplete)?)?;
        let version = row
            .try_get::<Option<u16>, _>("event_schema_version")
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Incomplete)?;
        let event = GovernanceEvent {
            schema_version: version,
            operation_id: id(row.try_get("operation_id").map_err(|_| Error::Unknown)?)?,
            message_id: id(row.try_get("message_id").map_err(|_| Error::Unknown)?)?,
            tenant_id: scope.tenant_id,
            kind: event_kind(scope.kind),
            aggregate_id: scope.aggregate_id,
            previous_generation: generation(
                row.try_get("previous_generation")
                    .map_err(|_| Error::Unknown)?,
            )?,
            next_generation: generation(
                row.try_get("next_generation").map_err(|_| Error::Unknown)?,
            )?,
            change_digest: bytes(row.try_get("change_digest").map_err(|_| Error::Unknown)?)?,
        };
        if current.previous_generation.checked_add(ordinal as u64)
            != Some(event.previous_generation.get())
        {
            return Err(Error::Conflict);
        }
        if !batches.contains_key(&batch_id) {
            if batches.len() >= budget.max_batches {
                return Err(Error::BudgetExceeded);
            }
            let remaining_audit_bytes = budget
                .max_audit_change_bytes
                .saturating_sub(totals.audit_change_bytes);
            let batch = capture_batch_ledger_in_tx_with_budget(tx, batch_id, remaining_audit_bytes)
                .await
                .map_err(ledger_error)?;
            totals.batch_items = totals
                .batch_items
                .checked_add(batch.items.len())
                .ok_or(Error::BudgetExceeded)?;
            totals.audit_change_bytes = totals
                .audit_change_bytes
                .checked_add(batch.audit_change_bytes())
                .ok_or(Error::BudgetExceeded)?;
            if totals.batch_items > budget.max_batch_items
                || totals.audit_change_bytes > budget.max_audit_change_bytes
            {
                return Err(Error::BudgetExceeded);
            }
            batches.insert(batch_id, batch);
        }
        let batch = batches.get(&batch_id).ok_or(Error::Incomplete)?;
        if batch
            .items
            .iter()
            .filter(|item| item.event == event)
            .count()
            != 1
        {
            return Err(Error::Incomplete);
        }
        events.push(event);
    }
    totals.events += events.len();
    Ok(events)
}

pub(super) async fn read_chain(
    pool: &MySqlPool,
    authority: &PublicationReadAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationReadBudget,
) -> Result<DurablePublicationChain, Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await
        .map_err(|_| Error::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let chain = read_chain_in_tx(&mut tx, anchor, budget).await?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.commit().await.map_err(|_| Error::Unknown)?;
    Ok(chain)
}

/// The transaction must already hold one consistent snapshot; the caller owns
/// authority checks, commit, timeout, and all remaining admission gates.
pub(super) async fn read_chain_in_tx(
    tx: &mut Tx<'_>,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationReadBudget,
) -> Result<DurablePublicationChain, Error> {
    let scope = anchor.scope();
    let head_row = sqlx::query(
        "SELECT publication_revision, source_generation, LEFT(artifact_hash,33) AS artifact_hash, \
         LEFT(commitment_hash,33) AS commitment_hash FROM unified_auth_publication_head \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?
    .ok_or(Error::Missing)?;
    let head = boundary(&head_row, scope)?;
    if head.publication_revision.get() > budget.max_revisions as u64 {
        return Err(Error::BudgetExceeded);
    }
    let rows = sqlx::query(
        "SELECT publication_revision, previous_source_generation, source_generation, event_count, \
         LEFT(previous_commitment_hash,33) AS previous_commitment_hash, LEFT(artifact_hash,33) AS artifact_hash, \
         LEFT(events_hash,33) AS events_hash, LEFT(commitment_hash,33) AS commitment_hash, \
         LEFT(bootstrap_id,17) AS bootstrap_id, LEFT(last_operation_id,17) AS last_operation_id, \
         LEFT(last_message_id,17) AS last_message_id, committed_at FROM unified_auth_publication_record \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=? ORDER BY publication_revision LIMIT ?",
    ).bind(scope.tenant_id.as_bytes().as_slice()).bind(kind_text(scope.kind)).bind(scope.aggregate_id.as_bytes().as_slice())
    .bind((budget.max_revisions + 1) as u64).fetch_all(&mut **tx).await.map_err(|_| Error::Unknown)?;
    if rows.len() > budget.max_revisions {
        return Err(Error::BudgetExceeded);
    }
    if rows.len() as u64 != head.publication_revision.get() {
        return Err(Error::Incomplete);
    }
    check_bootstrap(tx, anchor).await?;
    let mut prior = anchor.boundary();
    let mut prior_time = anchor.created_at();
    let mut totals = ScanTotals::default();
    let mut batches = BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        let current = record(row, scope)?;
        if current.boundary.publication_revision.get() != index as u64 + 1
            || current.committed_at < prior_time
        {
            return Err(Error::Conflict);
        }
        if index == 0 {
            if current.boundary != prior
                || current.previous_generation != 0
                || current.event_count != 0
                || current.previous_commitment != [0; 32]
                || current.events_hash != [0; 32]
                || current.bootstrap_id != Some(anchor.bootstrap_id())
                || current.last_operation_id.is_some()
                || current.last_message_id.is_some()
                || current.committed_at != anchor.created_at()
            {
                return Err(Error::Conflict);
            }
            if !event_rows(tx, scope, 1, 1).await?.is_empty() {
                return Err(Error::Conflict);
            }
        } else {
            if current.previous_generation != prior.source_generation.get()
                || current.previous_commitment != prior.commitment_hash
                || current.bootstrap_id.is_some()
            {
                return Err(Error::Conflict);
            }
            let events =
                checked_events(tx, scope, &current, budget, &mut totals, &mut batches).await?;
            let plan = plan_publication(
                &prior,
                current.boundary.source_generation,
                current.boundary.artifact_hash,
                &events,
            )
            .map_err(|_| Error::Conflict)?;
            if plan.next != current.boundary
                || plan.event_count != current.event_count
                || plan.events_hash != current.events_hash
                || Some(plan.last_operation_id) != current.last_operation_id
                || Some(plan.last_message_id) != current.last_message_id
            {
                return Err(Error::Conflict);
            }
            prior = current.boundary;
        }
        prior_time = current.committed_at;
    }
    if prior != head {
        return Err(Error::Conflict);
    }
    let mut admissions = Vec::with_capacity(batches.len());
    for batch in batches.values() {
        let signed = crate::unified_governance_admission::read_admission_in_tx(tx, &batch.header)
            .await
            .map_err(|error| match error {
                crate::unified_governance_admission::GovernanceAdmissionError::Unknown => {
                    Error::Unknown
                }
                crate::unified_governance_admission::GovernanceAdmissionError::Invalid
                | crate::unified_governance_admission::GovernanceAdmissionError::Conflict => {
                    Error::Conflict
                }
            })?;
        admissions.push(PublicationAdmission {
            header: batch.header.clone(),
            signed,
        });
    }
    Ok(DurablePublicationChain {
        head,
        revision_count: rows.len(),
        event_count: totals.events,
        batch_count: batches.len(),
        batch_item_count: totals.batch_items,
        audit_change_bytes: totals.audit_change_bytes,
        admissions,
    })
}
