//! One-snapshot verification of the publication history and its ledger links.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationBoundary, PublicationScope,
    PublicationScopeKind,
};
use sqlx::{mysql::MySqlRow, MySql, Row, Transaction};

use super::{
    CurrentAtomicScopeProof, DurablePublicationChain, PublicationAdmission, PublicationReadBudget,
    PublicationReadError as Error,
};
use crate::unified_governance_ledger::{capture_batch_ledger_in_tx_with_budget, BatchLedgerError};

type Tx<'a> = Transaction<'a, MySql>;

fn kind_text(kind: PublicationScopeKind) -> &'static str {
    match kind {
        PublicationScopeKind::CardBindings => "CARD_BINDING_CHANGED",
        PublicationScopeKind::SharedRuleSet => "RULE_SET_VERSION_CHANGED",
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
        "SELECT initial_commitment, initial_source_generation, LEFT(artifact_hash,33) AS initial_artifact, \
         LEFT(approval_digest,33) AS approval_digest, LEFT(evidence_reference,256) AS evidence_reference, created_at \
         FROM unified_auth_publication_bootstrap WHERE bootstrap_id=? AND tenant_id=? AND event_kind=? AND aggregate_id=?",
    )
    .bind(anchor.bootstrap_id().as_bytes().as_slice())
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
    .ok_or(Error::Incomplete)?;
    validate_bootstrap(&row, anchor)
}

fn validate_bootstrap(row: &MySqlRow, anchor: &PublicationBootstrapAnchor) -> Result<(), Error> {
    let generation: u64 = row
        .try_get("initial_source_generation")
        .map_err(|_| Error::Unknown)?;
    let artifact: [u8; 32] = bytes(
        row.try_get("initial_artifact")
            .map_err(|_| Error::Unknown)?,
    )?;
    let approval: [u8; 32] = bytes(row.try_get("approval_digest").map_err(|_| Error::Unknown)?)?;
    let reference: Vec<u8> = row
        .try_get("evidence_reference")
        .map_err(|_| Error::Unknown)?;
    let time: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
    if generation != 1
        || bytes::<32>(
            row.try_get("initial_commitment")
                .map_err(|_| Error::Unknown)?,
        )? != anchor.boundary().commitment_hash
        || artifact != anchor.boundary().artifact_hash
        || approval != *anchor.approval_digest()
        || reference != anchor.evidence_reference()
        || time != anchor.created_at()
    {
        return Err(Error::Conflict);
    }
    Ok(())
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
         LEFT(commitment_hash,33) AS commitment_hash FROM unified_auth_atomic_scope_head \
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
    check_bootstrap(tx, anchor).await?;
    let now = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if now < anchor.created_at() {
        return Err(Error::Unknown);
    }
    let mut prior = anchor.boundary();
    let mut prior_time = anchor.created_at();
    let mut admissions = Vec::new();
    let (mut event_count, mut batch_item_count, mut audit_change_bytes) = (0usize, 0usize, 0usize);
    let limit = budget.max_batches.min(budget.max_revisions - 1);
    let ids:Vec<(Vec<u8>,u64)>=sqlx::query_as("SELECT batch_id,publication_revision FROM unified_auth_atomic_scope_commit WHERE tenant_id=? AND event_kind=? AND aggregate_id=? ORDER BY publication_revision LIMIT ?")
        .bind(scope.tenant_id.as_bytes().as_slice()).bind(kind_text(scope.kind)).bind(scope.aggregate_id.as_bytes().as_slice())
        .bind((limit+1) as u64).fetch_all(&mut **tx).await.map_err(|_|Error::Unknown)?;
    if ids.len() > limit {
        return Err(Error::BudgetExceeded);
    }
    for (raw, stored) in ids {
        let batch_id = id(raw)?;
        let batch = capture_batch_ledger_in_tx_with_budget(
            tx,
            batch_id,
            budget.max_audit_change_bytes - audit_change_bytes,
        )
        .await
        .map_err(ledger_error)?;
        let (plan, signatures) = crate::unified_atomic_commit::reconstruct_scope_batch(tx, &batch)
            .await
            .map_err(|_| Error::Incomplete)?;
        let current = plan
            .scopes()
            .iter()
            .find(|s| s.change().scope == scope)
            .ok_or(Error::Incomplete)?;
        let change = current.change();
        let revision = prior
            .publication_revision
            .checked_add(1)
            .ok_or(Error::Conflict)?;
        if stored != revision.get()
            || change.before_generation != prior.source_generation
            || change.before_hash != prior.artifact_hash
            || change.before_commitment != prior.commitment_hash
            || batch.header.committed_at < prior_time
            || batch.header.committed_at > now
        {
            return Err(Error::Conflict);
        }
        prior_time = batch.header.committed_at;
        prior = PublicationBoundary {
            scope,
            publication_revision: revision,
            source_generation: change.after_generation,
            artifact_hash: change.after_hash,
            commitment_hash: *current.digest(),
        };
        event_count += current.events().len();
        batch_item_count += batch.items.len();
        audit_change_bytes += batch.audit_change_bytes();
        if event_count > budget.max_events
            || batch_item_count > budget.max_batch_items
            || audit_change_bytes > budget.max_audit_change_bytes
        {
            return Err(Error::BudgetExceeded);
        }
        let signed = crate::unified_governance_admission::read_admission_in_tx(tx, &batch.header)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Incomplete)?;
        admissions.push(PublicationAdmission {
            header: batch.header,
            signed: Some(signed),
            signatures,
        });
    }
    if prior != head {
        return Err(Error::Conflict);
    }
    Ok(DurablePublicationChain {
        head,
        revision_count: admissions.len() + 1,
        event_count,
        batch_count: admissions.len(),
        batch_item_count,
        audit_change_bytes,
        admissions,
    })
}

/// Verify the pinned bootstrap and the one atomic batch that installed the
/// currently visible head. Historical continuity is supplied by the separate
/// monotonic rollback witness at the request boundary.
pub(super) async fn read_current_scope_in_tx(
    tx: &mut Tx<'_>,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationReadBudget,
) -> Result<CurrentAtomicScopeProof, Error> {
    let mut heads = current_heads(tx, std::slice::from_ref(anchor), None).await?;
    let (head, now) = heads.pop().ok_or(Error::Missing)?;
    verify_current_scope(tx, anchor, budget, head, now).await
}

/// Bootstrap ids are unique and the join follows the complete scope key.
/// Match by id instead of relying on the server's row order.
pub(crate) async fn current_heads(
    tx: &mut Tx<'_>,
    anchors: &[PublicationBootstrapAnchor],
    writer_start: Option<i64>,
) -> Result<Vec<(PublicationBoundary, i64)>, Error> {
    if anchors.is_empty() || anchors.len() > 64 {
        return Err(Error::InvalidRequest);
    }
    let mut query = sqlx::QueryBuilder::<MySql>::new(
        "SELECT b.bootstrap_id,b.tenant_id,b.aggregate_id,CAST(b.event_kind AS CHAR) AS event_kind,
        b.initial_commitment,b.initial_source_generation,LEFT(b.artifact_hash,33) AS initial_artifact,
        LEFT(b.approval_digest,33) AS approval_digest,LEFT(b.evidence_reference,256) AS evidence_reference,b.created_at,
        h.publication_revision,h.source_generation,LEFT(h.artifact_hash,33) AS artifact_hash,LEFT(h.commitment_hash,33) AS commitment_hash
        FROM unified_auth_publication_bootstrap b JOIN unified_auth_atomic_scope_head h
        USING(tenant_id,event_kind,aggregate_id) WHERE b.bootstrap_id IN ("
    );
    let mut params = query.separated(",");
    for anchor in anchors {
        params.push_bind(anchor.bootstrap_id().as_bytes().to_vec());
    }
    query.push(")");
    let rows = query
        .build()
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if rows.len() != anchors.len() {
        return Err(Error::Incomplete);
    }
    let mut by_id = std::collections::BTreeMap::new();
    for row in rows {
        let key = id(row.try_get("bootstrap_id").map_err(|_| Error::Unknown)?)?;
        if by_id.insert(key, row).is_some() {
            return Err(Error::Conflict);
        }
    }
    // A writer observation before reading the heads is conservative for
    // their created_at / recorded_at upper bounds. Candidate clocks never qualify.
    let now = match writer_start {
        Some(now) => now,
        None => crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| Error::Unknown)?,
    };
    anchors
        .iter()
        .map(|anchor| {
            let row = by_id
                .remove(&anchor.bootstrap_id())
                .ok_or(Error::Conflict)?;
            let scope = anchor.scope();
            if id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)? != scope.tenant_id
                || id(row.try_get("aggregate_id").map_err(|_| Error::Unknown)?)?
                    != scope.aggregate_id
                || row
                    .try_get::<String, _>("event_kind")
                    .map_err(|_| Error::Unknown)?
                    != kind_text(scope.kind)
            {
                return Err(Error::Conflict);
            }
            validate_bootstrap(&row, anchor)?;
            Ok((boundary(&row, scope)?, now))
        })
        .collect()
}

pub(crate) async fn verify_current_scope(
    tx: &mut Tx<'_>,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationReadBudget,
    head: PublicationBoundary,
    now: i64,
) -> Result<CurrentAtomicScopeProof, Error> {
    let scope = anchor.scope();
    let initial = anchor.boundary();
    if head.scope != scope {
        return Err(Error::Conflict);
    }
    if now < anchor.created_at() || head.publication_revision < initial.publication_revision {
        return Err(Error::Conflict);
    }
    if head.publication_revision == initial.publication_revision {
        if head != initial {
            return Err(Error::Conflict);
        }
        return Ok(CurrentAtomicScopeProof {
            change: None,
            head,
            batch_id: None,
            admission: None,
            revision_count: 1,
            event_count: 0,
            batch_item_count: 0,
            audit_change_bytes: 0,
        });
    }
    if budget.max_revisions == 0 || budget.max_batches == 0 {
        return Err(Error::BudgetExceeded);
    }

    let row = sqlx::query(
        "SELECT batch_id,source_generation,LEFT(artifact_hash,33) AS artifact_hash, \
         LEFT(commitment_hash,33) AS commitment_hash,LEFT(commitment_signature,65) AS commitment_signature, \
         event_count,recorded_at FROM unified_auth_atomic_scope_commit \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=? AND publication_revision=?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind(head.publication_revision.get())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?
    .ok_or(Error::Incomplete)?;
    let batch_id = id(row.try_get("batch_id").map_err(|_| Error::Unknown)?)?;
    let row_generation = generation(
        row.try_get("source_generation")
            .map_err(|_| Error::Unknown)?,
    )?;
    let row_artifact = bytes(row.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?;
    let row_commitment = bytes(row.try_get("commitment_hash").map_err(|_| Error::Unknown)?)?;
    let row_signature: [u8; 64] = bytes(
        row.try_get("commitment_signature")
            .map_err(|_| Error::Unknown)?,
    )?;
    let event_count: u16 = row.try_get("event_count").map_err(|_| Error::Unknown)?;
    let recorded_at: i64 = row.try_get("recorded_at").map_err(|_| Error::Unknown)?;
    if row_generation != head.source_generation
        || row_artifact != head.artifact_hash
        || row_commitment != head.commitment_hash
        || event_count == 0
        || recorded_at < anchor.created_at()
        || recorded_at > now
    {
        return Err(Error::Conflict);
    }

    let batch = capture_batch_ledger_in_tx_with_budget(tx, batch_id, budget.max_audit_change_bytes)
        .await
        .map_err(ledger_error)?;
    let (plan, signatures) = crate::unified_atomic_commit::reconstruct_scope_batch(tx, &batch)
        .await
        .map_err(|_| Error::Incomplete)?;
    if batch.header.committed_at != recorded_at
        || batch.items.len() > budget.max_batch_items
        || batch.items.len() > budget.max_events
        || batch.audit_change_bytes() > budget.max_audit_change_bytes
    {
        return Err(Error::BudgetExceeded);
    }
    let committed = plan
        .scopes()
        .iter()
        .find(|candidate| candidate.change().scope == scope)
        .ok_or(Error::Incomplete)?;
    let change = committed.change();
    let scope_signature = signatures
        .iter()
        .find(|signature| signature.digest == *committed.digest())
        .ok_or(Error::Incomplete)?;
    if change.after_generation != head.source_generation
        || change.after_hash != head.artifact_hash
        || committed.digest() != &head.commitment_hash
        || committed.events().len() != usize::from(event_count)
        || scope_signature.signature != row_signature
    {
        return Err(Error::Conflict);
    }
    let signed = crate::unified_governance_admission::read_admission_in_tx(tx, &batch.header)
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Incomplete)?;
    let batch_item_count = batch.items.len();
    let audit_change_bytes = batch.audit_change_bytes();

    Ok(CurrentAtomicScopeProof {
        change: Some(change.clone()),
        head,
        batch_id: Some(batch_id),
        admission: Some(PublicationAdmission {
            header: batch.header,
            signed: Some(signed),
            signatures,
        }),
        revision_count: 1,
        event_count: usize::from(event_count),
        batch_item_count,
        audit_change_bytes,
    })
}

/// Verify only the signed suffix after a previously checked, immutable scope
/// boundary. The caller must obtain that boundary from its trusted local
/// checkpoint and still verify current source rows in this transaction.
pub(super) async fn read_suffix_in_tx(
    tx: &mut Tx<'_>,
    anchor: &PublicationBootstrapAnchor,
    checkpoint: &PublicationBoundary,
    checkpoint_time: i64,
    budget: PublicationReadBudget,
) -> Result<DurablePublicationChain, Error> {
    let scope = anchor.scope();
    if checkpoint.scope != scope
        || checkpoint.publication_revision < anchor.boundary().publication_revision
        || checkpoint_time < anchor.created_at()
    {
        return Err(Error::Conflict);
    }
    if checkpoint.publication_revision == anchor.boundary().publication_revision
        && checkpoint != &anchor.boundary()
    {
        return Err(Error::Conflict);
    }
    let head_row = sqlx::query(
        "SELECT publication_revision, source_generation, LEFT(artifact_hash,33) AS artifact_hash, \
         LEFT(commitment_hash,33) AS commitment_hash FROM unified_auth_atomic_scope_head \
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
    if head.publication_revision < checkpoint.publication_revision {
        return Err(Error::Conflict);
    }
    check_bootstrap(tx, anchor).await?;
    let now = crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if now < anchor.created_at() {
        return Err(Error::Unknown);
    }
    let expected = head
        .publication_revision
        .get()
        .checked_sub(checkpoint.publication_revision.get())
        .ok_or(Error::Conflict)? as usize;
    if expected.checked_add(1).ok_or(Error::BudgetExceeded)? > budget.max_revisions
        || expected > budget.max_batches
    {
        return Err(Error::BudgetExceeded);
    }
    let ids: Vec<(Vec<u8>, u64)> = sqlx::query_as(
        "SELECT batch_id,publication_revision FROM unified_auth_atomic_scope_commit \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=? AND publication_revision>? \
         ORDER BY publication_revision LIMIT ?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind(checkpoint.publication_revision.get())
    .bind((expected + 1) as u64)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    if ids.len() != expected {
        return Err(Error::Incomplete);
    }

    let mut prior = checkpoint.clone();
    let mut prior_time = checkpoint_time;
    let mut admissions = Vec::with_capacity(expected);
    let (mut event_count, mut batch_item_count, mut audit_change_bytes) = (0usize, 0usize, 0usize);
    for (raw, stored) in ids {
        let batch_id = id(raw)?;
        let batch = capture_batch_ledger_in_tx_with_budget(
            tx,
            batch_id,
            budget.max_audit_change_bytes - audit_change_bytes,
        )
        .await
        .map_err(ledger_error)?;
        let (plan, signatures) = crate::unified_atomic_commit::reconstruct_scope_batch(tx, &batch)
            .await
            .map_err(|_| Error::Incomplete)?;
        let current = plan
            .scopes()
            .iter()
            .find(|item| item.change().scope == scope)
            .ok_or(Error::Incomplete)?;
        let change = current.change();
        let revision = prior
            .publication_revision
            .checked_add(1)
            .ok_or(Error::Conflict)?;
        if stored != revision.get()
            || change.before_generation != prior.source_generation
            || change.before_hash != prior.artifact_hash
            || change.before_commitment != prior.commitment_hash
            || batch.header.committed_at < prior_time
            || batch.header.committed_at > now
        {
            return Err(Error::Conflict);
        }
        prior_time = batch.header.committed_at;
        prior = PublicationBoundary {
            scope,
            publication_revision: revision,
            source_generation: change.after_generation,
            artifact_hash: change.after_hash,
            commitment_hash: *current.digest(),
        };
        event_count = event_count
            .checked_add(current.events().len())
            .ok_or(Error::BudgetExceeded)?;
        batch_item_count = batch_item_count
            .checked_add(batch.items.len())
            .ok_or(Error::BudgetExceeded)?;
        audit_change_bytes = audit_change_bytes
            .checked_add(batch.audit_change_bytes())
            .ok_or(Error::BudgetExceeded)?;
        if event_count > budget.max_events
            || batch_item_count > budget.max_batch_items
            || audit_change_bytes > budget.max_audit_change_bytes
        {
            return Err(Error::BudgetExceeded);
        }
        let signed = crate::unified_governance_admission::read_admission_in_tx(tx, &batch.header)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Incomplete)?;
        admissions.push(PublicationAdmission {
            header: batch.header,
            signed: Some(signed),
            signatures,
        });
    }
    if prior != head {
        return Err(Error::Conflict);
    }
    Ok(DurablePublicationChain {
        head,
        revision_count: admissions.len() + 1,
        event_count,
        batch_count: admissions.len(),
        batch_item_count,
        audit_change_bytes,
        admissions,
    })
}
