//! Build a complete publication plan outside the fenced commit transaction.

use std::collections::BTreeSet;

use astral_types::unified_authorization::{
    plan_publication, AuthorizationId, PublicationBootstrapAnchor,
};
use sqlx::{Connection, MySql, MySqlPool, Transaction};

use super::{
    event_kind, kind_text, ledger_error, read_error, source_error, PreparedPublication,
    PublicationWriteBudget, PublicationWriteError as Error,
};
use crate::{
    unified_candidate::capture_publication_source_in_tx,
    unified_governance_ledger::{capture_batch_ledger_in_tx_with_budget, OutboxState},
    unified_publication::read_committed_publication_chain_in_tx,
    UnifiedDatabaseAuthority,
};

pub(super) async fn database_time(tx: &mut Transaction<'_, MySql>) -> Result<i64, Error> {
    crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)
}

fn batch_id(bytes: Vec<u8>) -> Result<AuthorizationId, Error> {
    let bytes: [u8; 16] = bytes.try_into().map_err(|_| Error::Conflict)?;
    if bytes == [0; 16] {
        return Err(Error::Conflict);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

pub(super) async fn prepare(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationWriteBudget,
    verifier: Option<&crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier>,
) -> Result<PreparedPublication, Error> {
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
    let now = database_time(&mut tx).await?;
    let chain = read_committed_publication_chain_in_tx(&mut tx, anchor, budget.read)
        .await
        .map_err(read_error)?;
    if let Some(verifier) = verifier {
        chain
            .verify_governance_admissions(verifier)
            .map_err(read_error)?;
    }
    let previous = chain.head().clone();
    let scope = previous.scope;
    let previous_time: Option<i64> = sqlx::query_scalar(
        "SELECT committed_at FROM unified_auth_publication_record \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=? AND publication_revision=?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind(previous.publication_revision.get())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Unknown)?;
    let previous_time = previous_time.ok_or(Error::Incomplete)?;
    if previous_time <= 0 || previous_time > now {
        return Err(Error::Unknown);
    }
    let source =
        capture_publication_source_in_tx(&mut tx, scope, now, budget.max_bindings, budget.timeout)
            .await
            .map_err(source_error)?;
    if source.generation < previous.source_generation {
        return Err(Error::Conflict);
    }
    if source.generation == previous.source_generation {
        return if source.artifact_hash == previous.artifact_hash {
            Err(Error::NoChanges)
        } else {
            Err(Error::Conflict)
        };
    }
    if chain.revision_count() >= budget.read.max_revisions {
        return Err(Error::BudgetExceeded);
    }
    let remaining_events = budget.read.max_events.saturating_sub(chain.event_count());
    let event_count = usize::try_from(source.generation.get() - previous.source_generation.get())
        .map_err(|_| Error::BudgetExceeded)?;
    if event_count > remaining_events {
        return Err(Error::BudgetExceeded);
    }
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT LEFT(batch_id,17) FROM unified_auth_operation \
         WHERE target_tenant_id=? AND event_kind=? AND aggregate_id=? \
         AND next_generation>? AND next_generation<=? \
         ORDER BY next_generation LIMIT ?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind(previous.source_generation.get())
    .bind(source.generation.get())
    .bind((event_count + 1) as u64)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| Error::Unknown)?;
    if rows.len() != event_count {
        return Err(Error::Incomplete);
    }
    let batches: BTreeSet<_> = rows.into_iter().map(batch_id).collect::<Result<_, _>>()?;
    let batch_ids = batches.iter().copied().collect();
    let remaining_batches = budget.read.max_batches.saturating_sub(chain.batch_count());
    if batches.len() > remaining_batches {
        return Err(Error::BudgetExceeded);
    }
    let mut remaining_items = budget
        .read
        .max_batch_items
        .saturating_sub(chain.batch_item_count());
    let mut remaining_bytes = budget
        .read
        .max_audit_change_bytes
        .saturating_sub(chain.audit_change_bytes());
    let mut latest_source_at = previous_time;
    let mut events = Vec::with_capacity(event_count);
    for batch_id in batches {
        let batch = capture_batch_ledger_in_tx_with_budget(&mut tx, batch_id, remaining_bytes)
            .await
            .map_err(ledger_error)?;
        if let Some(verifier) = verifier {
            let signed =
                crate::unified_governance_admission::read_admission_in_tx(&mut tx, &batch.header)
                    .await
                    .map_err(|_| Error::Unknown)?
                    .ok_or(Error::Incomplete)?;
            verifier
                .verify_ledger_header(&batch.header, &signed)
                .map_err(|_| Error::Conflict)?;
        }
        if batch.header.committed_at > now {
            return Err(Error::Conflict);
        }
        latest_source_at = latest_source_at.max(batch.header.committed_at);
        remaining_items = remaining_items
            .checked_sub(batch.items.len())
            .ok_or(Error::BudgetExceeded)?;
        remaining_bytes = remaining_bytes
            .checked_sub(batch.audit_change_bytes())
            .ok_or(Error::BudgetExceeded)?;
        for item in batch.items {
            let event = item.event;
            if event.tenant_id == scope.tenant_id
                && event.kind == event_kind(scope.kind)
                && event.aggregate_id == scope.aggregate_id
                && event.previous_generation >= previous.source_generation
                && event.next_generation <= source.generation
            {
                if item.outbox_state == Some(OutboxState::Quarantined) {
                    return Err(Error::Incomplete);
                }
                events.push(event);
            }
        }
    }
    events.sort_unstable_by_key(|event| event.previous_generation);
    let plan = plan_publication(&previous, source.generation, source.artifact_hash, &events)
        .map_err(|_| Error::Conflict)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    Ok(PreparedPublication {
        authority: authority.clone(),
        anchor: anchor.clone(),
        plan,
        events,
        observed_at: now,
        latest_source_at,
        budget,
        authorized_key: verifier.map(|verifier| verifier.pinned_key()),
        batch_ids,
    })
}
