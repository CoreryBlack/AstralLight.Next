//! Fenced publication commit and independent durable reconciliation.

use std::collections::BTreeSet;

use sqlx::{Connection, MySql, MySqlPool, QueryBuilder, Row};

use super::{
    kind_text, lease_error, lock_source, prepare::database_time, read_error, source_error,
    CommittedPublication, PreparedPublication, PublicationWriteError as Error,
};
use crate::{
    unified_candidate::capture_publication_source_in_tx,
    unified_publication::read_committed_publication_chain_in_tx,
    unified_publication_lease::{lock_publication_lease, PublicationLeaseGrant},
};

mod admission;

fn digest(bytes: Vec<u8>) -> Result<[u8; 32], Error> {
    bytes.try_into().map_err(|_| Error::Conflict)
}

pub(super) async fn commit(
    pool: &MySqlPool,
    lease: &PublicationLeaseGrant,
    prepared: &PreparedPublication,
    timeout: std::time::Duration,
) -> Result<CommittedPublication, Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *connection)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    let staged = async {
        prepared.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        // Lock order: publication head, lease claim, lease state, source owner.
        let mut guard = lock_publication_lease(&mut tx, lease, timeout)
            .await
            .map_err(lease_error)?;
        let previous = &prepared.plan.previous;
        let scope = previous.scope;
        let head = sqlx::query(
            "SELECT publication_revision,source_generation,LEFT(artifact_hash,33) AS artifact_hash, \
             LEFT(commitment_hash,33) AS commitment_hash FROM unified_auth_publication_head \
             WHERE tenant_id=? AND event_kind=? AND aggregate_id=? FOR UPDATE",
        )
        .bind(scope.tenant_id.as_bytes().as_slice())
        .bind(kind_text(scope.kind))
        .bind(scope.aggregate_id.as_bytes().as_slice())
        .fetch_optional(&mut **guard.transaction())
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Incomplete)?;
        let revision: u64 = head.try_get("publication_revision").map_err(|_| Error::Unknown)?;
        let generation: u64 = head.try_get("source_generation").map_err(|_| Error::Unknown)?;
        let artifact = digest(head.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?;
        let commitment = digest(head.try_get("commitment_hash").map_err(|_| Error::Unknown)?)?;
        if revision != previous.publication_revision.get()
            || generation != previous.source_generation.get()
            || artifact != previous.artifact_hash
            || commitment != previous.commitment_hash
        {
            return Err(Error::Stale);
        }
        let source_generation = lock_source(guard.transaction(), scope).await?;
        if source_generation != Some(prepared.plan.next.source_generation.get()) {
            return Err(Error::Stale);
        }
        let now = database_time(guard.transaction()).await?;
        if now < prepared.observed_at || now < prepared.latest_source_at {
            return Err(Error::Unknown);
        }
        let source = capture_publication_source_in_tx(
            guard.transaction(),
            scope,
            now,
            prepared.budget.max_bindings,
            prepared.budget.timeout,
        )
        .await
        .map_err(source_error)?;
        if source.generation != prepared.plan.next.source_generation
            || source.artifact_hash != prepared.plan.next.artifact_hash
        {
            return Err(Error::Stale);
        }
        // Quarantined source events require intervention, even if they were
        // still pending when the plan was prepared. Keep these row locks until
        // commit so a concurrent quarantine cannot race the publication.
        let mut pending: BTreeSet<_> = prepared.events.iter().map(|event| event.message_id).collect();
        if pending.len() != prepared.events.len() {
            return Err(Error::Conflict);
        }
        let mut outbox = QueryBuilder::<MySql>::new(
            "SELECT LEFT(message_id,17) AS message_id,LEFT(delivery_state,17) AS delivery_state \
             FROM unified_auth_mutation_outbox WHERE message_id IN (",
        );
        {
            let mut separated = outbox.separated(",");
            for event in &prepared.events {
                separated.push_bind(event.message_id.as_bytes().as_slice());
            }
        }
        outbox.push(") ORDER BY message_id FOR SHARE");
        let rows = outbox.build().fetch_all(&mut **guard.transaction()).await.map_err(|_| Error::Unknown)?;
        for row in rows {
            let id: Vec<u8> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
            let id: [u8; 16] = id.try_into().map_err(|_| Error::Conflict)?;
            let state: Vec<u8> = row.try_get("delivery_state").map_err(|_| Error::Unknown)?;
            if !pending.remove(&astral_types::unified_authorization::AuthorizationId::from_bytes(id)) {
                return Err(Error::Conflict);
            }
            match state.as_slice() {
                b"PENDING" | b"LEASED" | b"DELIVERED" => {}
                b"QUARANTINED" => return Err(Error::Stale),
                _ => return Err(Error::Conflict),
            }
        }
        if !pending.is_empty() {
            return Err(Error::Stale);
        }
        admission::verify_locked(guard.transaction(), prepared).await?;
        guard.recheck().await.map_err(lease_error)?;
        let committed_at = database_time(guard.transaction()).await?;
        if committed_at < now || committed_at < prepared.latest_source_at {
            return Err(Error::Unknown);
        }
        let plan = &prepared.plan;
        sqlx::query(
            "INSERT INTO unified_auth_publication_record \
             (tenant_id,event_kind,aggregate_id,publication_revision,previous_source_generation,\
             source_generation,event_count,previous_commitment_hash,artifact_hash,events_hash,\
             commitment_hash,last_operation_id,last_message_id,committed_at) \
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(scope.tenant_id.as_bytes().as_slice())
        .bind(kind_text(scope.kind))
        .bind(scope.aggregate_id.as_bytes().as_slice())
        .bind(plan.next.publication_revision.get())
        .bind(previous.source_generation.get())
        .bind(plan.next.source_generation.get())
        .bind(plan.event_count as u16)
        .bind(previous.commitment_hash.as_slice())
        .bind(plan.next.artifact_hash.as_slice())
        .bind(plan.events_hash.as_slice())
        .bind(plan.next.commitment_hash.as_slice())
        .bind(plan.last_operation_id.as_bytes().as_slice())
        .bind(plan.last_message_id.as_bytes().as_slice())
        .bind(committed_at)
        .execute(&mut **guard.transaction())
        .await
        .map_err(|_| Error::Unknown)?;
        let mut query = QueryBuilder::<MySql>::new(
            "INSERT INTO unified_auth_publication_event \
             (tenant_id,event_kind,aggregate_id,publication_revision,event_ordinal,operation_id,\
             message_id,previous_generation,next_generation,change_digest) ",
        );
        query.push_values(prepared.events.iter().enumerate(), |mut row, (ordinal, event)| {
            row.push_bind(event.tenant_id.as_bytes().as_slice())
                .push_bind(kind_text(scope.kind))
                .push_bind(event.aggregate_id.as_bytes().as_slice())
                .push_bind(plan.next.publication_revision.get())
                .push_bind(ordinal as u16)
                .push_bind(event.operation_id.as_bytes().as_slice())
                .push_bind(event.message_id.as_bytes().as_slice())
                .push_bind(event.previous_generation.get())
                .push_bind(event.next_generation.get())
                .push_bind(event.change_digest.as_slice());
        });
        query.build().execute(&mut **guard.transaction()).await.map_err(|_| Error::Unknown)?;
        let changed = sqlx::query(
            "UPDATE unified_auth_publication_head SET publication_revision=?,source_generation=?,\
             artifact_hash=?,commitment_hash=? WHERE tenant_id=? AND event_kind=? AND aggregate_id=? \
             AND publication_revision=? AND source_generation=? AND artifact_hash=? AND commitment_hash=?",
        )
        .bind(plan.next.publication_revision.get())
        .bind(plan.next.source_generation.get())
        .bind(plan.next.artifact_hash.as_slice())
        .bind(plan.next.commitment_hash.as_slice())
        .bind(scope.tenant_id.as_bytes().as_slice())
        .bind(kind_text(scope.kind))
        .bind(scope.aggregate_id.as_bytes().as_slice())
        .bind(previous.publication_revision.get())
        .bind(previous.source_generation.get())
        .bind(previous.artifact_hash.as_slice())
        .bind(previous.commitment_hash.as_slice())
        .execute(&mut **guard.transaction())
        .await
        .map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 {
            return Err(Error::Stale);
        }
        guard.recheck().await.map_err(lease_error)?;
        prepared.authority.verify_in_tx(guard.transaction()).await.map_err(|_| Error::Unknown)?;
        Ok(())
    }
    .await;
    if let Err(error) = staged {
        return match tx.rollback().await {
            Ok(()) => Err(error),
            Err(_) => Err(Error::Unknown),
        };
    }
    tx.commit().await.map_err(|_| Error::Unknown)?;
    drop(connection);
    // The COMMIT may be durable even when the independent verification fails.
    // Do not turn any post-COMMIT failure into a retryable pre-commit error.
    reconcile(pool, prepared).await.map_err(|_| Error::Unknown)
}

pub(super) async fn reconcile(
    pool: &MySqlPool,
    prepared: &PreparedPublication,
) -> Result<CommittedPublication, Error> {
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
    prepared
        .authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let scope = prepared.plan.next.scope;
    let row = sqlx::query(
        "SELECT previous_source_generation,source_generation,event_count,\
         LEFT(previous_commitment_hash,33) AS previous_commitment_hash,\
         LEFT(artifact_hash,33) AS artifact_hash,LEFT(events_hash,33) AS events_hash,\
         LEFT(commitment_hash,33) AS commitment_hash,LEFT(last_operation_id,17) AS last_operation_id,\
         LEFT(last_message_id,17) AS last_message_id,committed_at FROM unified_auth_publication_record \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=? AND publication_revision=?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind(prepared.plan.next.publication_revision.get())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Unknown)?
    .ok_or(Error::Unknown)?;
    let plan = &prepared.plan;
    let previous_generation: u64 = row
        .try_get("previous_source_generation")
        .map_err(|_| Error::Unknown)?;
    let source_generation: u64 = row
        .try_get("source_generation")
        .map_err(|_| Error::Unknown)?;
    let event_count: u16 = row.try_get("event_count").map_err(|_| Error::Unknown)?;
    let previous_commitment = digest(
        row.try_get("previous_commitment_hash")
            .map_err(|_| Error::Unknown)?,
    )?;
    let artifact = digest(row.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?;
    let events_hash = digest(row.try_get("events_hash").map_err(|_| Error::Unknown)?)?;
    let commitment = digest(row.try_get("commitment_hash").map_err(|_| Error::Unknown)?)?;
    let last_operation: Option<Vec<u8>> = row
        .try_get("last_operation_id")
        .map_err(|_| Error::Unknown)?;
    let last_message: Option<Vec<u8>> =
        row.try_get("last_message_id").map_err(|_| Error::Unknown)?;
    let committed_at: i64 = row.try_get("committed_at").map_err(|_| Error::Unknown)?;
    if previous_generation != plan.previous.source_generation.get()
        || source_generation != plan.next.source_generation.get()
        || usize::from(event_count) != plan.event_count
        || previous_commitment != plan.previous.commitment_hash
        || artifact != plan.next.artifact_hash
        || events_hash != plan.events_hash
        || commitment != plan.next.commitment_hash
        || last_operation.as_deref() != Some(plan.last_operation_id.as_bytes().as_slice())
        || last_message.as_deref() != Some(plan.last_message_id.as_bytes().as_slice())
        || committed_at < prepared.latest_source_at
    {
        return Err(Error::Conflict);
    }
    let now = database_time(&mut tx).await?;
    if now < committed_at || now < prepared.observed_at {
        return Err(Error::Unknown);
    }
    let chain =
        read_committed_publication_chain_in_tx(&mut tx, &prepared.anchor, prepared.budget.read)
            .await
            .map_err(read_error)?;
    if let Some(key) = prepared.authorized_key {
        let verifier =
            crate::unified_governance_admission::UnifiedGovernanceAdmissionVerifier::new(
                prepared.authority.clone(),
                key,
            )
            .map_err(|_| Error::Conflict)?;
        chain
            .verify_governance_admissions(&verifier)
            .map_err(read_error)?;
    }
    if chain.head().publication_revision < plan.next.publication_revision {
        return Err(Error::Unknown);
    }
    prepared
        .authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    Ok(CommittedPublication {
        boundary: plan.next.clone(),
    })
}
