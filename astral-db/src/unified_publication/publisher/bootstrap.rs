//! Initialization of a publication scope from an independently pinned anchor.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{PublicationBootstrapAnchor, PublicationScope};
use sqlx::{Connection, MySql, MySqlPool, Transaction};

use super::{
    kind_text, lock_source, prepare::database_time, read_error, source_error, CommittedPublication,
    PublicationBootstrapCandidate, PublicationWriteBudget, PublicationWriteError as Error,
};
use crate::{
    unified_candidate::capture_publication_source_in_tx,
    unified_publication::read_committed_publication_chain_in_tx, UnifiedDatabaseAuthority,
};

async fn verify_initial_source(
    tx: &mut Transaction<'_, MySql>,
    scope: PublicationScope,
    now: i64,
    budget: PublicationWriteBudget,
) -> Result<PublicationBootstrapCandidate, Error> {
    let source =
        capture_publication_source_in_tx(tx, scope, now, budget.max_bindings, budget.timeout)
            .await
            .map_err(source_error)?;
    if source.generation != NonZeroU64::MIN {
        return Err(Error::Conflict);
    }
    let existing_event: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM unified_auth_operation WHERE target_tenant_id=? AND event_kind=? \
         AND aggregate_id=? LIMIT 1",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    if existing_event.is_some() {
        return Err(Error::Conflict);
    }
    Ok(PublicationBootstrapCandidate {
        scope,
        generation: source.generation,
        artifact_hash: source.artifact_hash,
    })
}

pub(super) async fn inspect(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    scope: PublicationScope,
    budget: PublicationWriteBudget,
) -> Result<PublicationBootstrapCandidate, Error> {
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
    let candidate = verify_initial_source(&mut tx, scope, now, budget).await?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    Ok(candidate)
}

/// Stage the existing bootstrap protocol in a caller-owned transaction. The
/// caller is responsible for its complete timeout, rollback and reconciliation.
pub(crate) async fn stage(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationWriteBudget,
) -> Result<(), Error> {
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let scope = anchor.scope();
    // Before a head exists no publication worker can claim it. Serialize
    // competing bootstrap attempts on the source owner, then install all
    // three initial rows in one transaction.
    if lock_source(tx, scope).await? != Some(1) {
        return Err(Error::Conflict);
    }
    let existing: Option<u64> = sqlx::query_scalar(
        "SELECT publication_revision FROM unified_auth_publication_head \
             WHERE tenant_id=? AND event_kind=? AND aggregate_id=?",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    if existing.is_some() {
        return Err(Error::Stale);
    }
    let now = database_time(tx).await?;
    if anchor.created_at() > now {
        return Err(Error::Conflict);
    }
    let source = verify_initial_source(tx, scope, now, budget).await?;
    let boundary = anchor.boundary();
    if source.artifact_hash != boundary.artifact_hash {
        return Err(Error::Conflict);
    }
    sqlx::query(
            "INSERT INTO unified_auth_publication_bootstrap \
             (bootstrap_id,tenant_id,event_kind,aggregate_id,initial_source_generation,artifact_hash,\
             approval_digest,evidence_reference,created_at) VALUES (?,?,?,?,1,?,?,?,?)",
        )
        .bind(anchor.bootstrap_id().as_bytes().as_slice())
        .bind(scope.tenant_id.as_bytes().as_slice())
        .bind(kind_text(scope.kind))
        .bind(scope.aggregate_id.as_bytes().as_slice())
        .bind(boundary.artifact_hash.as_slice())
        .bind(anchor.approval_digest().as_slice())
        .bind(anchor.evidence_reference())
        .bind(anchor.created_at())
        .execute(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
    sqlx::query(
        "INSERT INTO unified_auth_publication_record \
             (tenant_id,event_kind,aggregate_id,publication_revision,previous_source_generation,\
             source_generation,event_count,previous_commitment_hash,artifact_hash,events_hash,\
             commitment_hash,bootstrap_id,committed_at) VALUES (?,?,?,1,0,1,0,?,?,?,?,?,?)",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind([0u8; 32].as_slice())
    .bind(boundary.artifact_hash.as_slice())
    .bind([0u8; 32].as_slice())
    .bind(boundary.commitment_hash.as_slice())
    .bind(anchor.bootstrap_id().as_bytes().as_slice())
    .bind(anchor.created_at())
    .execute(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    sqlx::query(
            "INSERT INTO unified_auth_publication_head \
             (tenant_id,event_kind,aggregate_id,publication_revision,source_generation,artifact_hash,commitment_hash) \
             VALUES (?,?,?,1,1,?,?)",
        )
        .bind(scope.tenant_id.as_bytes().as_slice())
        .bind(kind_text(scope.kind))
        .bind(scope.aggregate_id.as_bytes().as_slice())
        .bind(boundary.artifact_hash.as_slice())
        .bind(boundary.commitment_hash.as_slice())
        .execute(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let later = database_time(tx).await?;
    if later < now || later < anchor.created_at() {
        return Err(Error::Unknown);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(())
}

pub(super) async fn commit(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationWriteBudget,
) -> Result<CommittedPublication, Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *connection)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    let staged = stage(&mut tx, authority, anchor, budget).await;
    if let Err(error) = staged {
        return match tx.rollback().await {
            Ok(()) => Err(error),
            Err(_) => Err(Error::Unknown),
        };
    }
    tx.commit().await.map_err(|_| Error::Unknown)?;
    drop(connection);
    reconcile(pool, authority, anchor, budget)
        .await
        .map_err(|_| Error::Unknown)
}

pub(super) async fn reconcile(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    budget: PublicationWriteBudget,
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
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let now = database_time(&mut tx).await?;
    if anchor.created_at() > now {
        return Err(Error::Unknown);
    }
    read_committed_publication_chain_in_tx(&mut tx, anchor, budget.read)
        .await
        .map_err(|error| match error {
            super::PublicationReadError::Missing | super::PublicationReadError::Incomplete => {
                Error::Unknown
            }
            other => read_error(other),
        })?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    Ok(CommittedPublication {
        boundary: anchor.boundary(),
    })
}
