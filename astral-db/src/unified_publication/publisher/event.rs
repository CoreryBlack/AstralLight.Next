//! Reconcile a source event after the original worker's in-memory plan is lost.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{
    GovernanceEvent, PublicationBootstrapAnchor, PublicationBoundary,
};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::{
    kind_text, prepare::database_time, read_error, CommittedPublication, PublicationWriteBudget,
    PublicationWriteError as Error,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_publication::read_committed_publication_chain_in_tx, UnifiedDatabaseAuthority,
};

fn digest(value: Vec<u8>) -> Result<[u8; 32], Error> {
    value.try_into().map_err(|_| Error::Conflict)
}

fn version(value: u64) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(value)
        .filter(|value| value.get() != u64::MAX)
        .ok_or(Error::Conflict)
}

pub(super) async fn reconcile(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    event: &GovernanceEvent,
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
    let receipt = reconcile_in_tx(&mut tx, authority, anchor, event, budget, None).await?;
    tx.rollback().await.map_err(|_| Error::Unknown)?;
    Ok(receipt)
}

/// Structural reconciliation can be used internally without a verifier;
/// production callers that report admitted publication must supply one.
pub(super) async fn reconcile_in_tx(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    anchor: &PublicationBootstrapAnchor,
    event: &GovernanceEvent,
    budget: PublicationWriteBudget,
    verifier: Option<&UnifiedGovernanceAdmissionVerifier>,
) -> Result<CommittedPublication, Error> {
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let now = database_time(tx).await?;
    let row = sqlx::query(
        "SELECT LEFT(e.operation_id,17) AS operation_id,LEFT(e.tenant_id,17) AS tenant_id,\
         LEFT(e.event_kind,33) AS event_kind,LEFT(e.aggregate_id,17) AS aggregate_id,\
         e.previous_generation,e.next_generation,LEFT(e.change_digest,33) AS change_digest,\
         r.publication_revision,r.source_generation,LEFT(r.artifact_hash,33) AS artifact_hash,\
         LEFT(r.commitment_hash,33) AS commitment_hash,r.committed_at \
         FROM unified_auth_publication_event e JOIN unified_auth_publication_record r \
         ON r.tenant_id=e.tenant_id AND r.event_kind=e.event_kind AND r.aggregate_id=e.aggregate_id \
         AND r.publication_revision=e.publication_revision WHERE e.message_id=?",
    )
    .bind(event.message_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?
    .ok_or(Error::Unknown)?;
    let operation: Vec<u8> = row.try_get("operation_id").map_err(|_| Error::Unknown)?;
    let tenant: Vec<u8> = row.try_get("tenant_id").map_err(|_| Error::Unknown)?;
    let kind: Vec<u8> = row.try_get("event_kind").map_err(|_| Error::Unknown)?;
    let aggregate: Vec<u8> = row.try_get("aggregate_id").map_err(|_| Error::Unknown)?;
    let previous: u64 = row
        .try_get("previous_generation")
        .map_err(|_| Error::Unknown)?;
    let next: u64 = row.try_get("next_generation").map_err(|_| Error::Unknown)?;
    let change = digest(row.try_get("change_digest").map_err(|_| Error::Unknown)?)?;
    let committed_at: i64 = row.try_get("committed_at").map_err(|_| Error::Unknown)?;
    let scope = anchor.scope();
    if operation != event.operation_id.as_bytes()
        || tenant != event.tenant_id.as_bytes()
        || kind != kind_text(scope.kind).as_bytes()
        || aggregate != event.aggregate_id.as_bytes()
        || previous != event.previous_generation.get()
        || next != event.next_generation.get()
        || change != event.change_digest
    {
        return Err(Error::Conflict);
    }
    if committed_at <= 0 || committed_at > now {
        return Err(Error::Unknown);
    }
    let boundary = PublicationBoundary {
        scope,
        publication_revision: version(
            row.try_get("publication_revision")
                .map_err(|_| Error::Unknown)?,
        )?,
        source_generation: version(
            row.try_get("source_generation")
                .map_err(|_| Error::Unknown)?,
        )?,
        artifact_hash: digest(row.try_get("artifact_hash").map_err(|_| Error::Unknown)?)?,
        commitment_hash: digest(row.try_get("commitment_hash").map_err(|_| Error::Unknown)?)?,
    };
    if boundary.source_generation < event.next_generation {
        return Err(Error::Conflict);
    }
    let chain = read_committed_publication_chain_in_tx(tx, anchor, budget.read)
        .await
        .map_err(read_error)?;
    if let Some(verifier) = verifier {
        chain
            .verify_governance_admissions(verifier)
            .map_err(read_error)?;
    }
    if chain.head().publication_revision < boundary.publication_revision {
        return Err(Error::Unknown);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(CommittedPublication { boundary })
}
