//! Bounded discovery of scopes whose committed source is ahead of publication.

use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, PublicationScope, PublicationScopeKind,
};
use sqlx::{Connection, MySqlPool, Row};

use crate::UnifiedDatabaseAuthority;

const MAX_PAGE: usize = 64;

#[derive(Clone)]
pub struct PendingPublicationCursor {
    tenant: AuthorizationId,
    kind: String,
    aggregate: AuthorizationId,
}

pub struct PendingPublicationPage {
    pub scopes: Vec<PublicationScope>,
    pub next: Option<PendingPublicationCursor>,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PendingPublicationError {
    #[error("invalid publication scan budget")]
    Invalid,
    #[error("publication scan contains malformed source state")]
    Conflict,
    #[error("publication scan or database authority is unavailable")]
    Unknown,
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, PendingPublicationError> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| PendingPublicationError::Conflict)?;
    if bytes == [0; 16] {
        return Err(PendingPublicationError::Conflict);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

/// Read only the next bounded page from the configured writer. A returned
/// scope is a work hint; workers must still verify source, admission and lease.
pub async fn scan_pending_publications(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    cursor: Option<&PendingPublicationCursor>,
    limit: NonZeroUsize,
    timeout: Duration,
) -> Result<PendingPublicationPage, PendingPublicationError> {
    if limit.get() > MAX_PAGE || timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(PendingPublicationError::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| PendingPublicationError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection).await.map_err(|_| PendingPublicationError::Unknown)?;
        let mut tx = connection.begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await.map_err(|_| PendingPublicationError::Unknown)?;
        authority.verify_in_tx(&mut tx).await.map_err(|_| PendingPublicationError::Unknown)?;
        let zero = [0u8; 16];
        let tenant = cursor.map(|value| value.tenant.as_bytes().as_slice()).unwrap_or(zero.as_slice());
        let kind = cursor.map(|value| value.kind.as_str()).unwrap_or("");
        let aggregate = cursor.map(|value| value.aggregate.as_bytes().as_slice()).unwrap_or(zero.as_slice());
        let rows = sqlx::query("SELECT h.tenant_id,h.event_kind,h.aggregate_id FROM unified_auth_publication_head h WHERE (h.tenant_id,h.event_kind,h.aggregate_id)>(?,?,?) AND EXISTS (SELECT 1 FROM unified_auth_operation o WHERE o.target_tenant_id=h.tenant_id AND o.event_kind=h.event_kind AND o.aggregate_id=h.aggregate_id AND o.next_generation>h.source_generation) ORDER BY h.tenant_id,h.event_kind,h.aggregate_id LIMIT ?")
            .bind(tenant).bind(kind).bind(aggregate).bind(limit.get() as u64)
            .fetch_all(&mut *tx).await.map_err(|_| PendingPublicationError::Unknown)?;
        let mut scopes = Vec::with_capacity(rows.len());
        let mut last = None;
        for row in rows {
            let tenant = id(row.try_get("tenant_id").map_err(|_| PendingPublicationError::Unknown)?)?;
            let aggregate = id(row.try_get("aggregate_id").map_err(|_| PendingPublicationError::Unknown)?)?;
            let raw: Vec<u8> = row.try_get("event_kind").map_err(|_| PendingPublicationError::Unknown)?;
            let (kind, text) = match raw.as_slice() {
                b"CARD_BINDING_CHANGED" => (PublicationScopeKind::CardBindings, "CARD_BINDING_CHANGED"),
                b"RULE_SET_VERSION_CHANGED" => (PublicationScopeKind::SharedRuleSet, "RULE_SET_VERSION_CHANGED"),
                _ => return Err(PendingPublicationError::Conflict),
            };
            scopes.push(PublicationScope { tenant_id: tenant, aggregate_id: aggregate, kind });
            last = Some(PendingPublicationCursor { tenant, kind: text.into(), aggregate });
        }
        authority.verify_in_tx(&mut tx).await.map_err(|_| PendingPublicationError::Unknown)?;
        tx.rollback().await.map_err(|_| PendingPublicationError::Unknown)?;
        let next = if scopes.len() == limit.get() { last } else { None };
        Ok(PendingPublicationPage { scopes, next })
    }).await.unwrap_or(Err(PendingPublicationError::Unknown));
    metrics::histogram!("astral_unified_publication_pending_scan_seconds")
        .record(started.elapsed().as_secs_f64());
    let outcome = match &result {
        Ok(_) => "ok",
        Err(PendingPublicationError::Invalid) => "invalid",
        Err(PendingPublicationError::Conflict) => "conflict",
        Err(PendingPublicationError::Unknown) => "unknown",
    };
    metrics::counter!("astral_unified_publication_pending_scan_total", "outcome" => outcome)
        .increment(1);
    result
}
