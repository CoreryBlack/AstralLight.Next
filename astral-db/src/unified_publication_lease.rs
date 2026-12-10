//! Durable ownership for the unified-model publication worker.
//!
//! A lease is not a publication, an authorization decision or a source proof.
//! Its holder must lock and recheck the lease, generation and source/head inside
//! the publication transaction. UNKNOWN operations are reconciled by the same
//! token; the API never automatically retries an uncertain write.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{
    AuthorizationId, PublicationScope, PublicationScopeKind,
};
use sqlx::{MySql, MySqlPool, Transaction};

mod store;

const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OWNER_BYTES: usize = 255;
const MAX_LEASE_SECONDS: u64 = 60;

/// Stable identity of one claim attempt. Generate a fresh unpredictable token
/// for each attempt and retain the exact request until its outcome is known.
/// `authority_id` and `authority_database` must come from trusted deployment
/// configuration, not the request or a discovered replica. MySQL's server UUID,
/// current database and writable flags are checked, but do not prove a safe
/// failover or a single-writer topology. Neither token nor owner is logged.
#[derive(Clone)]
pub struct PublicationLeaseRequest {
    scope: PublicationScope,
    authority_id: AuthorizationId,
    authority_database: String,
    owner: Vec<u8>,
    token: AuthorizationId,
    seconds: u16,
}

impl PublicationLeaseRequest {
    pub fn new(
        scope: PublicationScope,
        authority_id: AuthorizationId,
        authority_database: String,
        owner: Vec<u8>,
        token: AuthorizationId,
        ttl: Duration,
    ) -> Result<Self, PublicationLeaseError> {
        if scope.tenant_id.as_bytes() == &[0; 16]
            || scope.aggregate_id.as_bytes() == &[0; 16]
            || authority_id.as_bytes() == &[0; 16]
            || !crate::unified_authority::valid_database_name(&authority_database)
            || token.as_bytes() == &[0; 16]
            || owner.is_empty()
            || owner.len() > MAX_OWNER_BYTES
            || ttl.subsec_nanos() != 0
            || !(1..=MAX_LEASE_SECONDS).contains(&ttl.as_secs())
        {
            return Err(PublicationLeaseError::InvalidRequest);
        }
        Ok(Self {
            scope,
            authority_id,
            authority_database,
            owner,
            token,
            seconds: ttl.as_secs() as u16,
        })
    }
}

/// A committed claim observation. A later transaction must recheck its fence;
/// the receipt alone cannot establish current ownership or publish anything.
pub struct PublicationLeaseGrant {
    request: PublicationLeaseRequest,
    generation: NonZeroU64,
    expires_at: i64,
}

impl PublicationLeaseGrant {
    pub fn scope(&self) -> PublicationScope {
        self.request.scope
    }
    pub fn generation(&self) -> NonZeroU64 {
        self.generation
    }
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

/// Holds the caller's transaction while its head and lease rows are locked.
/// This is worker ownership only, never authorization or a publication proof.
pub struct LockedPublicationLease<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    grant: &'a PublicationLeaseGrant,
}

impl<'db> LockedPublicationLease<'_, 'db> {
    /// Execute publication SQL on the same transaction as the lease locks.
    /// Callers must still prove the source, admission, coverage and head CAS.
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    /// Recheck before committing. The entire transaction must itself have a
    /// finite deadline, and errors require rollback and connection disposal.
    pub async fn recheck(&mut self) -> Result<(), PublicationLeaseError> {
        let started = Instant::now();
        let result = store::lock_grant(self.transaction, self.grant).await;
        record_result("recheck", started, &result);
        result
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublicationLeaseError {
    #[error("invalid publication lease request or budget")]
    InvalidRequest,
    #[error("publication scope has no committed head")]
    MissingHead,
    #[error("another publication worker owns the lease")]
    Busy,
    #[error("lease claim identity conflicts with durable facts")]
    Conflict,
    #[error("lease has expired, been released, or been superseded")]
    Stale,
    #[error("lease generation is exhausted")]
    Exhausted,
    #[error("lease outcome is unknown; reconcile the original token")]
    Unknown,
}

fn kind_text(kind: PublicationScopeKind) -> &'static str {
    match kind {
        PublicationScopeKind::CardBindings => "CARD_BINDING_CHANGED",
        PublicationScopeKind::SharedRuleSet => "RULE_SET_VERSION_CHANGED",
    }
}

fn valid_timeout(timeout: Duration) -> Result<(), PublicationLeaseError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        Err(PublicationLeaseError::InvalidRequest)
    } else {
        Ok(())
    }
}

fn record_result(
    operation: &'static str,
    started: Instant,
    result: &Result<(), PublicationLeaseError>,
) {
    metrics::histogram!("astral_unified_publication_lease_seconds", "operation" => operation)
        .record(started.elapsed().as_secs_f64());
    let outcome = match result {
        Ok(()) => "ok",
        Err(PublicationLeaseError::InvalidRequest) => "invalid",
        Err(PublicationLeaseError::MissingHead) => "missing_head",
        Err(PublicationLeaseError::Busy) => "busy",
        Err(PublicationLeaseError::Conflict) => "conflict",
        Err(PublicationLeaseError::Stale) => "stale",
        Err(PublicationLeaseError::Exhausted) => "exhausted",
        Err(PublicationLeaseError::Unknown) => "unknown",
    };
    metrics::counter!("astral_unified_publication_lease_total", "operation" => operation, "outcome" => outcome)
        .increment(1);
}

/// Claim only an existing publication scope. The exact claim record and lease
/// are committed together on the selected authority; on UNKNOWN, call
/// `reconcile_publication_lease` before taking any action with the same token.
pub async fn claim_publication_lease(
    pool: &MySqlPool,
    request: &PublicationLeaseRequest,
    timeout: Duration,
) -> Result<PublicationLeaseGrant, PublicationLeaseError> {
    valid_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::claim(pool, request))
        .await
        .unwrap_or(Err(PublicationLeaseError::Unknown));
    record_result(
        "claim",
        started,
        &result.as_ref().map(|_| ()).map_err(|error| *error),
    );
    result
}

/// Reconcile an uncertain claim. A missing record remains UNKNOWN; a committed
/// but no longer current claim is STALE and never yields an ownership receipt.
pub async fn reconcile_publication_lease(
    pool: &MySqlPool,
    request: &PublicationLeaseRequest,
    timeout: Duration,
) -> Result<PublicationLeaseGrant, PublicationLeaseError> {
    valid_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::reconcile_claim(pool, request))
        .await
        .unwrap_or(Err(PublicationLeaseError::Unknown));
    record_result(
        "reconcile_claim",
        started,
        &result.as_ref().map(|_| ()).map_err(|error| *error),
    );
    result
}

/// Lock and recheck one committed grant on the caller's authoritative DB
/// transaction. On any error or cancellation the caller must roll back and
/// discard its connection. The caller also bounds the whole transaction and
/// rechecks the guard immediately before commit; this function's timeout only
/// bounds acquisition of the guard.
pub async fn lock_publication_lease<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    grant: &'a PublicationLeaseGrant,
    timeout: Duration,
) -> Result<LockedPublicationLease<'a, 'db>, PublicationLeaseError> {
    valid_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::lock_grant(&mut *transaction, grant))
        .await
        .unwrap_or(Err(PublicationLeaseError::Unknown));
    record_result("lock", started, &result);
    result?;
    Ok(LockedPublicationLease { transaction, grant })
}

/// Release only the exact generation/token. A stale worker cannot clear a
/// successor. On UNKNOWN, reconcile the release rather than replaying it.
pub async fn release_publication_lease(
    pool: &MySqlPool,
    grant: &PublicationLeaseGrant,
    timeout: Duration,
) -> Result<(), PublicationLeaseError> {
    valid_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::release(pool, grant, true))
        .await
        .unwrap_or(Err(PublicationLeaseError::Unknown));
    record_result("release", started, &result);
    result
}

/// Establish whether this exact release is durably visible. If the lease still
/// belongs to this token, the outcome remains UNKNOWN; a successor is STALE.
pub async fn reconcile_publication_lease_release(
    pool: &MySqlPool,
    grant: &PublicationLeaseGrant,
    timeout: Duration,
) -> Result<(), PublicationLeaseError> {
    valid_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::release(pool, grant, false))
        .await
        .unwrap_or(Err(PublicationLeaseError::Unknown));
    record_result("reconcile_release", started, &result);
    result
}

#[cfg(test)]
mod tests;
