//! Transactional storage. Lock order is publication head → claim → lease.

use std::num::NonZeroU64;

use astral_common::middleware::constant_time_eq;
use astral_types::unified_authorization::{
    AuthorizationId, PublicationScope, PublicationScopeKind,
};
use sqlx::{mysql::MySqlRow, Connection, MySql, MySqlPool, Row, Transaction};

use super::{
    kind_text, PublicationLeaseError as Error, PublicationLeaseGrant, PublicationLeaseRequest,
};

type Tx<'a> = Transaction<'a, MySql>;

struct History {
    scope: PublicationScope,
    authority_id: AuthorizationId,
    authority_database: Vec<u8>,
    owner: Vec<u8>,
    generation: NonZeroU64,
    seconds: u16,
    claimed_at: i64,
    until: i64,
    released_at: Option<i64>,
}

struct Holder {
    owner: Vec<u8>,
    token: AuthorizationId,
    until: i64,
}

struct State {
    generation: NonZeroU64,
    holder: Option<Holder>,
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, Error> {
    let bytes: [u8; 16] = bytes.try_into().map_err(|_| Error::Unknown)?;
    if bytes == [0; 16] {
        return Err(Error::Unknown);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

fn generation(value: u64) -> Result<NonZeroU64, Error> {
    if value == u64::MAX {
        return Err(Error::Unknown);
    }
    NonZeroU64::new(value).ok_or(Error::Unknown)
}

fn next_generation(value: NonZeroU64) -> Result<NonZeroU64, Error> {
    value
        .get()
        .checked_add(1)
        .filter(|next| *next < u64::MAX)
        .and_then(NonZeroU64::new)
        .ok_or(Error::Exhausted)
}

fn kind(value: &[u8]) -> Result<PublicationScopeKind, Error> {
    match value {
        b"CARD_BINDING_CHANGED" => Ok(PublicationScopeKind::CardBindings),
        b"RULE_SET_VERSION_CHANGED" => Ok(PublicationScopeKind::SharedRuleSet),
        _ => Err(Error::Unknown),
    }
}

fn history(row: MySqlRow) -> Result<History, Error> {
    let scope = PublicationScope {
        tenant_id: id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)?,
        aggregate_id: id(row.try_get("aggregate_id").map_err(|_| Error::Unknown)?)?,
        kind: kind(
            &row.try_get::<Vec<u8>, _>("event_kind")
                .map_err(|_| Error::Unknown)?,
        )?,
    };
    let owner: Vec<u8> = row.try_get("lease_owner").map_err(|_| Error::Unknown)?;
    let authority_database: Vec<u8> = row
        .try_get("authority_database")
        .map_err(|_| Error::Unknown)?;
    let seconds: u16 = row.try_get("lease_seconds").map_err(|_| Error::Unknown)?;
    let claimed_at: i64 = row.try_get("claimed_at").map_err(|_| Error::Unknown)?;
    let until: i64 = row.try_get("lease_until").map_err(|_| Error::Unknown)?;
    let released_at: Option<i64> = row.try_get("released_at").map_err(|_| Error::Unknown)?;
    if authority_database.is_empty()
        || authority_database.len() > 256
        || owner.is_empty()
        || owner.len() > 255
        || !(1..=60).contains(&seconds)
        || claimed_at <= 0
        || claimed_at.checked_add(i64::from(seconds)) != Some(until)
        || released_at.is_some_and(|released| released < claimed_at)
    {
        return Err(Error::Unknown);
    }
    Ok(History {
        scope,
        authority_id: id(row.try_get("authority_id").map_err(|_| Error::Unknown)?)?,
        authority_database,
        owner,
        generation: generation(
            row.try_get("lease_generation")
                .map_err(|_| Error::Unknown)?,
        )?,
        seconds,
        claimed_at,
        until,
        released_at,
    })
}

fn state(row: MySqlRow) -> Result<State, Error> {
    let generation = generation(
        row.try_get("lease_generation")
            .map_err(|_| Error::Unknown)?,
    )?;
    let owner: Option<Vec<u8>> = row.try_get("lease_owner").map_err(|_| Error::Unknown)?;
    let token: Option<Vec<u8>> = row.try_get("lease_token").map_err(|_| Error::Unknown)?;
    let until: Option<i64> = row.try_get("lease_until").map_err(|_| Error::Unknown)?;
    let holder = match (owner, token, until) {
        (None, None, None) => None,
        (Some(owner), Some(token), Some(until))
            if !owner.is_empty() && owner.len() <= 255 && until > 0 =>
        {
            Some(Holder {
                owner,
                token: id(token)?,
                until,
            })
        }
        _ => return Err(Error::Unknown),
    };
    Ok(State { generation, holder })
}

async fn lock_head(tx: &mut Tx<'_>, scope: PublicationScope) -> Result<(), Error> {
    let found = sqlx::query(
        "SELECT publication_revision FROM unified_auth_publication_head \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=? FOR UPDATE",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    found.map(|_| ()).ok_or(Error::MissingHead)
}

/// A server UUID and read-only flags are necessary endpoint checks, not proof
/// of single-primary topology or of a durable failover. Deployment must fence
/// old primaries and independently establish the authoritative writer.
async fn check_authority(tx: &mut Tx<'_>, request: &PublicationLeaseRequest) -> Result<(), Error> {
    crate::unified_authority::verify_authority(
        tx,
        request.authority_id,
        &request.authority_database,
    )
    .await
    .map_err(|_| Error::Unknown)
}

async fn lock_history(tx: &mut Tx<'_>, token: AuthorizationId) -> Result<Option<History>, Error> {
    sqlx::query(
        "SELECT LEFT(authority_id,17) AS authority_id, LEFT(authority_database,257) AS authority_database, \
         LEFT(tenant_id,17) AS tenant_id, LEFT(event_kind,33) AS event_kind, \
         LEFT(aggregate_id,17) AS aggregate_id, LEFT(lease_owner,256) AS lease_owner, \
         lease_generation, lease_seconds, claimed_at, lease_until, released_at \
         FROM unified_auth_publication_lease_claim WHERE lease_token=? FOR UPDATE",
    )
    .bind(token.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?
    .map(history)
    .transpose()
}

async fn lock_history_generation(
    tx: &mut Tx<'_>,
    scope: PublicationScope,
    revision: NonZeroU64,
) -> Result<Option<(AuthorizationId, History)>, Error> {
    let row = sqlx::query(
        "SELECT LEFT(lease_token,17) AS lease_token, LEFT(authority_id,17) AS authority_id, \
         LEFT(authority_database,257) AS authority_database, LEFT(tenant_id,17) AS tenant_id, \
         LEFT(event_kind,33) AS event_kind, LEFT(aggregate_id,17) AS aggregate_id, \
         LEFT(lease_owner,256) AS lease_owner, lease_generation, lease_seconds, claimed_at, \
         lease_until, released_at FROM unified_auth_publication_lease_claim \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=? AND lease_generation=? FOR UPDATE",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .bind(revision.get())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?;
    row.map(|row| {
        let token = id(row.try_get("lease_token").map_err(|_| Error::Unknown)?)?;
        Ok((token, history(row)?))
    })
    .transpose()
}

async fn lock_state(tx: &mut Tx<'_>, scope: PublicationScope) -> Result<Option<State>, Error> {
    sqlx::query(
        "SELECT lease_generation, LEFT(lease_owner,256) AS lease_owner, \
         LEFT(lease_token,17) AS lease_token, lease_until FROM unified_auth_publication_lease \
         WHERE tenant_id=? AND event_kind=? AND aggregate_id=? FOR UPDATE",
    )
    .bind(scope.tenant_id.as_bytes().as_slice())
    .bind(kind_text(scope.kind))
    .bind(scope.aggregate_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unknown)?
    .map(state)
    .transpose()
}

async fn database_time(tx: &mut Tx<'_>) -> Result<i64, Error> {
    crate::unified_authority::database_time(tx)
        .await
        .map_err(|_| Error::Unknown)
}

fn check_history(value: &History, request: &PublicationLeaseRequest) -> Result<(), Error> {
    if value.scope != request.scope
        || value.authority_id != request.authority_id
        || value.authority_database != request.authority_database.as_bytes()
        || value.owner != request.owner
        || value.seconds != request.seconds
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn exact_holder(state: &State, history: &History, request: &PublicationLeaseRequest) -> bool {
    state.generation == history.generation
        && state.holder.as_ref().is_some_and(|holder| {
            holder.owner == request.owner
                && holder.until == history.until
                && constant_time_eq(holder.token.as_bytes(), request.token.as_bytes())
        })
}

fn validate_active_claim(
    current: &State,
    value: &History,
    request: &PublicationLeaseRequest,
    now: i64,
) -> Result<(), Error> {
    if now < value.claimed_at || value.released_at.is_some_and(|released| now < released) {
        return Err(Error::Unknown);
    }
    if current.generation != value.generation {
        return Err(Error::Stale);
    }
    if value.released_at.is_some() {
        return if current.holder.is_none() {
            Err(Error::Stale)
        } else {
            Err(Error::Unknown)
        };
    }
    if !exact_holder(current, value, request) {
        return Err(Error::Unknown);
    }
    if now >= value.until {
        return Err(Error::Stale);
    }
    Ok(())
}

fn grant(request: &PublicationLeaseRequest, history: &History) -> PublicationLeaseGrant {
    PublicationLeaseGrant {
        request: request.clone(),
        generation: history.generation,
        expires_at: history.until,
    }
}

async fn validate_previous_claim(
    tx: &mut Tx<'_>,
    request: &PublicationLeaseRequest,
    state: &State,
    observed_at: i64,
) -> Result<(), Error> {
    let (token, value) = lock_history_generation(tx, request.scope, state.generation)
        .await?
        .ok_or(Error::Unknown)?;
    if observed_at < value.claimed_at
        || value
            .released_at
            .is_some_and(|released| observed_at < released)
        || value.scope != request.scope
        || value.authority_database != request.authority_database.as_bytes()
        || value.generation != state.generation
    {
        return Err(Error::Unknown);
    }
    match &state.holder {
        Some(holder)
            if value.released_at.is_none()
                && value.owner == holder.owner
                && value.until == holder.until
                && constant_time_eq(token.as_bytes(), holder.token.as_bytes()) => {}
        None if value.released_at.is_some() => {}
        _ => return Err(Error::Unknown),
    }
    Ok(())
}

pub(super) async fn claim(
    pool: &MySqlPool,
    request: &PublicationLeaseRequest,
) -> Result<PublicationLeaseGrant, Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    check_authority(&mut tx, request).await?;
    lock_head(&mut tx, request.scope).await?;
    let previous_claim = lock_history(&mut tx, request.token).await?;
    let previous_state = lock_state(&mut tx, request.scope).await?;
    let now = database_time(&mut tx).await?;

    if let Some(value) = previous_claim {
        check_history(&value, request)?;
        let current = previous_state.as_ref().ok_or(Error::Unknown)?;
        validate_active_claim(current, &value, request, now)?;
        check_authority(&mut tx, request).await?;
        let commit_time = database_time(&mut tx).await?;
        if commit_time < now {
            return Err(Error::Unknown);
        }
        if commit_time >= value.until {
            return Err(Error::Stale);
        }
        let result = grant(request, &value);
        tx.commit().await.map_err(|_| Error::Unknown)?;
        return Ok(result);
    }

    let next = match &previous_state {
        None => NonZeroU64::MIN,
        Some(current) => {
            validate_previous_claim(&mut tx, request, current, now).await?;
            if current
                .holder
                .as_ref()
                .is_some_and(|holder| now < holder.until)
            {
                return Err(Error::Busy);
            }
            next_generation(current.generation)?
        }
    };
    let until = now
        .checked_add(i64::from(request.seconds))
        .ok_or(Error::Unknown)?;
    match previous_state {
        None => {
            sqlx::query("INSERT INTO unified_auth_publication_lease \
                (tenant_id,event_kind,aggregate_id,lease_generation,lease_owner,lease_token,lease_until) \
                VALUES (?,?,?,?,?,?,?)")
                .bind(request.scope.tenant_id.as_bytes().as_slice()).bind(kind_text(request.scope.kind))
                .bind(request.scope.aggregate_id.as_bytes().as_slice()).bind(next.get())
                .bind(&request.owner).bind(request.token.as_bytes().as_slice()).bind(until)
                .execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
        }
        Some(current) => {
            let updated = sqlx::query(
                "UPDATE unified_auth_publication_lease SET lease_generation=?, \
                lease_owner=?, lease_token=?, lease_until=? WHERE tenant_id=? AND event_kind=? \
                AND aggregate_id=? AND lease_generation=?",
            )
            .bind(next.get())
            .bind(&request.owner)
            .bind(request.token.as_bytes().as_slice())
            .bind(until)
            .bind(request.scope.tenant_id.as_bytes().as_slice())
            .bind(kind_text(request.scope.kind))
            .bind(request.scope.aggregate_id.as_bytes().as_slice())
            .bind(current.generation.get())
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unknown)?;
            if updated.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
        }
    }
    sqlx::query("INSERT INTO unified_auth_publication_lease_claim \
        (lease_token,authority_id,authority_database,tenant_id,event_kind,aggregate_id,lease_owner,lease_generation,lease_seconds,claimed_at,lease_until) \
        VALUES (?,?,?,?,?,?,?,?,?,?,?)")
        .bind(request.token.as_bytes().as_slice()).bind(request.authority_id.as_bytes().as_slice())
        .bind(request.authority_database.as_bytes())
        .bind(request.scope.tenant_id.as_bytes().as_slice())
        .bind(kind_text(request.scope.kind)).bind(request.scope.aggregate_id.as_bytes().as_slice())
        .bind(&request.owner).bind(next.get()).bind(request.seconds).bind(now).bind(until)
        .execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
    // The deadline can pass while the transaction is waiting on a lock or IO.
    check_authority(&mut tx, request).await?;
    let committed_check_time = database_time(&mut tx).await?;
    if committed_check_time < now {
        return Err(Error::Unknown);
    }
    if committed_check_time >= until {
        return Err(Error::Stale);
    }
    tx.commit().await.map_err(|_| Error::Unknown)?;
    Ok(PublicationLeaseGrant {
        request: request.clone(),
        generation: next,
        expires_at: until,
    })
}

pub(super) async fn reconcile_claim(
    pool: &MySqlPool,
    request: &PublicationLeaseRequest,
) -> Result<PublicationLeaseGrant, Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    check_authority(&mut tx, request).await?;
    lock_head(&mut tx, request.scope).await?;
    let value = lock_history(&mut tx, request.token)
        .await?
        .ok_or(Error::Unknown)?;
    check_history(&value, request)?;
    let current = lock_state(&mut tx, request.scope)
        .await?
        .ok_or(Error::Unknown)?;
    let now = database_time(&mut tx).await?;
    validate_active_claim(&current, &value, request, now)?;
    check_authority(&mut tx, request).await?;
    let commit_time = database_time(&mut tx).await?;
    if commit_time < now {
        return Err(Error::Unknown);
    }
    if commit_time >= value.until {
        return Err(Error::Stale);
    }
    let result = grant(request, &value);
    tx.commit().await.map_err(|_| Error::Unknown)?;
    Ok(result)
}

pub(super) async fn lock_grant(
    tx: &mut Tx<'_>,
    lease: &PublicationLeaseGrant,
) -> Result<(), Error> {
    let request = &lease.request;
    check_authority(tx, request).await?;
    lock_head(tx, request.scope).await?;
    let value = lock_history(tx, request.token)
        .await?
        .ok_or(Error::Unknown)?;
    check_history(&value, request)?;
    if value.generation != lease.generation || value.until != lease.expires_at {
        return Err(Error::Conflict);
    }
    let current = lock_state(tx, request.scope).await?.ok_or(Error::Unknown)?;
    let now = database_time(tx).await?;
    validate_active_claim(&current, &value, request, now)?;
    Ok(())
}

pub(super) async fn release(
    pool: &MySqlPool,
    lease: &PublicationLeaseGrant,
    mutate: bool,
) -> Result<(), Error> {
    let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    let request = &lease.request;
    check_authority(&mut tx, request).await?;
    lock_head(&mut tx, request.scope).await?;
    let value = lock_history(&mut tx, request.token)
        .await?
        .ok_or(Error::Unknown)?;
    check_history(&value, request)?;
    if value.generation != lease.generation || value.until != lease.expires_at {
        return Err(Error::Conflict);
    }
    let current = lock_state(&mut tx, request.scope)
        .await?
        .ok_or(Error::Unknown)?;
    if current.generation != lease.generation {
        return Err(Error::Stale);
    }
    let mut released_at = value.released_at;
    match (&current.holder, value.released_at) {
        (None, Some(_)) => {}
        (Some(_), None) if exact_holder(&current, &value, request) && mutate => {
            let now = database_time(&mut tx).await?;
            if now < value.claimed_at {
                return Err(Error::Unknown);
            }
            let recorded = sqlx::query(
                "UPDATE unified_auth_publication_lease_claim SET released_at=? \
                WHERE lease_token=? AND lease_generation=? AND released_at IS NULL",
            )
            .bind(now)
            .bind(request.token.as_bytes().as_slice())
            .bind(lease.generation.get())
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unknown)?;
            if recorded.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
            let updated = sqlx::query("UPDATE unified_auth_publication_lease SET lease_owner=NULL, \
                lease_token=NULL, lease_until=NULL WHERE tenant_id=? AND event_kind=? AND aggregate_id=? \
                AND lease_generation=? AND lease_token=? AND lease_owner=?")
                .bind(request.scope.tenant_id.as_bytes().as_slice()).bind(kind_text(request.scope.kind))
                .bind(request.scope.aggregate_id.as_bytes().as_slice()).bind(lease.generation.get())
                .bind(request.token.as_bytes().as_slice()).bind(&request.owner)
                .execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
            if updated.rows_affected() != 1 {
                return Err(Error::Unknown);
            }
            released_at = Some(now);
        }
        (Some(_), None) if exact_holder(&current, &value, request) => return Err(Error::Unknown),
        _ => return Err(Error::Unknown),
    }
    check_authority(&mut tx, request).await?;
    if let Some(released) = released_at {
        let now = database_time(&mut tx).await?;
        if now < released {
            return Err(Error::Unknown);
        }
    }
    tx.commit().await.map_err(|_| Error::Unknown)?;
    Ok(())
}
