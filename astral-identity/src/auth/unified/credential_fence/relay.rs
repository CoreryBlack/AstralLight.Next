//! Bounded delivery of already committed credential fences. A publisher ACK is
//! broker admission only, and an uncertain send is never replayed automatically.

use astral_db::UnifiedDatabaseAuthority;
use astral_mq::unified_credential_fence::{
    CredentialFencePublishOutcome, CredentialFenceTransport, LapinCredentialFencePublisher,
};
use astral_types::unified_authorization::AuthorizationId;
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use uuid::Uuid;

use super::{source::verify_source, FenceError};
const MAX_ATTEMPTS: u64 = 8;
const LEASE_SECONDS: i64 = 30;
const TICK_BUDGET: Duration = Duration::from_secs(30);
const PUBLISH_BUDGET: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_secs(2);

/// Fail startup on an inaccessible writer or a durable unresolved send. This
/// is not a proof that every registered node has consumed every message.
pub(super) async fn preflight(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
) -> Result<(), FenceError> {
    tokio::time::timeout(TICK_BUDGET, async {
        let mut connection = pool.acquire().await.map_err(|_| FenceError::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| FenceError::Unknown)?;
        authority.verify_in_tx(&mut tx).await.map_err(|_| FenceError::Unknown)?;
        now(&mut tx).await?;
        let blocked: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_credential_fence_outbox WHERE delivery_state IN ('IN_DOUBT','QUARANTINED')")
            .fetch_one(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
        authority.verify_in_tx(&mut tx).await.map_err(|_| FenceError::Unknown)?;
        tx.rollback().await.map_err(|_| FenceError::Unknown)?;
        drop(connection);
        if blocked != 0 { return Err(FenceError::Blocked); }
        match choose(pool, authority, b"startup-preflight", true).await? {
            Work::None => Ok(()),
            // Startup recovery cannot claim or send a pending event.
            Work::Wait | Work::Recovered | Work::Send(_) => Err(FenceError::Unknown),
        }
    }).await.unwrap_or(Err(FenceError::Unknown))
}

struct Attempt {
    id: AuthorizationId,
    token: AuthorizationId,
    generation: u64,
    owner: Vec<u8>,
}
enum Work {
    None,
    Wait,
    Recovered,
    Send(Attempt),
}

async fn now(tx: &mut Transaction<'_, MySql>) -> Result<i64, FenceError> {
    sqlx::query("SET timestamp=DEFAULT")
        .execute(&mut **tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    if now <= 0 {
        return Err(FenceError::Unknown);
    }
    Ok(now)
}
fn id(bytes: Vec<u8>) -> Result<AuthorizationId, FenceError> {
    let bytes: [u8; 16] = bytes.try_into().map_err(|_| FenceError::Conflict)?;
    if bytes == [0; 16] {
        return Err(FenceError::Conflict);
    }
    Ok(AuthorizationId::from_bytes(bytes))
}

async fn choose(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    owner: &[u8],
    startup_expired_sending_only: bool,
) -> Result<Work, FenceError> {
    let mut connection = pool.acquire().await.map_err(|_| FenceError::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| FenceError::Unknown)?;
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    let observed_at = now(&mut tx).await?;
    let blocked: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_credential_fence_outbox WHERE delivery_state IN ('IN_DOUBT','QUARANTINED')")
        .fetch_one(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
    if blocked != 0 {
        return Err(FenceError::Blocked);
    }
    // Discovery is only a hint. Avoid taking a range/gap lock while scanning:
    // multiple publishers must not block each other's later lease transition.
    let candidate: Option<Vec<u8>> = if startup_expired_sending_only {
        sqlx::query_scalar("SELECT message_id FROM unified_auth_credential_fence_outbox WHERE delivery_state='SENDING' AND lease_until<=? ORDER BY lease_until,message_id LIMIT 1")
            .bind(observed_at).fetch_optional(&mut *tx).await.map_err(|_| FenceError::Unknown)?
    } else {
        let expired: Option<Vec<u8>> = sqlx::query_scalar("SELECT message_id FROM unified_auth_credential_fence_outbox WHERE delivery_state IN ('LEASED','SENDING') AND lease_until<=? ORDER BY lease_until,message_id LIMIT 1")
            .bind(observed_at).fetch_optional(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
        match expired {
            Some(candidate) => Some(candidate),
            None => sqlx::query_scalar("SELECT message_id FROM unified_auth_credential_fence_outbox WHERE delivery_state='PENDING' AND available_at<=? ORDER BY available_at,message_id LIMIT 1")
                .bind(observed_at).fetch_optional(&mut *tx).await.map_err(|_| FenceError::Unknown)?,
        }
    };
    let Some(candidate) = candidate else {
        // A future-due or already claimed item still needs bounded
        // recovery. Only an empty durable backlog may park indefinitely.
        let pending = if startup_expired_sending_only {
            false
        } else {
            let found: i64 = sqlx::query_scalar(
                "SELECT CAST(EXISTS(SELECT 1 FROM unified_auth_credential_fence_outbox WHERE delivery_state IN ('PENDING','LEASED','SENDING')) AS SIGNED)")
                .fetch_one(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
            found != 0
        };
        tx.rollback().await.map_err(|_| FenceError::Unknown)?;
        return Ok(if pending { Work::Wait } else { Work::None });
    };
    let row = sqlx::query("SELECT message_id,delivery_state,lease_generation,attempt_count,lease_owner,lease_token,lease_until,available_at FROM unified_auth_credential_fence_outbox WHERE message_id=? FOR UPDATE SKIP LOCKED")
        .bind(candidate).fetch_optional(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
    let Some(row) = row else {
        tx.rollback().await.map_err(|_| FenceError::Unknown)?;
        return if startup_expired_sending_only {
            Err(FenceError::Unknown)
        } else {
            Ok(Work::Wait)
        };
    };
    let at = now(&mut tx).await?;
    if at < observed_at {
        return Err(FenceError::Unknown);
    }
    let message = id(row.try_get("message_id").map_err(|_| FenceError::Unknown)?)?;
    let state: Vec<u8> = row
        .try_get("delivery_state")
        .map_err(|_| FenceError::Unknown)?;
    let generation: u64 = row
        .try_get("lease_generation")
        .map_err(|_| FenceError::Unknown)?;
    let attempts: u32 = row
        .try_get("attempt_count")
        .map_err(|_| FenceError::Unknown)?;
    let old_owner: Option<Vec<u8>> = row
        .try_get("lease_owner")
        .map_err(|_| FenceError::Unknown)?;
    let old_token: Option<Vec<u8>> = row
        .try_get("lease_token")
        .map_err(|_| FenceError::Unknown)?;
    let until: Option<i64> = row
        .try_get("lease_until")
        .map_err(|_| FenceError::Unknown)?;
    let available: i64 = row
        .try_get("available_at")
        .map_err(|_| FenceError::Unknown)?;
    if startup_expired_sending_only && (state != b"SENDING" || until.is_none_or(|value| value > at))
    {
        return Err(FenceError::Unknown);
    }
    if generation != u64::from(attempts)
        || generation > MAX_ATTEMPTS
        || available <= 0
        || until.is_some_and(|value| value <= 0)
        || (generation == 0) != old_token.is_none()
        || (generation == 0 && state != b"PENDING")
        || old_token
            .as_ref()
            .is_some_and(|value| value.len() != 16 || value.as_slice() == [0; 16])
    {
        return Err(FenceError::Conflict);
    }
    let active = matches!(state.as_slice(), b"LEASED" | b"SENDING");
    let terminal = matches!(
        state.as_slice(),
        b"PENDING" | b"DELIVERED" | b"IN_DOUBT" | b"QUARANTINED"
    );
    if (!active && !terminal)
        || (active
            && (generation == 0
                || old_owner
                    .as_ref()
                    .is_none_or(|value| value.is_empty() || value.len() > 255)
                || until.is_none()))
        || (!active && (old_owner.is_some() || until.is_some()))
    {
        return Err(FenceError::Conflict);
    }
    if matches!(state.as_slice(), b"IN_DOUBT" | b"QUARANTINED") {
        return Err(FenceError::Blocked);
    }
    if state == b"DELIVERED"
        || (state == b"PENDING" && available > at)
        || (matches!(state.as_slice(), b"LEASED" | b"SENDING")
            && until.is_some_and(|value| value > at))
    {
        tx.rollback().await.map_err(|_| FenceError::Unknown)?;
        return Ok(Work::Wait);
    }
    verify_source(&mut tx, authority, message, None).await?;
    if state == b"PENDING" {
        if old_owner.is_some()
            || until.is_some()
            || generation >= MAX_ATTEMPTS
            || (generation == 0) != old_token.is_none()
        {
            return Err(FenceError::Conflict);
        }
        let token = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let next = generation + 1;
        let expiry = at.checked_add(LEASE_SECONDS).ok_or(FenceError::Unknown)?;
        let result = sqlx::query("UPDATE unified_auth_credential_fence_outbox SET delivery_state='LEASED',lease_generation=?,attempt_count=?,lease_token=?,lease_owner=?,lease_until=? WHERE message_id=? AND delivery_state='PENDING' AND lease_generation=?")
            .bind(next).bind(next).bind(token.as_bytes().as_slice()).bind(owner).bind(expiry).bind(message.as_bytes().as_slice()).bind(generation)
            .execute(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
        if result.rows_affected() != 1 {
            return Err(FenceError::Unknown);
        }
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| FenceError::Unknown)?;
        tx.commit().await.map_err(|_| FenceError::Unknown)?;
        tracing::debug!(message_id = %message, generation = next, "credential fence lease committed");
        return Ok(Work::Send(Attempt {
            id: message,
            token,
            generation: next,
            owner: owner.to_vec(),
        }));
    }
    if !matches!(state.as_slice(), b"LEASED" | b"SENDING")
        || generation == 0
        || until.is_none_or(|value| value > at)
    {
        return Err(FenceError::Conflict);
    }
    let old_owner = old_owner
        .filter(|v| !v.is_empty() && v.len() <= 255)
        .ok_or(FenceError::Conflict)?;
    let old_token = old_token.ok_or(FenceError::Conflict)?;
    let old_token = id(old_token)?;
    let next_state = if state == b"SENDING" {
        "IN_DOUBT"
    } else if generation == MAX_ATTEMPTS {
        "QUARANTINED"
    } else {
        "PENDING"
    };
    let available = at
        .checked_add(1_i64 << generation.min(6))
        .ok_or(FenceError::Unknown)?;
    let result = sqlx::query("UPDATE unified_auth_credential_fence_outbox SET delivery_state=?,available_at=?,lease_owner=NULL,lease_until=NULL WHERE message_id=? AND delivery_state=? AND lease_generation=? AND lease_token=? AND lease_owner=? AND lease_until<=?")
        .bind(next_state).bind(available).bind(message.as_bytes().as_slice()).bind(state.as_slice()).bind(generation).bind(old_token.as_bytes().as_slice()).bind(old_owner).bind(at)
        .execute(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
    if result.rows_affected() != 1 {
        return Err(FenceError::Unknown);
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    tx.commit().await.map_err(|_| FenceError::Unknown)?;
    tracing::warn!(message_id = %message, generation, outcome = next_state, "credential fence expired lease reconciled");
    if next_state != "PENDING" {
        metrics::counter!("astral_unified_credential_fence_recovery_total", "outcome" => "blocked")
            .increment(1);
        return Err(FenceError::Blocked);
    }
    metrics::counter!("astral_unified_credential_fence_recovery_total", "outcome" => "retry_scheduled").increment(1);
    Ok(Work::Recovered)
}

async fn begin_send(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &Attempt,
) -> Result<Vec<u8>, FenceError> {
    let mut connection = pool.acquire().await.map_err(|_| FenceError::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| FenceError::Unknown)?;
    let (_, wire) = verify_source(&mut tx, authority, attempt.id, None).await?;
    let at = now(&mut tx).await?;
    let expiry = at.checked_add(LEASE_SECONDS).ok_or(FenceError::Unknown)?;
    let result = sqlx::query("UPDATE unified_auth_credential_fence_outbox SET delivery_state='SENDING',lease_until=? WHERE message_id=? AND delivery_state='LEASED' AND lease_generation=? AND lease_token=? AND lease_owner=? AND lease_until>?")
        .bind(expiry).bind(attempt.id.as_bytes().as_slice()).bind(attempt.generation).bind(attempt.token.as_bytes().as_slice()).bind(&attempt.owner).bind(at)
        .execute(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
    if result.rows_affected() != 1 {
        return Err(FenceError::Unknown);
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    tx.commit().await.map_err(|_| FenceError::Unknown)?;
    Ok(wire)
}

async fn settle(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &Attempt,
    wire: &[u8],
    outcome: CredentialFencePublishOutcome,
) -> Result<(), FenceError> {
    let mut connection = pool.acquire().await.map_err(|_| FenceError::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| FenceError::Unknown)?;
    verify_source(&mut tx, authority, attempt.id, Some(wire)).await?;
    let at = now(&mut tx).await?;
    let state = match outcome {
        CredentialFencePublishOutcome::Confirmed => "DELIVERED",
        CredentialFencePublishOutcome::Unknown => "IN_DOUBT",
        CredentialFencePublishOutcome::Unroutable if attempt.generation == MAX_ATTEMPTS => {
            "QUARANTINED"
        }
        CredentialFencePublishOutcome::Unroutable => "PENDING",
    };
    let available = at
        .checked_add(1_i64 << attempt.generation.min(6))
        .ok_or(FenceError::Unknown)?;
    let result = sqlx::query("UPDATE unified_auth_credential_fence_outbox SET delivery_state=?,available_at=?,lease_owner=NULL,lease_until=NULL WHERE message_id=? AND delivery_state='SENDING' AND lease_generation=? AND lease_token=? AND lease_owner=? AND lease_until>?")
        .bind(state).bind(available).bind(attempt.id.as_bytes().as_slice()).bind(attempt.generation).bind(attempt.token.as_bytes().as_slice()).bind(&attempt.owner).bind(at)
        .execute(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
    if result.rows_affected() != 1 {
        return Err(FenceError::Unknown);
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    tx.commit().await.map_err(|_| FenceError::Unknown)?;
    tracing::debug!(message_id = %attempt.id, generation = attempt.generation, outcome = state, "credential fence send outcome recorded");
    if matches!(state, "IN_DOUBT" | "QUARANTINED") {
        return Err(FenceError::Blocked);
    }
    Ok(())
}

pub(super) async fn run(
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    publisher: Arc<LapinCredentialFencePublisher>,
    owner: Vec<u8>,
    work: Arc<tokio::sync::Notify>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), String> {
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        if !publisher.channel_connected() {
            metrics::counter!("astral_unified_credential_fence_disconnect_total", "component" => "publisher").increment(1);
            return Err("credential fence publisher disconnected".into());
        }
        let started = Instant::now();
        let tick = tokio::time::timeout(TICK_BUDGET, async {
            let phase = Instant::now();
            let selected = choose(&pool, &authority, &owner, false).await;
            metrics::histogram!("astral_unified_credential_fence_phase_seconds", "phase" => "claim_or_recover").record(phase.elapsed().as_secs_f64());
            match selected? {
                Work::None => Ok(false),
                Work::Wait => Ok(true),
                Work::Recovered => {
                    work.notify_one();
                    Ok(true)
                }
                Work::Send(attempt) => {
                    let phase = Instant::now();
                    let prepared = begin_send(&pool, &authority, &attempt).await;
                    metrics::histogram!("astral_unified_credential_fence_phase_seconds", "phase" => "begin_send").record(phase.elapsed().as_secs_f64());
                    let wire = prepared?;
                    let phase = Instant::now();
                    let outcome =
                        tokio::time::timeout(PUBLISH_BUDGET, publisher.publish_canonical(&wire))
                            .await
                            .unwrap_or(CredentialFencePublishOutcome::Unknown);
                    metrics::histogram!("astral_unified_credential_fence_phase_seconds", "phase" => "broker_publish").record(phase.elapsed().as_secs_f64());
                    let outcome_label = match outcome {
                        CredentialFencePublishOutcome::Confirmed => "confirmed",
                        CredentialFencePublishOutcome::Unroutable => "unroutable",
                        CredentialFencePublishOutcome::Unknown => "unknown",
                    };
                    metrics::counter!("astral_unified_credential_fence_publish_total", "outcome" => outcome_label).increment(1);
                    let phase = Instant::now();
                    let settled = settle(&pool, &authority, &attempt, &wire, outcome).await;
                    metrics::histogram!("astral_unified_credential_fence_phase_seconds", "phase" => "settle").record(phase.elapsed().as_secs_f64());
                    settled?;
                    work.notify_one();
                    Ok(true)
                }
            }
        })
        .await
        .unwrap_or(Err(FenceError::Unknown));
        metrics::histogram!("astral_unified_credential_fence_relay_tick_seconds")
            .record(started.elapsed().as_secs_f64());
        let label = if tick.is_ok() { "ok" } else { "stopped" };
        metrics::counter!("astral_unified_credential_fence_relay_tick_total", "outcome" => label)
            .increment(1);
        let outstanding =
            tick.map_err(|error| format!("credential fence relay stopped: {error}"))?;
        loop {
            tokio::select! {
                changed = stop.changed() => if changed.is_err() || *stop.borrow() { return Ok(()); },
                _ = work.notified() => break,
                _ = tokio::time::sleep(POLL) => {
                    if outstanding || !publisher.channel_connected() { break; }
                }
            }
        }
    }
}
