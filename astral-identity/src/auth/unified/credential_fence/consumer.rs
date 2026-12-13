//! Idempotent node-local denial acceleration with durable inbox receipts.
//! Receipt application never replaces the strict database authority read.

use super::{source::verify_source, FenceError};
use crate::auth::unified::RevokedSessionSet;
use astral_common::middleware::constant_time_eq;
use astral_db::UnifiedDatabaseAuthority;
use astral_mq::{
    config::NodeIdentity,
    unified_credential_fence::{
        CredentialFenceBrokerDelivery, LapinCredentialFenceSubscription, UnifiedCredentialFence,
    },
};
use astral_types::unified_authorization::AuthorizationId;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use uuid::Uuid;

const MAX_ATTEMPTS: u64 = 8;
const LEASE_SECONDS: i64 = 30;
const DELIVERY_BUDGET: Duration = Duration::from_secs(120);
const OBSERVATIONS: usize = 24;
const POLL: Duration = Duration::from_secs(5);

struct Attempt {
    token: AuthorizationId,
    generation: u64,
    owner: Vec<u8>,
}
enum Next {
    Applied,
    Wait,
    Retry,
    Apply(Attempt),
}

async fn now(tx: &mut Transaction<'_, MySql>) -> Result<i64, FenceError> {
    sqlx::query("SET timestamp=DEFAULT")
        .execute(&mut **tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    let value: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    if value <= 0 {
        return Err(FenceError::Unknown);
    }
    Ok(value)
}

async fn claim(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    message: AuthorizationId,
    wire: &[u8],
    owner: &[u8],
) -> Result<Next, FenceError> {
    let mut connection = pool.acquire().await.map_err(|_| FenceError::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| FenceError::Unknown)?;
    verify_source(&mut tx, authority, message, Some(wire)).await?;
    let at = now(&mut tx).await?;
    let digest: [u8; 32] = Sha256::digest(wire).into();
    let row = sqlx::query("SELECT wire_sha256,receipt_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,received_at,applied_at FROM unified_auth_credential_fence_inbox WHERE node_region=? AND node_id=? AND message_id=? FOR UPDATE")
        .bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(message.as_bytes().as_slice())
        .fetch_optional(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
    let token = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
    let expiry = at.checked_add(LEASE_SECONDS).ok_or(FenceError::Unknown)?;
    let Some(row) = row else {
        let inserted = sqlx::query("INSERT INTO unified_auth_credential_fence_inbox (node_region,node_id,message_id,wire_sha256,receipt_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,received_at,applied_at) VALUES (?,?,?,?,'PROCESSING',?,?,1,?,1,?,NULL)")
            .bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(message.as_bytes().as_slice()).bind(digest.as_slice()).bind(owner).bind(token.as_bytes().as_slice()).bind(expiry).bind(at)
            .execute(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
        if inserted.rows_affected() != 1 {
            return Err(FenceError::Unknown);
        }
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| FenceError::Unknown)?;
        tx.commit().await.map_err(|_| FenceError::Unknown)?;
        return Ok(Next::Apply(Attempt {
            token,
            generation: 1,
            owner: owner.to_vec(),
        }));
    };
    let stored: Vec<u8> = row
        .try_get("wire_sha256")
        .map_err(|_| FenceError::Unknown)?;
    let state: Vec<u8> = row
        .try_get("receipt_state")
        .map_err(|_| FenceError::Unknown)?;
    let old_owner: Option<Vec<u8>> = row
        .try_get("lease_owner")
        .map_err(|_| FenceError::Unknown)?;
    let old_token: Option<Vec<u8>> = row
        .try_get("lease_token")
        .map_err(|_| FenceError::Unknown)?;
    let generation: u64 = row
        .try_get("lease_generation")
        .map_err(|_| FenceError::Unknown)?;
    let attempts: u32 = row
        .try_get("attempt_count")
        .map_err(|_| FenceError::Unknown)?;
    let until: Option<i64> = row
        .try_get("lease_until")
        .map_err(|_| FenceError::Unknown)?;
    let received: i64 = row
        .try_get("received_at")
        .map_err(|_| FenceError::Unknown)?;
    let applied: Option<i64> = row.try_get("applied_at").map_err(|_| FenceError::Unknown)?;
    if !constant_time_eq(&stored, &digest)
        || generation != u64::from(attempts)
        || generation > MAX_ATTEMPTS
        || received <= 0
        || at < received
        || until.is_some_and(|value| value <= 0)
        || (generation == 0) != old_token.is_none()
        || (generation == 0 && state != b"PENDING")
        || old_token
            .as_ref()
            .is_some_and(|v| v.len() != 16 || v.as_slice() == [0; 16])
    {
        return Err(FenceError::Conflict);
    }
    match state.as_slice() {
        b"APPLIED"
            if generation > 0
                && old_owner.is_none()
                && until.is_none()
                && applied.is_some_and(|v| v >= received && v <= at) =>
        {
            tx.rollback().await.map_err(|_| FenceError::Unknown)?;
            Ok(Next::Applied)
        }
        b"PENDING"
            if old_owner.is_none()
                && until.is_none()
                && applied.is_none()
                && generation < MAX_ATTEMPTS =>
        {
            let next = generation + 1;
            let updated = sqlx::query("UPDATE unified_auth_credential_fence_inbox SET receipt_state='PROCESSING',lease_owner=?,lease_token=?,lease_generation=?,lease_until=?,attempt_count=? WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PENDING' AND lease_generation=? AND wire_sha256=?")
                .bind(owner).bind(token.as_bytes().as_slice()).bind(next).bind(expiry).bind(next).bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(message.as_bytes().as_slice()).bind(generation).bind(digest.as_slice())
                .execute(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
            if updated.rows_affected() != 1 {
                return Err(FenceError::Unknown);
            }
            authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| FenceError::Unknown)?;
            tx.commit().await.map_err(|_| FenceError::Unknown)?;
            Ok(Next::Apply(Attempt {
                token,
                generation: next,
                owner: owner.to_vec(),
            }))
        }
        b"PROCESSING"
            if generation > 0
                && applied.is_none()
                && old_owner
                    .as_ref()
                    .is_some_and(|v| !v.is_empty() && v.len() <= 255)
                && until.is_some() =>
        {
            let old_owner = old_owner.ok_or(FenceError::Conflict)?;
            let old_token = old_token.ok_or(FenceError::Conflict)?;
            if until.ok_or(FenceError::Conflict)? > at {
                tx.rollback().await.map_err(|_| FenceError::Unknown)?;
                return Ok(Next::Wait);
            }
            let state = if generation >= MAX_ATTEMPTS {
                "QUARANTINED"
            } else {
                "PENDING"
            };
            let updated = sqlx::query("UPDATE unified_auth_credential_fence_inbox SET receipt_state=?,lease_owner=NULL,lease_until=NULL WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PROCESSING' AND lease_generation=? AND lease_token=? AND lease_owner=? AND lease_until<=? AND wire_sha256=?")
                .bind(state).bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(message.as_bytes().as_slice()).bind(generation).bind(old_token).bind(old_owner).bind(at).bind(digest.as_slice())
                .execute(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
            if updated.rows_affected() != 1 {
                return Err(FenceError::Unknown);
            }
            authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| FenceError::Unknown)?;
            tx.commit().await.map_err(|_| FenceError::Unknown)?;
            if state == "QUARANTINED" {
                return Err(FenceError::Blocked);
            }
            Ok(Next::Retry)
        }
        b"QUARANTINED" => Err(FenceError::Blocked),
        _ => Err(FenceError::Conflict),
    }
}

async fn applied(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    message: AuthorizationId,
    wire: &[u8],
    attempt: &Attempt,
) -> Result<(), FenceError> {
    let mut connection = pool.acquire().await.map_err(|_| FenceError::Unknown)?;
    connection.close_on_drop();
    let mut tx = connection.begin().await.map_err(|_| FenceError::Unknown)?;
    verify_source(&mut tx, authority, message, Some(wire)).await?;
    let at = now(&mut tx).await?;
    let digest: [u8; 32] = Sha256::digest(wire).into();
    let updated = sqlx::query("UPDATE unified_auth_credential_fence_inbox SET receipt_state='APPLIED',lease_owner=NULL,lease_until=NULL,applied_at=? WHERE node_region=? AND node_id=? AND message_id=? AND wire_sha256=? AND receipt_state='PROCESSING' AND lease_generation=? AND lease_token=? AND lease_owner=? AND lease_until>? AND received_at<=?")
        .bind(at).bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(message.as_bytes().as_slice()).bind(digest.as_slice()).bind(attempt.generation).bind(attempt.token.as_bytes().as_slice()).bind(&attempt.owner).bind(at).bind(at)
        .execute(&mut *tx).await.map_err(|_| FenceError::Unknown)?;
    if updated.rows_affected() != 1 {
        return Err(FenceError::Unknown);
    }
    authority
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| FenceError::Unknown)?;
    tx.commit().await.map_err(|_| FenceError::Unknown)
}

async fn reconcile(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    event: &UnifiedCredentialFence,
    wire: &[u8],
    invalidator: &RevokedSessionSet,
    owner: &[u8],
) -> Result<(), FenceError> {
    let message = event.operation_id().map_err(|_| FenceError::Conflict)?;
    for _ in 0..OBSERVATIONS {
        let phase = Instant::now();
        let next = claim(pool, authority, node, message, wire, owner).await;
        metrics::histogram!("astral_unified_credential_fence_consumer_phase_seconds", "phase" => "claim_or_recover").record(phase.elapsed().as_secs_f64());
        match next? {
            Next::Applied => return Ok(()),
            Next::Wait => tokio::time::sleep(POLL).await,
            Next::Retry => continue,
            Next::Apply(attempt) => {
                for session in &event.payload().session_ids {
                    invalidator.insert(*session);
                }
                let phase = Instant::now();
                let committed = applied(pool, authority, node, message, wire, &attempt).await;
                metrics::histogram!("astral_unified_credential_fence_consumer_phase_seconds", "phase" => "commit_applied").record(phase.elapsed().as_secs_f64());
                committed?;
                tracing::debug!(message_id = %message, generation = attempt.generation, node_region = node.region(), node_id = node.node(), "credential fence receipt applied");
                return Ok(());
            }
        }
    }
    Err(FenceError::Unknown)
}

async fn handle(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    invalidator: &RevokedSessionSet,
    owner: &[u8],
    delivery: CredentialFenceBrokerDelivery,
) -> Result<(), String> {
    let wire = delivery.bytes().to_vec();
    let event = match UnifiedCredentialFence::decode(&wire) {
        Ok(event) => event,
        Err(_) => {
            return delivery
                .nack(false)
                .await
                .map_err(|e| format!("invalid credential fence settlement failed: {e}"));
        }
    };
    let message = event
        .operation_id()
        .map_err(|_| "invalid credential fence identity".to_owned())?;
    if delivery.message_id() != Some(message.to_string().as_str()) {
        return delivery
            .nack(false)
            .await
            .map_err(|e| format!("invalid credential fence settlement failed: {e}"));
    }
    let started = Instant::now();
    let result = tokio::time::timeout(
        DELIVERY_BUDGET,
        reconcile(pool, authority, node, &event, &wire, invalidator, owner),
    )
    .await;
    metrics::histogram!("astral_unified_credential_fence_delivery_seconds")
        .record(started.elapsed().as_secs_f64());
    result
        .map_err(|_| "credential fence delivery timed out".to_owned())?
        .map_err(|e| format!("credential fence delivery requires reconciliation: {e}"))?;
    delivery
        .ack()
        .await
        .map_err(|e| format!("credential fence ACK outcome unknown: {e}"))
}

pub(super) async fn run(
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    node: NodeIdentity,
    invalidator: Arc<RevokedSessionSet>,
    owner: Vec<u8>,
    mut subscription: LapinCredentialFenceSubscription,
    mut stop: watch::Receiver<bool>,
) -> Result<(), String> {
    loop {
        if *stop.borrow() {
            break;
        }
        let next = tokio::select! { changed = stop.changed() => { if changed.is_err() || *stop.borrow() { break; } continue; }, next = subscription.next_delivery() => next };
        let delivery = match next {
            Some(Ok(delivery)) => delivery,
            Some(Err(error)) => {
                metrics::counter!("astral_unified_credential_fence_disconnect_total", "component" => "consumer").increment(1);
                let _ = subscription.close().await;
                return Err(format!("credential fence delivery failed: {error}"));
            }
            None => {
                metrics::counter!("astral_unified_credential_fence_disconnect_total", "component" => "consumer").increment(1);
                let _ = subscription.close().await;
                return Err("credential fence subscription closed".into());
            }
        };
        let handled = tokio::select! { changed = stop.changed() => { if changed.is_err() || *stop.borrow() { break; } continue; }, result = handle(&pool, &authority, &node, &invalidator, &owner, delivery) => result };
        if let Err(error) = handled {
            let _ = subscription.close().await;
            return Err(error);
        }
    }
    subscription
        .close()
        .await
        .map_err(|error| format!("credential fence subscription close failed: {error}"))
}
