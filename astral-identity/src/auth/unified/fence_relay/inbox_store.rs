//! Transactional node receipt and fenced local-apply state.
use astral_common::middleware::constant_time_eq;
use astral_db::UnifiedDatabaseAuthority;
use astral_mq::{config::NodeIdentity, unified_session_fence::UnifiedSessionFence};
use astral_types::unified_authorization::AuthorizationId;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::super::{database_time as now, store::verify_source};
use super::{
    ExpiredSessionFenceInbox, SessionFenceInboxAttempt, SessionFenceInboxObservation,
    SessionFenceInboxOutcome, SessionFenceRelayError, MAX_ATTEMPTS,
};

pub(super) enum Claim {
    Claimed,
    Applied,
    Quarantined,
}

struct Receipt {
    state: Vec<u8>,
    generation: u64,
    attempts: u32,
    token: Option<Vec<u8>>,
    owner: Option<Vec<u8>>,
    lease_until: Option<i64>,
    received_at: i64,
    applied_at: Option<i64>,
}

fn unknown<T>(_: T) -> SessionFenceRelayError {
    SessionFenceRelayError::Unknown
}

async fn begin<'a>(
    connection: &'a mut sqlx::pool::PoolConnection<MySql>,
    authority: &UnifiedDatabaseAuthority,
) -> Result<Transaction<'a, MySql>, SessionFenceRelayError> {
    let mut tx = connection.begin().await.map_err(unknown)?;
    authority.verify_in_tx(&mut tx).await.map_err(unknown)?;
    Ok(tx)
}

async fn receipt(
    tx: &mut Transaction<'_, MySql>,
    node: &NodeIdentity,
    message_id: AuthorizationId,
    tenant_id: AuthorizationId,
    digest: &[u8; 32],
) -> Result<Option<Receipt>, SessionFenceRelayError> {
    let row = sqlx::query(
        "SELECT tenant_id,wire_sha256,receipt_state,lease_generation,attempt_count,lease_token,lease_owner,lease_until,received_at,applied_at \
         FROM unified_auth_session_fence_inbox WHERE node_region=? AND node_id=? AND message_id=? FOR UPDATE",
    )
    .bind(node.region().as_bytes()).bind(node.node().as_bytes())
    .bind(message_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx).await.map_err(unknown)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let tenant: Vec<u8> = row.try_get("tenant_id").map_err(unknown)?;
    let stored_digest: Vec<u8> = row.try_get("wire_sha256").map_err(unknown)?;
    let received_at: i64 = row.try_get("received_at").map_err(unknown)?;
    let applied_at: Option<i64> = row.try_get("applied_at").map_err(unknown)?;
    if tenant.as_slice() != tenant_id.as_bytes()
        || !constant_time_eq(&stored_digest, digest)
        || received_at <= 0
    {
        return Err(SessionFenceRelayError::Conflict);
    }
    let receipt = Receipt {
        state: row.try_get("receipt_state").map_err(unknown)?,
        generation: row.try_get("lease_generation").map_err(unknown)?,
        attempts: row.try_get("attempt_count").map_err(unknown)?,
        token: row.try_get("lease_token").map_err(unknown)?,
        owner: row.try_get("lease_owner").map_err(unknown)?,
        lease_until: row.try_get("lease_until").map_err(unknown)?,
        received_at,
        applied_at,
    };
    let processing = receipt.state == b"PROCESSING";
    let other = matches!(
        receipt.state.as_slice(),
        b"PENDING" | b"APPLIED" | b"QUARANTINED"
    );
    if (!processing && !other)
        || receipt.generation != u64::from(receipt.attempts)
        || receipt.attempts > MAX_ATTEMPTS
        || (receipt.generation == 0) != receipt.token.is_none()
        || receipt
            .token
            .as_ref()
            .is_some_and(|token| token.len() != 16 || token.as_slice() == [0; 16])
        || (processing
            && (receipt
                .owner
                .as_ref()
                .is_none_or(|owner| owner.is_empty() || owner.len() > 255)
                || receipt.lease_until.is_none()))
        || (!processing && (receipt.owner.is_some() || receipt.lease_until.is_some()))
        || ((receipt.state == b"APPLIED") != applied_at.is_some())
        || applied_at.is_some_and(|value| value < received_at)
    {
        return Err(SessionFenceRelayError::Conflict);
    }
    Ok(Some(receipt))
}

fn check_time(
    row: Option<&Receipt>,
    at: i64,
    source_at: i64,
) -> Result<(), SessionFenceRelayError> {
    if at < source_at {
        return Err(SessionFenceRelayError::Unknown);
    }
    if let Some(row) = row {
        if row.received_at < source_at {
            return Err(SessionFenceRelayError::Conflict);
        }
        if at < row.received_at || row.applied_at.is_some_and(|applied| at < applied) {
            return Err(SessionFenceRelayError::Unknown);
        }
    }
    Ok(())
}

fn exact(receipt: &Receipt, attempt: &SessionFenceInboxAttempt) -> bool {
    receipt.generation == attempt.expected_generation + 1
        && receipt.token.as_deref() == Some(attempt.lease_token.as_bytes().as_slice())
}

fn active(receipt: &Receipt, attempt: &SessionFenceInboxAttempt, at: i64) -> bool {
    exact(receipt, attempt)
        && receipt.state == b"PROCESSING"
        && receipt.owner.as_deref() == Some(attempt.owner.as_slice())
        && receipt.lease_until.is_some_and(|until| until > at)
}

async fn verify(
    tx: &mut Transaction<'_, MySql>,
    attempt: &SessionFenceInboxAttempt,
    wire: &[u8],
) -> Result<([u8; 32], i64), SessionFenceRelayError> {
    let source_at = verify_source(tx, attempt.message_id, attempt.tenant_id, wire).await?;
    Ok((Sha256::digest(wire).into(), source_at))
}

pub(super) async fn inspect(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    event: &UnifiedSessionFence,
    wire: &[u8],
) -> Result<SessionFenceInboxObservation, SessionFenceRelayError> {
    let message_id = event
        .operation_id()
        .map_err(|_| SessionFenceRelayError::Conflict)?;
    let tenant_id = event.payload().target_tenant_id;
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let source_at = verify_source(&mut tx, message_id, tenant_id, wire).await?;
    let digest: [u8; 32] = Sha256::digest(wire).into();
    let observed = receipt(&mut tx, node, message_id, tenant_id, &digest).await?;
    let at = now(&mut tx).await?;
    check_time(observed.as_ref(), at, source_at)?;
    let result = match observed {
        None => SessionFenceInboxObservation::NotSeen,
        Some(row) => match row.state.as_slice() {
            b"PENDING" => SessionFenceInboxObservation::Pending {
                generation: row.generation,
            },
            b"PROCESSING" => SessionFenceInboxObservation::Processing {
                generation: row.generation,
                expired: row.lease_until.is_some_and(|until| until <= at),
            },
            b"APPLIED" => SessionFenceInboxObservation::Applied,
            b"QUARANTINED" => SessionFenceInboxObservation::Quarantined,
            _ => return Err(SessionFenceRelayError::Conflict),
        },
    };
    tx.rollback().await.map_err(unknown)?;
    Ok(result)
}

pub(super) async fn expired(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    tenant_id: AuthorizationId,
    limit: u16,
) -> Result<Vec<ExpiredSessionFenceInbox>, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let at = now(&mut tx).await?;
    let rows = sqlx::query(
        "SELECT i.message_id,i.lease_generation,i.attempt_count,i.lease_token,i.lease_owner,\
         i.wire_sha256,o.wire_envelope FROM unified_auth_session_fence_inbox i \
         JOIN unified_auth_session_rotation_outbox o ON o.message_id=i.message_id \
         WHERE i.node_region=? AND i.node_id=? AND i.tenant_id=? AND i.receipt_state='PROCESSING' AND i.lease_until<=? \
         ORDER BY i.lease_until,i.message_id LIMIT ?",
    ).bind(node.region().as_bytes()).bind(node.node().as_bytes()).bind(tenant_id.as_bytes().as_slice())
      .bind(at).bind(limit).fetch_all(&mut *tx).await.map_err(unknown)?;
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let message: Vec<u8> = row.try_get("message_id").map_err(unknown)?;
        let message: [u8; 16] = message
            .try_into()
            .map_err(|_| SessionFenceRelayError::Conflict)?;
        let message_id = AuthorizationId::from_bytes(message);
        let token: Vec<u8> = row.try_get("lease_token").map_err(unknown)?;
        let token: [u8; 16] = token
            .try_into()
            .map_err(|_| SessionFenceRelayError::Conflict)?;
        let owner: Vec<u8> = row.try_get("lease_owner").map_err(unknown)?;
        let generation: u64 = row.try_get("lease_generation").map_err(unknown)?;
        let attempts: u32 = row.try_get("attempt_count").map_err(unknown)?;
        let wire: Vec<u8> = row.try_get("wire_envelope").map_err(unknown)?;
        let digest: Vec<u8> = row.try_get("wire_sha256").map_err(unknown)?;
        let actual_digest: [u8; 32] = Sha256::digest(&wire).into();
        let event =
            UnifiedSessionFence::decode(&wire).map_err(|_| SessionFenceRelayError::Conflict)?;
        if generation == 0
            || generation != u64::from(attempts)
            || attempts > MAX_ATTEMPTS
            || !constant_time_eq(&digest, &actual_digest)
            || event
                .operation_id()
                .map_err(|_| SessionFenceRelayError::Conflict)?
                != message_id
            || event.payload().target_tenant_id != tenant_id
        {
            return Err(SessionFenceRelayError::Conflict);
        }
        let attempt = SessionFenceInboxAttempt::new(
            node.clone(),
            message_id,
            tenant_id,
            generation - 1,
            AuthorizationId::from_bytes(token),
            owner,
            std::time::Duration::from_secs(20),
        )
        .map_err(|_| SessionFenceRelayError::Conflict)?;
        result.push(ExpiredSessionFenceInbox { attempt, wire });
    }
    tx.rollback().await.map_err(unknown)?;
    Ok(result)
}

/// Discover the lease of one exact delivery, without changing it. The
/// subsequent recovery transaction must still check this identity under lock.
pub(super) async fn expired_delivery(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    event: &UnifiedSessionFence,
    wire: &[u8],
) -> Result<Option<ExpiredSessionFenceInbox>, SessionFenceRelayError> {
    let message_id = event
        .operation_id()
        .map_err(|_| SessionFenceRelayError::Conflict)?;
    let tenant_id = event.payload().target_tenant_id;
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let source_at = verify_source(&mut tx, message_id, tenant_id, wire).await?;
    let digest: [u8; 32] = Sha256::digest(wire).into();
    let observed = receipt(&mut tx, node, message_id, tenant_id, &digest).await?;
    let at = now(&mut tx).await?;
    check_time(observed.as_ref(), at, source_at)?;
    let item = match observed {
        Some(row)
            if row.state == b"PROCESSING" && row.lease_until.is_some_and(|until| until <= at) =>
        {
            let token: [u8; 16] = row
                .token
                .ok_or(SessionFenceRelayError::Conflict)?
                .try_into()
                .map_err(|_| SessionFenceRelayError::Conflict)?;
            let attempt = SessionFenceInboxAttempt::new(
                node.clone(),
                message_id,
                tenant_id,
                row.generation
                    .checked_sub(1)
                    .ok_or(SessionFenceRelayError::Conflict)?,
                AuthorizationId::from_bytes(token),
                row.owner.ok_or(SessionFenceRelayError::Conflict)?,
                std::time::Duration::from_secs(20),
            )
            .map_err(|_| SessionFenceRelayError::Conflict)?;
            Some(ExpiredSessionFenceInbox {
                attempt,
                wire: wire.to_vec(),
            })
        }
        _ => None,
    };
    tx.rollback().await.map_err(unknown)?;
    Ok(item)
}

pub(super) async fn claim(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceInboxAttempt,
    wire: &[u8],
) -> Result<Claim, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let (digest, source_at) = verify(&mut tx, attempt, wire).await?;
    let row = receipt(
        &mut tx,
        &attempt.node,
        attempt.message_id,
        attempt.tenant_id,
        &digest,
    )
    .await?;
    let at = now(&mut tx).await?;
    check_time(row.as_ref(), at, source_at)?;
    if let Some(row) = &row {
        if row.state == b"APPLIED" {
            tx.rollback().await.map_err(unknown)?;
            return Ok(Claim::Applied);
        }
        if row.state == b"QUARANTINED" {
            tx.rollback().await.map_err(unknown)?;
            return Ok(Claim::Quarantined);
        }
        if row.state == b"PROCESSING" {
            return Err(SessionFenceRelayError::Busy);
        }
        if row.generation != attempt.expected_generation {
            return Err(SessionFenceRelayError::Stale);
        }
        if row.attempts >= MAX_ATTEMPTS {
            return Err(SessionFenceRelayError::Conflict);
        }
    } else if attempt.expected_generation != 0 {
        return Err(SessionFenceRelayError::Unknown);
    }
    let generation = attempt.expected_generation + 1;
    let expiry = at
        .checked_add(i64::from(attempt.ttl_seconds))
        .ok_or(SessionFenceRelayError::Unknown)?;
    let updated = if row.is_none() {
        sqlx::query("INSERT INTO unified_auth_session_fence_inbox (node_region,node_id,message_id,tenant_id,wire_sha256,receipt_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,received_at) VALUES (?,?,?,?,?,'PROCESSING',?,?,?,?,?,?)")
            .bind(attempt.node.region().as_bytes()).bind(attempt.node.node().as_bytes())
            .bind(attempt.message_id.as_bytes().as_slice()).bind(attempt.tenant_id.as_bytes().as_slice()).bind(digest.as_slice())
            .bind(attempt.owner.as_slice()).bind(attempt.lease_token.as_bytes().as_slice()).bind(generation)
            .bind(expiry).bind(generation as u32).bind(at).execute(&mut *tx).await.map_err(unknown)?
    } else {
        sqlx::query("UPDATE unified_auth_session_fence_inbox SET receipt_state='PROCESSING',lease_owner=?,lease_token=?,lease_generation=?,lease_until=?,attempt_count=? WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PENDING' AND lease_generation=?")
            .bind(attempt.owner.as_slice()).bind(attempt.lease_token.as_bytes().as_slice()).bind(generation).bind(expiry)
            .bind(generation as u32).bind(attempt.node.region().as_bytes()).bind(attempt.node.node().as_bytes())
            .bind(attempt.message_id.as_bytes().as_slice()).bind(attempt.expected_generation)
            .execute(&mut *tx).await.map_err(unknown)?
    };
    if updated.rows_affected() != 1 {
        return Err(SessionFenceRelayError::Unknown);
    }
    tx.commit().await.map_err(unknown)?;
    Ok(Claim::Claimed)
}

pub(super) async fn finish(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceInboxAttempt,
    wire: &[u8],
    applied: bool,
) -> Result<SessionFenceInboxOutcome, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let (digest, source_at) = verify(&mut tx, attempt, wire).await?;
    let row = receipt(
        &mut tx,
        &attempt.node,
        attempt.message_id,
        attempt.tenant_id,
        &digest,
    )
    .await?
    .ok_or(SessionFenceRelayError::Unknown)?;
    let at = now(&mut tx).await?;
    check_time(Some(&row), at, source_at)?;
    if !active(&row, attempt, at) {
        return Err(SessionFenceRelayError::Unknown);
    }
    let (state, applied_at, result) = if applied {
        ("APPLIED", Some(at), SessionFenceInboxOutcome::AckReady)
    } else if row.attempts >= MAX_ATTEMPTS {
        ("QUARANTINED", None, SessionFenceInboxOutcome::Quarantined)
    } else {
        ("PENDING", None, SessionFenceInboxOutcome::Retry)
    };
    let updated = sqlx::query("UPDATE unified_auth_session_fence_inbox SET receipt_state=?,applied_at=?,lease_owner=NULL,lease_until=NULL WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PROCESSING' AND lease_generation=? AND lease_token=? AND lease_owner=?")
        .bind(state).bind(applied_at).bind(attempt.node.region().as_bytes()).bind(attempt.node.node().as_bytes())
        .bind(attempt.message_id.as_bytes().as_slice()).bind(row.generation)
        .bind(attempt.lease_token.as_bytes().as_slice()).bind(attempt.owner.as_slice())
        .execute(&mut *tx).await.map_err(unknown)?;
    if updated.rows_affected() != 1 {
        return Err(SessionFenceRelayError::Unknown);
    }
    tx.commit().await.map_err(unknown)?;
    Ok(result)
}

pub(super) async fn recover(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceInboxAttempt,
    wire: &[u8],
) -> Result<SessionFenceInboxOutcome, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let (digest, source_at) = verify(&mut tx, attempt, wire).await?;
    let row = receipt(
        &mut tx,
        &attempt.node,
        attempt.message_id,
        attempt.tenant_id,
        &digest,
    )
    .await?
    .ok_or(SessionFenceRelayError::Unknown)?;
    let at = now(&mut tx).await?;
    check_time(Some(&row), at, source_at)?;
    if !exact(&row, attempt) {
        return Err(SessionFenceRelayError::Stale);
    }
    match row.state.as_slice() {
        b"APPLIED" => {
            tx.rollback().await.map_err(unknown)?;
            return Ok(SessionFenceInboxOutcome::AckReady);
        }
        b"PENDING" => {
            tx.rollback().await.map_err(unknown)?;
            return Ok(SessionFenceInboxOutcome::Retry);
        }
        b"QUARANTINED" => {
            tx.rollback().await.map_err(unknown)?;
            return Ok(SessionFenceInboxOutcome::Quarantined);
        }
        b"PROCESSING" if row.owner.as_deref() == Some(attempt.owner.as_slice()) => {}
        _ => return Err(SessionFenceRelayError::Stale),
    }
    if row.lease_until.is_none_or(|until| until > at) {
        return Err(SessionFenceRelayError::Busy);
    }
    let (state, result) = if row.attempts >= MAX_ATTEMPTS {
        ("QUARANTINED", SessionFenceInboxOutcome::Quarantined)
    } else {
        ("PENDING", SessionFenceInboxOutcome::Retry)
    };
    let updated = sqlx::query("UPDATE unified_auth_session_fence_inbox SET receipt_state=?,lease_owner=NULL,lease_until=NULL WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='PROCESSING' AND lease_generation=? AND lease_token=? AND lease_owner=?")
        .bind(state).bind(attempt.node.region().as_bytes()).bind(attempt.node.node().as_bytes())
        .bind(attempt.message_id.as_bytes().as_slice()).bind(row.generation)
        .bind(attempt.lease_token.as_bytes().as_slice()).bind(attempt.owner.as_slice())
        .execute(&mut *tx).await.map_err(unknown)?;
    if updated.rows_affected() != 1 {
        return Err(SessionFenceRelayError::Unknown);
    }
    tx.commit().await.map_err(unknown)?;
    Ok(result)
}
