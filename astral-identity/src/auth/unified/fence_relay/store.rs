//! Short authoritative transactions for the session-fence relay.
use astral_common::middleware::constant_time_eq;
use astral_db::UnifiedDatabaseAuthority;
use astral_mq::unified_session_fence::{SessionFencePublishOutcome, UnifiedSessionFence};
use astral_types::unified_authorization::AuthorizationId;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use super::{
    database_time as now, ExpiredSessionFence, PendingSessionFence, SessionFenceAttempt,
    SessionFenceDelivery, SessionFenceRelayError, MAX_ATTEMPTS,
};

struct FenceRow {
    state: Vec<u8>,
    generation: u64,
    attempts: u32,
    token: Option<Vec<u8>>,
    owner: Option<Vec<u8>>,
    lease_until: Option<i64>,
    available_at: i64,
    wire: Vec<u8>,
    committed_at: i64,
}

fn unknown<T>(_: T) -> SessionFenceRelayError {
    SessionFenceRelayError::Unknown
}

fn matches_id(
    row: &sqlx::mysql::MySqlRow,
    column: &str,
    expected: AuthorizationId,
) -> Result<(), SessionFenceRelayError> {
    let actual: Vec<u8> = row.try_get(column).map_err(unknown)?;
    if actual.as_slice() == expected.as_bytes() {
        Ok(())
    } else {
        Err(SessionFenceRelayError::Conflict)
    }
}

fn matches_u64(
    row: &sqlx::mysql::MySqlRow,
    column: &str,
    expected: u64,
) -> Result<(), SessionFenceRelayError> {
    let actual: u64 = row.try_get(column).map_err(unknown)?;
    if actual == expected {
        Ok(())
    } else {
        Err(SessionFenceRelayError::Conflict)
    }
}

async fn load(
    tx: &mut Transaction<'_, MySql>,
    message_id: AuthorizationId,
    tenant_id: AuthorizationId,
) -> Result<FenceRow, SessionFenceRelayError> {
    let row = sqlx::query(
        "SELECT o.operation_id,o.delivery_state,o.lease_generation,o.attempt_count,o.lease_token,o.lease_owner,\
         o.lease_until,o.available_at,o.wire_envelope,o.wire_sha256,r.wire_sha256 AS audit_wire_sha256,\
         r.rotation_kind,r.user_id,r.identity_card_id,r.session_id,r.family_id,r.previous_user_card_id,r.previous_tenant_id,\
         r.target_user_card_id,r.target_tenant_id,r.previous_session_version,r.session_version,\
         r.previous_session_epoch,r.session_epoch,r.committed_at \
         FROM unified_auth_session_rotation_outbox o JOIN unified_auth_session_rotation r ON r.operation_id=o.operation_id \
         WHERE o.message_id=? AND r.target_tenant_id=? FOR UPDATE",
    )
    .bind(message_id.as_bytes().as_slice())
    .bind(tenant_id.as_bytes().as_slice())
    .fetch_optional(&mut **tx).await.map_err(unknown)?.ok_or(SessionFenceRelayError::Unknown)?;
    matches_id(&row, "operation_id", message_id)?;
    let wire: Vec<u8> = row.try_get("wire_envelope").map_err(unknown)?;
    let stored_digest: Vec<u8> = row.try_get("wire_sha256").map_err(unknown)?;
    let audit_digest: Vec<u8> = row.try_get("audit_wire_sha256").map_err(unknown)?;
    let actual_digest: [u8; 32] = Sha256::digest(&wire).into();
    if !constant_time_eq(&stored_digest, &actual_digest)
        || !constant_time_eq(&audit_digest, &actual_digest)
    {
        return Err(SessionFenceRelayError::Conflict);
    }
    let event = UnifiedSessionFence::decode(&wire).map_err(|_| SessionFenceRelayError::Conflict)?;
    if event
        .operation_id()
        .map_err(|_| SessionFenceRelayError::Conflict)?
        != message_id
    {
        return Err(SessionFenceRelayError::Conflict);
    }
    let payload = event.payload();
    let stored_kind: Vec<u8> = row.try_get("rotation_kind").map_err(unknown)?;
    if stored_kind != payload.kind.as_str().as_bytes() {
        return Err(SessionFenceRelayError::Conflict);
    }
    for (column, expected) in [
        ("user_id", payload.user_id),
        ("identity_card_id", payload.identity_card_id),
        ("session_id", payload.session_id),
        ("family_id", payload.family_id),
        ("previous_user_card_id", payload.previous_user_card_id),
        ("previous_tenant_id", payload.previous_tenant_id),
        ("target_user_card_id", payload.target_user_card_id),
        ("target_tenant_id", payload.target_tenant_id),
    ] {
        matches_id(&row, column, expected)?;
    }
    for (column, expected) in [
        ("previous_session_version", payload.previous_session_version),
        ("session_version", payload.session_version),
        ("previous_session_epoch", payload.previous_session_epoch),
        ("session_epoch", payload.session_epoch),
    ] {
        matches_u64(&row, column, expected)?;
    }
    let recorded_at: i64 = row.try_get("committed_at").map_err(unknown)?;
    if event
        .recorded_at()
        .map_err(|_| SessionFenceRelayError::Conflict)?
        != recorded_at
    {
        return Err(SessionFenceRelayError::Conflict);
    }
    let result = FenceRow {
        state: row.try_get("delivery_state").map_err(unknown)?,
        generation: row.try_get("lease_generation").map_err(unknown)?,
        attempts: row.try_get("attempt_count").map_err(unknown)?,
        token: row.try_get("lease_token").map_err(unknown)?,
        owner: row.try_get("lease_owner").map_err(unknown)?,
        lease_until: row.try_get("lease_until").map_err(unknown)?,
        available_at: row.try_get("available_at").map_err(unknown)?,
        wire,
        committed_at: recorded_at,
    };
    let active = matches!(result.state.as_slice(), b"LEASED" | b"SENDING");
    let terminal = matches!(
        result.state.as_slice(),
        b"PENDING" | b"DELIVERED" | b"IN_DOUBT" | b"QUARANTINED"
    );
    if (!active && !terminal)
        || result.generation != u64::from(result.attempts)
        || result.attempts > MAX_ATTEMPTS
        || result.available_at <= 0
        || (result.generation == 0) != result.token.is_none()
        || result
            .token
            .as_ref()
            .is_some_and(|token| token.len() != 16 || token.as_slice() == [0; 16])
        || (active
            && (result
                .owner
                .as_ref()
                .is_none_or(|owner| owner.is_empty() || owner.len() > 255)
                || result.lease_until.is_none()))
        || (!active && (result.owner.is_some() || result.lease_until.is_some()))
    {
        return Err(SessionFenceRelayError::Conflict);
    }
    Ok(result)
}

/// Verify a received canonical message against the committed source/audit
/// under the caller's transaction. This does not establish authorization.
pub(super) async fn verify_source(
    tx: &mut Transaction<'_, MySql>,
    message_id: AuthorizationId,
    tenant_id: AuthorizationId,
    wire: &[u8],
) -> Result<i64, SessionFenceRelayError> {
    let row = load(tx, message_id, tenant_id).await?;
    if row.wire != wire {
        return Err(SessionFenceRelayError::Conflict);
    }
    Ok(row.committed_at)
}

fn check_time(row: &FenceRow, at: i64) -> Result<(), SessionFenceRelayError> {
    if at < row.committed_at {
        return Err(SessionFenceRelayError::Unknown);
    }
    Ok(())
}

fn exact_attempt(row: &FenceRow, attempt: &SessionFenceAttempt) -> bool {
    row.generation == attempt.expected_generation + 1
        && row.token.as_deref() == Some(attempt.lease_token.as_bytes().as_slice())
}

fn active_owner(row: &FenceRow, attempt: &SessionFenceAttempt) -> bool {
    exact_attempt(row, attempt) && row.owner.as_deref() == Some(attempt.owner.as_slice())
}

async fn begin<'a>(
    connection: &'a mut sqlx::pool::PoolConnection<MySql>,
    authority: &UnifiedDatabaseAuthority,
) -> Result<Transaction<'a, MySql>, SessionFenceRelayError> {
    let mut tx = connection.begin().await.map_err(unknown)?;
    authority.verify_in_tx(&mut tx).await.map_err(unknown)?;
    Ok(tx)
}

pub(super) async fn pending(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    tenant_id: AuthorizationId,
    limit: u16,
) -> Result<Vec<PendingSessionFence>, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let at = now(&mut tx).await?;
    let rows = sqlx::query(
        "SELECT o.message_id,o.lease_generation,o.attempt_count,o.lease_token FROM unified_auth_session_rotation_outbox o \
         JOIN unified_auth_session_rotation r ON r.operation_id=o.operation_id \
         WHERE r.target_tenant_id=? AND o.delivery_state='PENDING' AND o.available_at<=? \
         ORDER BY o.available_at,o.message_id LIMIT ?",
    )
    .bind(tenant_id.as_bytes().as_slice())
    .bind(at)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await
    .map_err(unknown)?;
    let mut pending = Vec::with_capacity(rows.len());
    for row in rows {
        let bytes: Vec<u8> = row.try_get("message_id").map_err(unknown)?;
        let bytes: [u8; 16] = bytes
            .try_into()
            .map_err(|_| SessionFenceRelayError::Conflict)?;
        let id = AuthorizationId::from_bytes(bytes);
        let generation: u64 = row.try_get("lease_generation").map_err(unknown)?;
        let attempts: u32 = row.try_get("attempt_count").map_err(unknown)?;
        let token: Option<Vec<u8>> = row.try_get("lease_token").map_err(unknown)?;
        if id.as_bytes() == &[0; 16]
            || generation != u64::from(attempts)
            || attempts >= MAX_ATTEMPTS
            || (generation == 0) != token.is_none()
            || token
                .as_ref()
                .is_some_and(|value| value.len() != 16 || value.as_slice() == [0; 16])
        {
            return Err(SessionFenceRelayError::Conflict);
        }
        pending.push(PendingSessionFence {
            message_id: id,
            generation,
        });
    }
    tx.rollback().await.map_err(unknown)?;
    Ok(pending)
}

pub(super) async fn expired(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    tenant_id: AuthorizationId,
    limit: u16,
) -> Result<Vec<ExpiredSessionFence>, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let at = now(&mut tx).await?;
    let rows = sqlx::query(
        "SELECT o.message_id,o.lease_generation,o.attempt_count,o.lease_token,o.lease_owner \
         FROM unified_auth_session_rotation_outbox o JOIN unified_auth_session_rotation r ON r.operation_id=o.operation_id \
         WHERE r.target_tenant_id=? AND o.delivery_state IN ('LEASED','SENDING') AND o.lease_until<=? \
         ORDER BY o.lease_until,o.message_id LIMIT ?",
    )
    .bind(tenant_id.as_bytes().as_slice()).bind(at).bind(limit)
    .fetch_all(&mut *tx).await.map_err(unknown)?;
    let mut expired = Vec::with_capacity(rows.len());
    for row in rows {
        let message: Vec<u8> = row.try_get("message_id").map_err(unknown)?;
        let message: [u8; 16] = message
            .try_into()
            .map_err(|_| SessionFenceRelayError::Conflict)?;
        let token: Vec<u8> = row.try_get("lease_token").map_err(unknown)?;
        let token: [u8; 16] = token
            .try_into()
            .map_err(|_| SessionFenceRelayError::Conflict)?;
        let owner: Vec<u8> = row.try_get("lease_owner").map_err(unknown)?;
        let generation: u64 = row.try_get("lease_generation").map_err(unknown)?;
        let attempts: u32 = row.try_get("attempt_count").map_err(unknown)?;
        if generation == 0 || generation != u64::from(attempts) || attempts > MAX_ATTEMPTS {
            return Err(SessionFenceRelayError::Conflict);
        }
        let attempt = SessionFenceAttempt::new(
            AuthorizationId::from_bytes(message),
            tenant_id,
            generation - 1,
            AuthorizationId::from_bytes(token),
            owner,
            std::time::Duration::from_secs(20),
        )
        .map_err(|_| SessionFenceRelayError::Conflict)?;
        expired.push(ExpiredSessionFence { attempt });
    }
    tx.rollback().await.map_err(unknown)?;
    Ok(expired)
}

pub(super) async fn claim(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
) -> Result<(), SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let row = load(&mut tx, attempt.message_id, attempt.tenant_id).await?;
    let at = now(&mut tx).await?;
    check_time(&row, at)?;
    if row.generation != attempt.expected_generation {
        return Err(SessionFenceRelayError::Stale);
    }
    if row.state != b"PENDING" || row.available_at > at {
        return Err(SessionFenceRelayError::Busy);
    }
    if row.attempts >= MAX_ATTEMPTS {
        return Err(SessionFenceRelayError::Conflict);
    }
    let generation = row.generation + 1;
    let expiry = at
        .checked_add(i64::from(attempt.ttl_seconds))
        .ok_or(SessionFenceRelayError::Unknown)?;
    let result = sqlx::query("UPDATE unified_auth_session_rotation_outbox SET delivery_state='LEASED',lease_generation=?,attempt_count=?,lease_token=?,lease_owner=?,lease_until=? WHERE message_id=? AND delivery_state='PENDING' AND lease_generation=?")
        .bind(generation).bind(row.attempts + 1)
        .bind(attempt.lease_token.as_bytes().as_slice()).bind(attempt.owner.as_slice()).bind(expiry)
        .bind(attempt.message_id.as_bytes().as_slice()).bind(attempt.expected_generation)
        .execute(&mut *tx).await.map_err(unknown)?;
    if result.rows_affected() != 1 {
        return Err(SessionFenceRelayError::Unknown);
    }
    tx.commit().await.map_err(unknown)?;
    Ok(())
}

pub(super) async fn begin_send(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
) -> Result<Vec<u8>, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let row = load(&mut tx, attempt.message_id, attempt.tenant_id).await?;
    let at = now(&mut tx).await?;
    check_time(&row, at)?;
    if !exact_attempt(&row, attempt) {
        return Err(SessionFenceRelayError::Stale);
    }
    if row.state == b"SENDING" {
        return Err(SessionFenceRelayError::Unknown);
    }
    if row.state != b"LEASED"
        || !active_owner(&row, attempt)
        || row.lease_until.is_none_or(|until| until <= at)
    {
        return Err(SessionFenceRelayError::Stale);
    }
    let expiry = at
        .checked_add(i64::from(attempt.ttl_seconds))
        .ok_or(SessionFenceRelayError::Unknown)?;
    let result = sqlx::query("UPDATE unified_auth_session_rotation_outbox SET delivery_state='SENDING',lease_until=? WHERE message_id=? AND delivery_state='LEASED' AND lease_generation=? AND lease_token=? AND lease_owner=?")
        .bind(expiry).bind(attempt.message_id.as_bytes().as_slice()).bind(row.generation)
        .bind(attempt.lease_token.as_bytes().as_slice()).bind(attempt.owner.as_slice())
        .execute(&mut *tx).await.map_err(unknown)?;
    if result.rows_affected() != 1 {
        return Err(SessionFenceRelayError::Unknown);
    }
    tx.commit().await.map_err(unknown)?;
    Ok(row.wire)
}

pub(super) async fn settle(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
    outcome: SessionFencePublishOutcome,
) -> Result<SessionFenceDelivery, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let row = load(&mut tx, attempt.message_id, attempt.tenant_id).await?;
    let at = now(&mut tx).await?;
    check_time(&row, at)?;
    if row.state != b"SENDING"
        || !active_owner(&row, attempt)
        || row.lease_until.is_none_or(|until| until <= at)
    {
        return Err(SessionFenceRelayError::Unknown);
    }
    let (state, available, result) = match outcome {
        SessionFencePublishOutcome::Confirmed => (
            "DELIVERED",
            row.available_at,
            SessionFenceDelivery::BrokerConfirmed,
        ),
        SessionFencePublishOutcome::Unknown => {
            ("IN_DOUBT", row.available_at, SessionFenceDelivery::InDoubt)
        }
        SessionFencePublishOutcome::Unroutable if row.attempts >= MAX_ATTEMPTS => (
            "QUARANTINED",
            row.available_at,
            SessionFenceDelivery::Quarantined,
        ),
        SessionFencePublishOutcome::Unroutable => {
            let delay = 1_i64 << row.attempts.min(6);
            (
                "PENDING",
                at.checked_add(delay)
                    .ok_or(SessionFenceRelayError::Unknown)?,
                SessionFenceDelivery::RetryScheduled,
            )
        }
    };
    let updated = sqlx::query("UPDATE unified_auth_session_rotation_outbox SET delivery_state=?,available_at=?,lease_owner=NULL,lease_until=NULL WHERE message_id=? AND delivery_state='SENDING' AND lease_generation=? AND lease_token=? AND lease_owner=?")
        .bind(state).bind(available).bind(attempt.message_id.as_bytes().as_slice()).bind(row.generation)
        .bind(attempt.lease_token.as_bytes().as_slice()).bind(attempt.owner.as_slice())
        .execute(&mut *tx).await.map_err(unknown)?;
    if updated.rows_affected() != 1 {
        return Err(SessionFenceRelayError::Unknown);
    }
    tx.commit().await.map_err(unknown)?;
    Ok(result)
}

pub(super) async fn reconcile(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
) -> Result<SessionFenceDelivery, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let row = load(&mut tx, attempt.message_id, attempt.tenant_id).await?;
    let at = now(&mut tx).await?;
    check_time(&row, at)?;
    if !exact_attempt(&row, attempt) {
        return Err(if row.generation <= attempt.expected_generation {
            SessionFenceRelayError::Unknown
        } else {
            SessionFenceRelayError::Stale
        });
    }
    let result = match row.state.as_slice() {
        b"LEASED"
            if active_owner(&row, attempt) && row.lease_until.is_some_and(|until| until > at) =>
        {
            SessionFenceDelivery::Leased
        }
        b"LEASED" => return Err(SessionFenceRelayError::Unknown),
        b"SENDING" if active_owner(&row, attempt) => SessionFenceDelivery::Sending,
        b"PENDING" => SessionFenceDelivery::RetryScheduled,
        b"DELIVERED" => SessionFenceDelivery::BrokerConfirmed,
        b"IN_DOUBT" => SessionFenceDelivery::InDoubt,
        b"QUARANTINED" => SessionFenceDelivery::Quarantined,
        _ => return Err(SessionFenceRelayError::Conflict),
    };
    tx.rollback().await.map_err(unknown)?;
    Ok(result)
}

pub(super) async fn expire(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
) -> Result<SessionFenceDelivery, SessionFenceRelayError> {
    let mut connection = pool.acquire().await.map_err(unknown)?;
    connection.close_on_drop();
    let mut tx = begin(&mut connection, authority).await?;
    let row = load(&mut tx, attempt.message_id, attempt.tenant_id).await?;
    let at = now(&mut tx).await?;
    check_time(&row, at)?;
    if !exact_attempt(&row, attempt) {
        return Err(SessionFenceRelayError::Stale);
    }
    if matches!(
        row.state.as_slice(),
        b"IN_DOUBT" | b"PENDING" | b"QUARANTINED"
    ) {
        let result = match row.state.as_slice() {
            b"IN_DOUBT" => SessionFenceDelivery::InDoubt,
            b"PENDING" => SessionFenceDelivery::RetryScheduled,
            _ => SessionFenceDelivery::Quarantined,
        };
        tx.rollback().await.map_err(unknown)?;
        return Ok(result);
    }
    if !matches!(row.state.as_slice(), b"LEASED" | b"SENDING") || !active_owner(&row, attempt) {
        return Err(SessionFenceRelayError::Stale);
    }
    if row.lease_until.is_none_or(|until| until > at) {
        return Err(SessionFenceRelayError::Busy);
    }
    let (state, available_at, result) = match row.state.as_slice() {
        b"SENDING" => ("IN_DOUBT", row.available_at, SessionFenceDelivery::InDoubt),
        b"LEASED" if row.attempts >= MAX_ATTEMPTS => (
            "QUARANTINED",
            row.available_at,
            SessionFenceDelivery::Quarantined,
        ),
        b"LEASED" => {
            let delay = 1_i64 << row.attempts.min(6);
            (
                "PENDING",
                at.checked_add(delay)
                    .ok_or(SessionFenceRelayError::Unknown)?,
                SessionFenceDelivery::RetryScheduled,
            )
        }
        _ => return Err(SessionFenceRelayError::Conflict),
    };
    let updated = sqlx::query("UPDATE unified_auth_session_rotation_outbox SET delivery_state=?,available_at=?,lease_owner=NULL,lease_until=NULL WHERE message_id=? AND delivery_state=? AND lease_generation=? AND lease_token=? AND lease_owner=?")
        .bind(state).bind(available_at)
        .bind(attempt.message_id.as_bytes().as_slice()).bind(row.state.as_slice()).bind(row.generation)
        .bind(attempt.lease_token.as_bytes().as_slice()).bind(attempt.owner.as_slice())
        .execute(&mut *tx).await.map_err(unknown)?;
    if updated.rows_affected() != 1 {
        return Err(SessionFenceRelayError::Unknown);
    }
    tx.commit().await.map_err(unknown)?;
    Ok(result)
}
