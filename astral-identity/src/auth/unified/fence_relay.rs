//! One fenced session-invalidation outbox attempt.
//!
//! LEASED is committed before a separate SENDING transition, which is
//! committed before contacting the broker. Only LEASED can be resumed; a
//! canceled, timed-out or expired SENDING attempt is IN_DOUBT and is never
//! replayed automatically. Broker admission is not node application or a
//! session/authorization proof. Its optional Identity runtime owner does not
//! establish node membership or complete session-invalidation coverage.

use std::time::{Duration, Instant};

use astral_db::UnifiedDatabaseAuthority;
use astral_mq::unified_session_fence::{SessionFencePublishOutcome, SessionFenceTransport};
use astral_types::unified_authorization::AuthorizationId;
use sqlx::{MySql, MySqlPool, Transaction};

#[path = "fence_relay/inbox.rs"]
mod inbox;
#[path = "fence_relay/lifecycle.rs"]
mod lifecycle;
#[path = "fence_relay/store.rs"]
mod store;
#[path = "fence_relay/worker.rs"]
mod worker;
pub(crate) use inbox::recover_expired_session_fence_delivery;
pub use inbox::{
    apply_session_fence_delivery, consume_session_fence_broker_delivery,
    inspect_session_fence_inbox, list_expired_session_fence_inbox, recover_session_fence_inbox,
    ExpiredSessionFenceInbox, SessionFenceApplyError, SessionFenceInboxAttempt,
    SessionFenceInboxObservation, SessionFenceInboxOutcome, SessionFenceInvalidator,
};
pub(crate) use lifecycle::{relay_enabled_from_env, SessionFenceRelayWorker};
pub use worker::{SessionFenceRelayRunner, SessionFenceRelayTick};

const MAX_ATTEMPTS: u32 = 8;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const PUBLISH_BUDGET: Duration = Duration::from_secs(10);

/// A pooled session may retain a caller's MySQL timestamp override. Always
/// restore the writer clock before making a lease or recovery decision.
async fn database_time(tx: &mut Transaction<'_, MySql>) -> Result<i64, SessionFenceRelayError> {
    sqlx::query("SET timestamp=DEFAULT")
        .execute(&mut **tx)
        .await
        .map_err(|_| SessionFenceRelayError::Unknown)?;
    let at: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| SessionFenceRelayError::Unknown)?;
    if at <= 0 {
        return Err(SessionFenceRelayError::Unknown);
    }
    Ok(at)
}

/// Stable request for one claim generation. The token must be unpredictable
/// and newly generated for each attempt. Do not log the token or owner.
#[derive(Clone)]
pub struct SessionFenceAttempt {
    message_id: AuthorizationId,
    tenant_id: AuthorizationId,
    expected_generation: u64,
    lease_token: AuthorizationId,
    owner: Vec<u8>,
    ttl_seconds: u16,
}

impl SessionFenceAttempt {
    pub fn new(
        message_id: AuthorizationId,
        tenant_id: AuthorizationId,
        expected_generation: u64,
        lease_token: AuthorizationId,
        owner: Vec<u8>,
        ttl: Duration,
    ) -> Result<Self, SessionFenceRelayError> {
        if [message_id, tenant_id, lease_token]
            .into_iter()
            .any(|id| id.as_bytes() == &[0; 16])
            || expected_generation >= u64::from(MAX_ATTEMPTS)
            || owner.is_empty()
            || owner.len() > 255
            || ttl.subsec_nanos() != 0
            || !(20..=60).contains(&ttl.as_secs())
        {
            return Err(SessionFenceRelayError::InvalidRequest);
        }
        Ok(Self {
            message_id,
            tenant_id,
            expected_generation,
            lease_token,
            owner,
            ttl_seconds: ttl.as_secs() as u16,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionFenceDelivery {
    /// Claim committed, broker contact has not been durably started.
    Leased,
    /// Broker contact may have happened; never resume this attempt.
    Sending,
    /// Publisher-confirm ACK only; not a node-application proof.
    BrokerConfirmed,
    /// A definite unroutable result or an expired, unsent lease may retry
    /// using a new generation and token after the configured backoff.
    RetryScheduled,
    /// The bounded attempt budget was exhausted.
    Quarantined,
    /// Publish or ownership outcome may be unknown; operator reconciliation.
    InDoubt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionFenceRelayError {
    #[error("invalid fence attempt or time budget")]
    InvalidRequest,
    #[error("another worker owns the message or it is not yet available")]
    Busy,
    #[error("attempt is stale or has already advanced")]
    Stale,
    #[error("stored message, scope or fence conflicts with the request")]
    Conflict,
    #[error("fence delivery outcome is unknown; reconcile the original attempt")]
    Unknown,
}

/// A discovery hint, not a claim, commit receipt or authorization proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingSessionFence {
    message_id: AuthorizationId,
    generation: u64,
}

/// A bounded recovery hint with the original token and owner kept private.
/// It is not ownership or evidence that a broker did or did not receive data.
pub struct ExpiredSessionFence {
    attempt: SessionFenceAttempt,
}

impl ExpiredSessionFence {
    pub fn message_id(&self) -> AuthorizationId {
        self.attempt.message_id
    }
    pub fn generation(&self) -> u64 {
        self.attempt.expected_generation + 1
    }
    /// Use this exact opaque identity to expire or reconcile the attempt.
    pub fn attempt(&self) -> &SessionFenceAttempt {
        &self.attempt
    }
}

impl PendingSessionFence {
    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

fn validate_timeout(timeout: Duration) -> Result<(), SessionFenceRelayError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        Err(SessionFenceRelayError::InvalidRequest)
    } else {
        Ok(())
    }
}

/// Discover a bounded set of due messages within one configured tenant.
/// Claiming still rechecks the exact state, authority, audit and wire bytes.
/// A caller with an unresolved attempt must reconcile it before retrying.
pub async fn list_pending_session_fences(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    tenant_id: AuthorizationId,
    limit: u16,
    timeout: Duration,
) -> Result<Vec<PendingSessionFence>, SessionFenceRelayError> {
    validate_timeout(timeout)?;
    if tenant_id.as_bytes() == &[0; 16] || !(1..=64).contains(&limit) {
        return Err(SessionFenceRelayError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::pending(pool, authority, tenant_id, limit))
        .await
        .unwrap_or(Err(SessionFenceRelayError::Unknown));
    let outcome = if result.is_ok() { "ok" } else { "error" };
    metrics::histogram!("astral_unified_session_fence_scan_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_session_fence_scan_total", "outcome" => outcome).increment(1);
    result
}

/// Discover expired leases for one configured tenant. Results must be
/// rechecked under lock; reading this list alone never transfers ownership.
pub async fn list_expired_session_fences(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    tenant_id: AuthorizationId,
    limit: u16,
    timeout: Duration,
) -> Result<Vec<ExpiredSessionFence>, SessionFenceRelayError> {
    validate_timeout(timeout)?;
    if tenant_id.as_bytes() == &[0; 16] || !(1..=64).contains(&limit) {
        return Err(SessionFenceRelayError::InvalidRequest);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::expired(pool, authority, tenant_id, limit))
        .await
        .unwrap_or(Err(SessionFenceRelayError::Unknown));
    let outcome = if result.is_ok() { "ok" } else { "error" };
    metrics::histogram!("astral_unified_session_fence_recovery_scan_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_session_fence_recovery_scan_total", "outcome" => outcome)
        .increment(1);
    result
}

fn phase(attempt: &SessionFenceAttempt, started: Instant, name: &'static str) {
    let elapsed = started.elapsed();
    metrics::histogram!("astral_unified_session_fence_phase_seconds", "phase" => name)
        .record(elapsed.as_secs_f64());
    tracing::debug!(
        message_id = %attempt.message_id,
        attempt_generation = attempt.expected_generation + 1,
        phase = name,
        elapsed_ms = elapsed.as_millis() as u64,
        "unified session fence relay phase"
    );
}

fn report(
    operation: &'static str,
    started: Instant,
    attempt: &SessionFenceAttempt,
    result: &Result<SessionFenceDelivery, SessionFenceRelayError>,
) {
    let outcome = match result {
        Ok(SessionFenceDelivery::Leased) => "leased",
        Ok(SessionFenceDelivery::Sending) => "sending",
        Ok(SessionFenceDelivery::BrokerConfirmed) => "broker_confirmed",
        Ok(SessionFenceDelivery::RetryScheduled) => "retry_scheduled",
        Ok(SessionFenceDelivery::Quarantined) => "quarantined",
        Ok(SessionFenceDelivery::InDoubt) => "in_doubt",
        Err(SessionFenceRelayError::InvalidRequest) => "invalid",
        Err(SessionFenceRelayError::Busy) => "busy",
        Err(SessionFenceRelayError::Stale) => "stale",
        Err(SessionFenceRelayError::Conflict) => "conflict",
        Err(SessionFenceRelayError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_session_fence_relay_seconds", "operation" => operation)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_session_fence_relay_total", "operation" => operation, "outcome" => outcome)
        .increment(1);
    tracing::debug!(
        operation,
        outcome,
        message_id = %attempt.message_id,
        attempt_generation = attempt.expected_generation + 1,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "unified session fence relay attempt completed"
    );
}

async fn send_claimed(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
    transport: &impl SessionFenceTransport,
    started: Instant,
) -> Result<SessionFenceDelivery, SessionFenceRelayError> {
    let wire = store::begin_send(pool, authority, attempt).await?;
    phase(attempt, started, "sending_committed");
    let deadline = tokio::time::Instant::now() + PUBLISH_BUDGET;
    let outcome = tokio::time::timeout_at(deadline, transport.publish_canonical(&wire))
        .await
        .unwrap_or(SessionFencePublishOutcome::Unknown);
    phase(attempt, started, "broker_result");
    let settled = store::settle(pool, authority, attempt, outcome).await?;
    phase(attempt, started, "settled");
    Ok(settled)
}

/// Claim and perform one publish attempt; no retry is performed here. The
/// tenant and database authority must be trusted deployment inputs. After any
/// UNKNOWN, retain this exact attempt and reconcile before doing anything.
pub async fn dispatch_session_fence(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
    transport: &impl SessionFenceTransport,
    timeout: Duration,
) -> Result<SessionFenceDelivery, SessionFenceRelayError> {
    validate_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        store::claim(pool, authority, attempt).await?;
        phase(attempt, started, "claim_committed");
        send_claimed(pool, authority, attempt, transport, started).await
    })
    .await
    .unwrap_or(Err(SessionFenceRelayError::Unknown));
    report("dispatch", started, attempt, &result);
    result
}

/// Continue only the exact committed LEASED attempt. SENDING is never resumed:
/// even if the process crashed before sending, broker delivery is unknown.
pub async fn resume_session_fence(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
    transport: &impl SessionFenceTransport,
    timeout: Duration,
) -> Result<SessionFenceDelivery, SessionFenceRelayError> {
    validate_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(
        timeout,
        send_claimed(pool, authority, attempt, transport, started),
    )
    .await
    .unwrap_or(Err(SessionFenceRelayError::Unknown));
    report("resume", started, attempt, &result);
    result
}

/// Observe the exact attempt on the selected writer. SENDING and IN_DOUBT
/// never prove delivery and must not be replayed.
pub async fn reconcile_session_fence_attempt(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
    timeout: Duration,
) -> Result<SessionFenceDelivery, SessionFenceRelayError> {
    validate_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::reconcile(pool, authority, attempt))
        .await
        .unwrap_or(Err(SessionFenceRelayError::Unknown));
    report("reconcile", started, attempt, &result);
    result
}

/// Recover an exact expired attempt under lock. A LEASED attempt never
/// entered SENDING and can be retried with a new fence; SENDING is IN_DOUBT.
pub async fn expire_session_fence_attempt(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceAttempt,
    timeout: Duration,
) -> Result<SessionFenceDelivery, SessionFenceRelayError> {
    validate_timeout(timeout)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::expire(pool, authority, attempt))
        .await
        .unwrap_or(Err(SessionFenceRelayError::Unknown));
    report("expire", started, attempt, &result);
    result
}
