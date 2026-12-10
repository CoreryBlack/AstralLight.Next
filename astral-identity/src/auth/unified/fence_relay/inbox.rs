//! Durable per-node receipt and idempotent local invalidation.
//!
//! An ACK may be sent only after this module returns AckReady. The callback is
//! restricted to idempotent, local removal/denial acceleration and must not
//! publish, write external data, or make an authorization ALLOW decision.
//! Runtime startup must ensure caches are empty or strict-read on restart.

use std::time::{Duration, Instant};

use astral_db::UnifiedDatabaseAuthority;
use astral_mq::{
    config::NodeIdentity,
    unified_session_fence::{
        SessionFenceBrokerDelivery, UnifiedSessionFence, UnifiedSessionFencePayload,
    },
};
use astral_types::unified_authorization::AuthorizationId;
use async_trait::async_trait;
use sqlx::MySqlPool;

use super::{SessionFenceRelayError, MAX_ATTEMPTS, MAX_TIMEOUT};

#[path = "inbox_store.rs"]
mod store;

/// Stable identity for one node and one processing generation.
/// The lease token must be freshly generated and unpredictable.
#[derive(Clone)]
pub struct SessionFenceInboxAttempt {
    node: NodeIdentity,
    message_id: AuthorizationId,
    tenant_id: AuthorizationId,
    expected_generation: u64,
    lease_token: AuthorizationId,
    owner: Vec<u8>,
    ttl_seconds: u16,
}

impl SessionFenceInboxAttempt {
    pub fn new(
        node: NodeIdentity,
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
            node,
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
pub enum SessionFenceInboxOutcome {
    /// Exact durable APPLIED receipt exists. Broker ACK is a separate action.
    AckReady,
    /// Known local apply failure; redelivery requires a new fenced attempt.
    Retry,
    /// Bounded retry budget exhausted; preserve the receipt for investigation.
    Quarantined,
}

/// Current node-local receipt observation, not an ACK or authorization proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionFenceInboxObservation {
    NotSeen,
    Pending { generation: u64 },
    Processing { generation: u64, expired: bool },
    Applied,
    Quarantined,
}

/// Opaque recovery identity; token and owner are never formatted or logged.
pub struct ExpiredSessionFenceInbox {
    attempt: SessionFenceInboxAttempt,
    wire: Vec<u8>,
}

impl ExpiredSessionFenceInbox {
    pub fn message_id(&self) -> AuthorizationId {
        self.attempt.message_id
    }
    pub fn generation(&self) -> u64 {
        self.attempt.expected_generation + 1
    }
    pub fn attempt(&self) -> &SessionFenceInboxAttempt {
        &self.attempt
    }
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("local session invalidation could not be applied")]
pub struct SessionFenceApplyError;

/// Implementations may only remove cached state or make it more restrictive.
/// Duplicate and late calls must be safe. An implementation must not depend
/// on this event as proof of current authorization or perform external writes.
#[async_trait]
pub trait SessionFenceInvalidator: Send + Sync {
    async fn invalidate(
        &self,
        payload: &UnifiedSessionFencePayload,
    ) -> Result<(), SessionFenceApplyError>;
}

fn valid_timeout(timeout: Duration) -> Result<(), SessionFenceRelayError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        Err(SessionFenceRelayError::InvalidRequest)
    } else {
        Ok(())
    }
}

fn report(
    operation: &'static str,
    started: Instant,
    attempt: &SessionFenceInboxAttempt,
    result: &Result<SessionFenceInboxOutcome, SessionFenceRelayError>,
) {
    let outcome = match result {
        Ok(SessionFenceInboxOutcome::AckReady) => "ack_ready",
        Ok(SessionFenceInboxOutcome::Retry) => "retry",
        Ok(SessionFenceInboxOutcome::Quarantined) => "quarantined",
        Err(SessionFenceRelayError::InvalidRequest) => "invalid",
        Err(SessionFenceRelayError::Busy) => "busy",
        Err(SessionFenceRelayError::Stale) => "stale",
        Err(SessionFenceRelayError::Conflict) => "conflict",
        Err(SessionFenceRelayError::Unknown) => "unknown",
    };
    metrics::histogram!("astral_unified_session_fence_inbox_seconds", "operation" => operation)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_session_fence_inbox_total", "operation" => operation, "outcome" => outcome).increment(1);
    tracing::debug!(operation, outcome, message_id = %attempt.message_id,
        attempt_generation = attempt.expected_generation + 1,
        elapsed_ms = started.elapsed().as_millis() as u64, "unified session fence inbox operation");
}

/// Persist and fence a per-node receipt, apply only idempotent local eviction,
/// and commit APPLIED before returning AckReady. The caller must separately
/// ACK the broker; any UNKNOWN or cancellation must not be ACKed.
pub async fn apply_session_fence_delivery(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceInboxAttempt,
    wire: &[u8],
    invalidator: &impl SessionFenceInvalidator,
    timeout: Duration,
) -> Result<SessionFenceInboxOutcome, SessionFenceRelayError> {
    valid_timeout(timeout)?;
    let event = UnifiedSessionFence::decode(wire).map_err(|_| SessionFenceRelayError::Conflict)?;
    if event
        .operation_id()
        .map_err(|_| SessionFenceRelayError::Conflict)?
        != attempt.message_id
        || event.payload().target_tenant_id != attempt.tenant_id
    {
        return Err(SessionFenceRelayError::Conflict);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        match store::claim(pool, authority, attempt, wire).await? {
            store::Claim::Applied => Ok(SessionFenceInboxOutcome::AckReady),
            store::Claim::Quarantined => Ok(SessionFenceInboxOutcome::Quarantined),
            store::Claim::Claimed => {
                let applied = invalidator.invalidate(event.payload()).await.is_ok();
                store::finish(pool, authority, attempt, wire, applied).await
            }
        }
    })
    .await
    .unwrap_or(Err(SessionFenceRelayError::Unknown));
    report("apply", started, attempt, &result);
    result
}

/// Reconcile an expired PROCESSING lease. An idempotent local eviction may be
/// repeated only after this fenced transition, with a new generation/token.
pub async fn recover_session_fence_inbox(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceInboxAttempt,
    wire: &[u8],
    timeout: Duration,
) -> Result<SessionFenceInboxOutcome, SessionFenceRelayError> {
    valid_timeout(timeout)?;
    let event = UnifiedSessionFence::decode(wire).map_err(|_| SessionFenceRelayError::Conflict)?;
    if event
        .operation_id()
        .map_err(|_| SessionFenceRelayError::Conflict)?
        != attempt.message_id
        || event.payload().target_tenant_id != attempt.tenant_id
    {
        return Err(SessionFenceRelayError::Conflict);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, store::recover(pool, authority, attempt, wire))
        .await
        .unwrap_or(Err(SessionFenceRelayError::Unknown));
    report("recover", started, attempt, &result);
    result
}

/// Inspect exact node/message state to choose a new fenced generation.
/// NotSeen is only a snapshot hint and never proves a prior rollback.
pub async fn inspect_session_fence_inbox(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    wire: &[u8],
    timeout: Duration,
) -> Result<SessionFenceInboxObservation, SessionFenceRelayError> {
    valid_timeout(timeout)?;
    let event = UnifiedSessionFence::decode(wire).map_err(|_| SessionFenceRelayError::Conflict)?;
    tokio::time::timeout(timeout, store::inspect(pool, authority, node, &event, wire))
        .await
        .unwrap_or(Err(SessionFenceRelayError::Unknown))
}

/// Recover only this delivery's expired receipt. Discovery supplies the
/// original token and owner; `store::recover` rechecks both under its lock.
/// A concurrent transition is reported as busy/stale and must be observed
/// again before another claim is made.
pub(crate) async fn recover_expired_session_fence_delivery(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    wire: &[u8],
    timeout: Duration,
) -> Result<SessionFenceInboxOutcome, SessionFenceRelayError> {
    valid_timeout(timeout)?;
    let event = UnifiedSessionFence::decode(wire).map_err(|_| SessionFenceRelayError::Conflict)?;
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let item = store::expired_delivery(pool, authority, node, &event, wire)
            .await?
            .ok_or(SessionFenceRelayError::Busy)?;
        let result = store::recover(pool, authority, item.attempt(), item.wire()).await;
        report("recover_delivery", started, item.attempt(), &result);
        result
    })
    .await
    .unwrap_or(Err(SessionFenceRelayError::Unknown));
    metrics::histogram!("astral_unified_session_fence_delivery_recovery_seconds")
        .record(started.elapsed().as_secs_f64());
    result
}

/// Discover expired PROCESSING receipts for one node and tenant. Recovery
/// rechecks the complete identity, source and lease under lock.
pub async fn list_expired_session_fence_inbox(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    tenant_id: AuthorizationId,
    limit: u16,
    timeout: Duration,
) -> Result<Vec<ExpiredSessionFenceInbox>, SessionFenceRelayError> {
    valid_timeout(timeout)?;
    if tenant_id.as_bytes() == &[0; 16] || !(1..=64).contains(&limit) {
        return Err(SessionFenceRelayError::InvalidRequest);
    }
    tokio::time::timeout(
        timeout,
        store::expired(pool, authority, node, tenant_id, limit),
    )
    .await
    .unwrap_or(Err(SessionFenceRelayError::Unknown))
}

/// Settle one broker delivery only after the corresponding durable inbox
/// transition. Conflicts and unknown results are deliberately left unacked.
pub async fn consume_session_fence_broker_delivery(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    attempt: &SessionFenceInboxAttempt,
    delivery: SessionFenceBrokerDelivery,
    invalidator: &impl SessionFenceInvalidator,
    timeout: Duration,
) -> Result<SessionFenceInboxOutcome, SessionFenceRelayError> {
    valid_timeout(timeout)?;
    if delivery.message_id() != Some(attempt.message_id.to_string().as_str()) {
        return Err(SessionFenceRelayError::Conflict);
    }
    tokio::time::timeout(timeout, async {
        let result = apply_session_fence_delivery(
            pool,
            authority,
            attempt,
            delivery.bytes(),
            invalidator,
            timeout,
        )
        .await?;
        match result {
            SessionFenceInboxOutcome::AckReady => delivery.ack().await,
            SessionFenceInboxOutcome::Retry => delivery.nack(true).await,
            SessionFenceInboxOutcome::Quarantined => delivery.nack(false).await,
        }
        .map_err(|_| SessionFenceRelayError::Unknown)?;
        Ok(result)
    })
    .await
    .unwrap_or(Err(SessionFenceRelayError::Unknown))
}
