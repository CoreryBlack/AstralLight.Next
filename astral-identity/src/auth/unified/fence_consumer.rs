//! Node-side application of committed session fences.
//!
//! The consumer records a durable per-node inbox receipt before acknowledging
//! the broker and applies only a bounded, memory-only revocation accelerator.
//! It never turns a message into authorization, never advances a watermark, and
//! never replaces the strict authority read performed by token consumers.

use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use astral_db::UnifiedDatabaseAuthority;
use astral_mq::{
    config::NodeIdentity,
    unified_session_fence::{
        LapinSessionFenceSubscription, SessionFenceKind, UnifiedSessionFence,
        UnifiedSessionFencePayload,
    },
};
use astral_types::unified_authorization::AuthorizationId;
use async_trait::async_trait;
use sqlx::MySqlPool;
use tokio::{sync::watch, task::JoinHandle};
use uuid::Uuid;

use super::{
    apply_session_fence_delivery, fence_relay::recover_expired_session_fence_delivery,
    inspect_session_fence_inbox, SessionFenceApplyError, SessionFenceInboxAttempt,
    SessionFenceInboxObservation, SessionFenceInboxOutcome, SessionFenceInvalidator,
    SessionFenceRelayError,
};

const DEFAULT_CAPACITY: usize = 4096;
const REVOCATION_CACHE_TTL: Duration = Duration::from_secs(300);
const LEASE_TTL: Duration = Duration::from_secs(30);
const JOIN_DEADLINE: Duration = Duration::from_secs(35);
const DELIVERY_DEADLINE: Duration = Duration::from_secs(120);
const PROCESSING_POLL: Duration = Duration::from_secs(5);
const MAX_OBSERVATIONS: usize = 24;

/// Bounded, process-local deny acceleration for sessions whose logout fence
/// has been applied. Absence is never proof that a session is active; callers
/// must still read the authoritative session. A false positive only denies.
pub struct RevokedSessionSet {
    capacity: usize,
    ttl: Duration,
    inner: Mutex<RevokedInner>,
}

struct RevokedInner {
    order: VecDeque<(AuthorizationId, Instant)>,
    ids: HashSet<AuthorizationId>,
}

impl RevokedInner {
    fn prune(&mut self, now: Instant, ttl: Duration) {
        while self
            .order
            .front()
            .is_some_and(|(_, inserted)| now.saturating_duration_since(*inserted) >= ttl)
        {
            if let Some((expired, _)) = self.order.pop_front() {
                self.ids.remove(&expired);
            }
        }
    }
}

impl RevokedSessionSet {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl: REVOCATION_CACHE_TTL,
            inner: Mutex::new(RevokedInner {
                order: VecDeque::new(),
                ids: HashSet::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, RevokedInner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn insert(&self, session_id: AuthorizationId) {
        if session_id.as_bytes() == &[0; 16] {
            return;
        }
        let mut inner = self.lock();
        // Sample while holding the lock so FIFO timestamps remain ordered
        // even if concurrent callers are scheduled in a different order.
        let now = Instant::now();
        self.insert_locked(&mut inner, session_id, now);
    }

    fn insert_locked(&self, inner: &mut RevokedInner, session_id: AuthorizationId, now: Instant) {
        inner.prune(now, self.ttl);
        if !inner.ids.insert(session_id) {
            return;
        }
        inner.order.push_back((session_id, now));
        while inner.order.len() > self.capacity {
            if let Some((oldest, _)) = inner.order.pop_front() {
                inner.ids.remove(&oldest);
            }
        }
    }

    pub fn contains(&self, session_id: AuthorizationId) -> bool {
        let mut inner = self.lock();
        inner.prune(Instant::now(), self.ttl);
        inner.ids.contains(&session_id)
    }

    pub fn len(&self) -> usize {
        let mut inner = self.lock();
        inner.prune(Instant::now(), self.ttl);
        inner.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[async_trait]
impl SessionFenceInvalidator for RevokedSessionSet {
    async fn invalidate(
        &self,
        payload: &UnifiedSessionFencePayload,
    ) -> Result<(), SessionFenceApplyError> {
        if payload.kind == SessionFenceKind::Logout {
            self.insert(payload.session_id);
        }
        Ok(())
    }
}

/// Owned consumer lifecycle. A broker delivery is acknowledged only after the
/// durable inbox transition; shutdown closes the channel so unacknowledged
/// deliveries requeue.
pub struct SessionFenceConsumerWorker {
    stop: watch::Sender<bool>,
    join: Option<JoinHandle<Result<(), String>>>,
    terminal_error: Option<String>,
}

impl SessionFenceConsumerWorker {
    pub async fn start(
        pool: MySqlPool,
        authority: UnifiedDatabaseAuthority,
        connection: Arc<lapin::Connection>,
        node: NodeIdentity,
        invalidator: Arc<RevokedSessionSet>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let subscription = LapinSessionFenceSubscription::connect(&connection, &node, 1)
            .await
            .map_err(|error| format!("session fence subscription unavailable: {error}"))?;
        let (stop, stop_rx) = watch::channel(false);
        let join = tokio::spawn(run_loop(
            pool,
            authority,
            node,
            invalidator,
            subscription,
            stop_rx,
            timeout,
        ));
        Ok(Self {
            stop,
            join: Some(join),
            terminal_error: None,
        })
    }

    pub async fn wait_unexpected_exit(&mut self) -> String {
        let Some(join) = self.join.as_mut() else {
            return self
                .terminal_error
                .clone()
                .unwrap_or_else(|| "session fence consumer owner missing".into());
        };
        let outcome = join.await;
        self.join.take();
        let reason = match outcome {
            Ok(Ok(())) => "session fence consumer stopped unexpectedly".to_owned(),
            Ok(Err(reason)) => reason,
            Err(_) => "session fence consumer task failed".to_owned(),
        };
        self.terminal_error = Some(reason.clone());
        reason
    }

    pub async fn shutdown_join(mut self) -> Result<(), String> {
        let _ = self.stop.send(true);
        let Some(join) = self.join.as_mut() else {
            return Err(self
                .terminal_error
                .clone()
                .unwrap_or_else(|| "session fence consumer owner missing".into()));
        };
        let result = match tokio::time::timeout(JOIN_DEADLINE, &mut *join).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(reason))) => Err(reason),
            Ok(Err(_)) => Err("session fence consumer task failed".to_owned()),
            Err(_) => {
                join.abort();
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut *join).await;
                Err("session fence consumer shutdown timed out; outcome unknown".to_owned())
            }
        };
        self.join.take();
        result
    }
}

impl Drop for SessionFenceConsumerWorker {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

async fn run_loop(
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    node: NodeIdentity,
    invalidator: Arc<RevokedSessionSet>,
    mut subscription: LapinSessionFenceSubscription,
    mut stop: watch::Receiver<bool>,
    timeout: Duration,
) -> Result<(), String> {
    loop {
        if *stop.borrow() {
            break;
        }
        let next = tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
                continue;
            }
            next = subscription.next_delivery() => next,
        };
        let Some(delivery) = next else {
            let _ = subscription.close().await;
            return Err("session fence subscription closed".into());
        };
        let delivery = match delivery {
            Ok(delivery) => delivery,
            Err(error) => {
                let _ = subscription.close().await;
                return Err(format!("session fence delivery failed: {error}"));
            }
        };
        let handled = tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
                continue;
            }
            result = handle_delivery(&pool, &authority, &node, &invalidator, delivery, timeout) => result,
        };
        if let Err(error) = handled {
            let _ = subscription.close().await;
            return Err(error);
        }
    }
    subscription
        .close()
        .await
        .map_err(|error| format!("session fence subscription close failed: {error}"))
}

async fn handle_delivery(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    invalidator: &Arc<RevokedSessionSet>,
    delivery: astral_mq::unified_session_fence::SessionFenceBrokerDelivery,
    timeout: Duration,
) -> Result<(), String> {
    let wire = delivery.bytes().to_vec();
    let event = match UnifiedSessionFence::decode(&wire) {
        Ok(event) => event,
        Err(_) => {
            return delivery
                .nack(false)
                .await
                .map_err(|error| format!("invalid session fence settlement failed: {error}"));
        }
    };
    let message_id = match event.operation_id() {
        Ok(operation) => operation,
        Err(_) => {
            return delivery
                .nack(false)
                .await
                .map_err(|error| format!("invalid session fence settlement failed: {error}"));
        }
    };
    if delivery.message_id() != Some(message_id.to_string().as_str()) {
        return delivery
            .nack(false)
            .await
            .map_err(|error| format!("invalid session fence settlement failed: {error}"));
    }
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        DELIVERY_DEADLINE,
        reconcile_delivery(pool, authority, node, invalidator, &event, &wire, timeout),
    )
    .await;
    metrics::histogram!("astral_unified_session_fence_delivery_seconds")
        .record(started.elapsed().as_secs_f64());
    let outcome =
        outcome.map_err(|_| "session fence delivery reconciliation timed out".to_owned())??;
    match outcome {
        SessionFenceInboxOutcome::AckReady => delivery
            .ack()
            .await
            .map_err(|error| format!("session fence acknowledgement failed: {error}")),
        SessionFenceInboxOutcome::Quarantined => delivery
            .nack(false)
            .await
            .map_err(|error| format!("session fence quarantine settlement failed: {error}")),
        SessionFenceInboxOutcome::Retry => Err("session fence retry was not reconciled".into()),
    }
}

async fn reconcile_delivery(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    node: &NodeIdentity,
    invalidator: &Arc<RevokedSessionSet>,
    event: &UnifiedSessionFence,
    wire: &[u8],
    timeout: Duration,
) -> Result<SessionFenceInboxOutcome, String> {
    let message_id = event
        .operation_id()
        .map_err(|_| "invalid session fence operation".to_owned())?;
    let tenant = event.payload().target_tenant_id;
    let mut attempted = false;
    for observation in 1..=MAX_OBSERVATIONS {
        let state = inspect_session_fence_inbox(pool, authority, node, wire, timeout)
            .await
            .map_err(|_| "session fence receipt observation failed".to_owned())?;
        tracing::debug!(%message_id, observation, ?state, "session fence receipt observed");
        let generation = match state {
            SessionFenceInboxObservation::Applied => return Ok(SessionFenceInboxOutcome::AckReady),
            SessionFenceInboxObservation::Quarantined => {
                return Ok(SessionFenceInboxOutcome::Quarantined);
            }
            SessionFenceInboxObservation::NotSeen if attempted => {
                return Err("session fence attempt outcome remains unknown".into());
            }
            SessionFenceInboxObservation::NotSeen => 0,
            SessionFenceInboxObservation::Pending { generation } => generation,
            SessionFenceInboxObservation::Processing { expired: false, .. } => {
                tokio::time::sleep(PROCESSING_POLL).await;
                continue;
            }
            SessionFenceInboxObservation::Processing { expired: true, .. } => {
                match recover_expired_session_fence_delivery(pool, authority, node, wire, timeout)
                    .await
                {
                    Ok(SessionFenceInboxOutcome::AckReady) => {
                        return Ok(SessionFenceInboxOutcome::AckReady);
                    }
                    Ok(SessionFenceInboxOutcome::Quarantined) => {
                        return Ok(SessionFenceInboxOutcome::Quarantined);
                    }
                    Ok(SessionFenceInboxOutcome::Retry)
                    | Err(SessionFenceRelayError::Busy | SessionFenceRelayError::Stale)
                    | Err(SessionFenceRelayError::Unknown) => continue,
                    Err(_) => return Err("session fence recovery could not be verified".into()),
                }
            }
        };
        let attempt = SessionFenceInboxAttempt::new(
            node.clone(),
            message_id,
            tenant,
            generation,
            AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            format!("{}-{}", node.node(), Uuid::new_v4().simple()).into_bytes(),
            LEASE_TTL,
        )
        .map_err(|_| "session fence claim is invalid".to_owned())?;
        attempted = true;
        match apply_session_fence_delivery(
            pool,
            authority,
            &attempt,
            wire,
            invalidator.as_ref(),
            timeout,
        )
        .await
        {
            Ok(SessionFenceInboxOutcome::AckReady) => {
                return Ok(SessionFenceInboxOutcome::AckReady);
            }
            Ok(SessionFenceInboxOutcome::Quarantined) => {
                return Ok(SessionFenceInboxOutcome::Quarantined);
            }
            Ok(SessionFenceInboxOutcome::Retry)
            | Err(SessionFenceRelayError::Busy | SessionFenceRelayError::Stale)
            | Err(SessionFenceRelayError::Unknown) => {}
            Err(_) => return Err("session fence claim could not be verified".into()),
        }
    }
    Err("session fence observation budget exhausted".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: u8) -> AuthorizationId {
        AuthorizationId::from_bytes([value; 16])
    }

    #[test]
    fn revocation_set_expires_and_duplicate_does_not_extend_ttl() {
        let set = RevokedSessionSet::new(2);
        let start = Instant::now();
        let mut inner = set.lock();
        set.insert_locked(&mut inner, id(1), start);
        set.insert_locked(&mut inner, id(1), start + Duration::from_secs(299));
        set.insert_locked(&mut inner, id(2), start + Duration::from_secs(299));

        inner.prune(start + Duration::from_secs(300), set.ttl);
        assert!(!inner.ids.contains(&id(1)));
        assert!(inner.ids.contains(&id(2)));
        assert_eq!(inner.order.len(), 1);
        inner.prune(start + Duration::from_secs(599), set.ttl);
        assert!(inner.ids.is_empty());
        assert!(inner.order.is_empty());
    }

    #[tokio::test]
    async fn revocation_set_is_bounded_and_only_logout_invalidates() {
        let set = RevokedSessionSet::new(2);
        let mut payload = UnifiedSessionFencePayload {
            kind: SessionFenceKind::SessionRefresh,
            user_id: id(1),
            identity_card_id: id(2),
            session_id: id(3),
            family_id: id(4),
            previous_user_card_id: id(5),
            previous_tenant_id: id(6),
            target_user_card_id: id(5),
            target_tenant_id: id(6),
            previous_session_version: 1,
            session_version: 2,
            previous_session_epoch: 1,
            session_epoch: 2,
        };
        set.invalidate(&payload).await.unwrap();
        assert!(!set.contains(id(3)));
        payload.kind = SessionFenceKind::Logout;
        set.invalidate(&payload).await.unwrap();
        assert!(set.contains(id(3)));
        set.insert(id(7));
        set.insert(id(8));
        assert_eq!(set.len(), 2);
        assert!(!set.contains(id(3)));
        assert!(set.contains(id(7)) && set.contains(id(8)));
    }
}
