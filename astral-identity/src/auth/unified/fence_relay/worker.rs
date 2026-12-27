//! Bounded, restart-recoverable dispatch of already committed session fences.
//!
//! A tick only discovers existing source mutations. Broker admission never
//! proves node application or authorization. UNKNOWN attempts retain their
//! exact lease identity and SENDING is never automatically republished.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use astral_db::UnifiedDatabaseAuthority;
use astral_mq::unified_session_fence::SessionFenceTransport;
use astral_types::unified_authorization::AuthorizationId;
use sqlx::{Connection, MySqlPool, Row};
use uuid::Uuid;

use super::{
    dispatch_session_fence, expire_session_fence_attempt, list_expired_session_fences,
    list_pending_session_fences, reconcile_session_fence_attempt, resume_session_fence,
    SessionFenceAttempt, SessionFenceDelivery, SessionFenceRelayError,
};

const TENANT_PAGE_SIZE: u16 = 4;
const MESSAGES_PER_TENANT: u16 = 8;
const MAX_UNCERTAIN: usize = 64;
const MAX_RECONCILIATIONS: u8 = 3;
const MAX_RECONCILIATIONS_PER_TICK: usize = 4;
const MAX_SENDING_WAIT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
enum PendingKind {
    Dispatch,
    Expire,
    Sending,
    Blocked,
}

struct PendingAttempt {
    attempt: SessionFenceAttempt,
    kind: PendingKind,
    reconciliations: u8,
    started: Instant,
}

/// One bounded tick's observations, not a proof of node coverage.
#[derive(Clone, Copy, Debug, Default)]
pub struct SessionFenceRelayTick {
    pub tenants_scanned: usize,
    pub more: bool,
    pub discovered: usize,
    pub broker_confirmed: usize,
    pub uncertain: usize,
    pub blocked: usize,
    pub durable_blocked: bool,
}

/// This owner retains ambiguous attempt identities across ticks. A new process
/// recovers committed leases from the writer; it must never assume a missing
/// in-memory attempt proves that broker delivery did not happen.
pub struct SessionFenceRelayRunner<T: SessionFenceTransport> {
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    transport: Arc<T>,
    owner: Vec<u8>,
    lease: Duration,
    timeout: Duration,
    cursor: Option<AuthorizationId>,
    reconciliation_cursor: Option<AuthorizationId>,
    pending: BTreeMap<AuthorizationId, PendingAttempt>,
}

impl<T: SessionFenceTransport> SessionFenceRelayRunner<T> {
    pub fn new(
        pool: MySqlPool,
        authority: UnifiedDatabaseAuthority,
        transport: Arc<T>,
        owner: Vec<u8>,
        lease: Duration,
        timeout: Duration,
    ) -> Result<Self, SessionFenceRelayError> {
        if owner.is_empty()
            || owner.len() > 255
            || lease.subsec_nanos() != 0
            || !(20..=60).contains(&lease.as_secs())
            || timeout < Duration::from_secs(1)
            || timeout > Duration::from_secs(30)
        {
            return Err(SessionFenceRelayError::InvalidRequest);
        }
        Ok(Self {
            pool,
            authority,
            transport,
            owner,
            lease,
            timeout,
            cursor: None,
            reconciliation_cursor: None,
            pending: BTreeMap::new(),
        })
    }

    /// Reopen only one blocked attempt after an operator has investigated it.
    /// This does not modify durable state or authorize a broker replay.
    pub fn resume_after_intervention(&mut self, message: AuthorizationId) -> bool {
        if let Some(pending) = self.pending.get_mut(&message) {
            if matches!(pending.kind, PendingKind::Blocked) {
                pending.kind = PendingKind::Dispatch;
                pending.reconciliations = 0;
                pending.started = Instant::now();
                return true;
            }
        }
        false
    }

    /// Each call uses a fixed total budget. Attempts are registered in memory
    /// before an await, so cancellation retains their reconciliation identity.
    pub async fn run_once(&mut self) -> Result<SessionFenceRelayTick, SessionFenceRelayError> {
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, self.tick_inner())
            .await
            .unwrap_or(Err(SessionFenceRelayError::Unknown));
        metrics::histogram!("astral_unified_session_fence_worker_tick_seconds")
            .record(started.elapsed().as_secs_f64());
        let outcome = if result.is_ok() { "ok" } else { "unknown" };
        metrics::counter!("astral_unified_session_fence_worker_tick_total", "outcome" => outcome)
            .increment(1);
        result
    }

    async fn tick_inner(&mut self) -> Result<SessionFenceRelayTick, SessionFenceRelayError> {
        let mut report = SessionFenceRelayTick::default();
        let keys: Vec<_> = self.pending.keys().copied().collect();
        let start = self
            .reconciliation_cursor
            .and_then(|cursor| keys.iter().position(|key| *key > cursor))
            .unwrap_or(0);
        let reconciliation_started = Instant::now();
        let reconciliation_budget = self.timeout / 2;
        for offset in 0..keys.len().min(MAX_RECONCILIATIONS_PER_TICK) {
            let budget = reconciliation_budget.saturating_sub(reconciliation_started.elapsed());
            if budget.is_zero() {
                break;
            }
            let key = keys[(start + offset) % keys.len()];
            self.reconciliation_cursor = Some(key);
            let Some(kind) = self.pending.get(&key).map(|pending| pending.kind) else {
                continue;
            };
            if matches!(kind, PendingKind::Blocked) {
                continue;
            }
            // A locked or unavailable row must not consume the entire tick
            // repeatedly. Cancellation retains the exact original attempt.
            if tokio::time::timeout(budget, self.reconcile_local(key, &mut report))
                .await
                .is_err()
            {
                self.mark_unknown(key, kind);
                metrics::counter!("astral_unified_session_fence_reconciliation_timeout_total")
                    .increment(1);
            }
        }
        report.durable_blocked = self.has_durable_blocked().await?;
        let (tenants, next) = self.tenant_page().await?;
        // If the last page was emptied concurrently, wrap once to
        // revisit future-due work in pages preceding the cursor.
        report.more = self.cursor.is_some() || next.is_some();
        report.tenants_scanned = tenants.len();
        let mut completed_page = true;
        for tenant in tenants {
            // Advance at the tenant boundary, before any work that can be
            // cancelled. Advancing to the end of the page here would starve
            // tenants between the interrupted one and that page's end.
            self.cursor = Some(tenant);
            let expired = list_expired_session_fences(
                &self.pool,
                &self.authority,
                tenant,
                MESSAGES_PER_TENANT,
                self.timeout,
            )
            .await?;
            for item in expired {
                let attempt = item.attempt().clone();
                let key = item.message_id();
                if self.pending.contains_key(&key) {
                    continue;
                }
                if self.pending.len() >= MAX_UNCERTAIN {
                    break;
                }
                self.pending.insert(
                    key,
                    PendingAttempt {
                        attempt: attempt.clone(),
                        kind: PendingKind::Expire,
                        reconciliations: 0,
                        started: Instant::now(),
                    },
                );
                let result = expire_session_fence_attempt(
                    &self.pool,
                    &self.authority,
                    &attempt,
                    self.timeout,
                )
                .await;
                self.handle_expire(key, result);
            }
            if self.pending.len() >= MAX_UNCERTAIN {
                completed_page = false;
                break;
            }
            let due = list_pending_session_fences(
                &self.pool,
                &self.authority,
                tenant,
                MESSAGES_PER_TENANT,
                self.timeout,
            )
            .await?;
            report.discovered += due.len();
            for item in due {
                let key = item.message_id();
                if self.pending.contains_key(&key) {
                    continue;
                }
                if self.pending.len() >= MAX_UNCERTAIN {
                    completed_page = false;
                    break;
                }
                let attempt = SessionFenceAttempt::new(
                    key,
                    tenant,
                    item.generation(),
                    AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
                    self.owner.clone(),
                    self.lease,
                )?;
                self.pending.insert(
                    key,
                    PendingAttempt {
                        attempt: attempt.clone(),
                        kind: PendingKind::Dispatch,
                        reconciliations: 0,
                        started: Instant::now(),
                    },
                );
                let result = dispatch_session_fence(
                    &self.pool,
                    &self.authority,
                    &attempt,
                    self.transport.as_ref(),
                    self.timeout,
                )
                .await;
                self.handle_dispatch(key, result, &mut report);
            }
            if !completed_page {
                break;
            }
        }
        if completed_page && next.is_none() {
            self.cursor = None;
        }
        // Recheck durable terminal states after this tick's writes.
        report.durable_blocked |= self.has_durable_blocked().await?;
        report.uncertain = self.pending.len();
        report.blocked = self
            .pending
            .values()
            .filter(|pending| matches!(pending.kind, PendingKind::Blocked))
            .count();
        Ok(report)
    }

    fn mark_unknown(&mut self, key: AuthorizationId, kind: PendingKind) {
        if let Some(pending) = self.pending.get_mut(&key) {
            pending.reconciliations = pending.reconciliations.saturating_add(1);
            pending.kind = if pending.reconciliations >= MAX_RECONCILIATIONS {
                PendingKind::Blocked
            } else {
                kind
            };
        }
    }

    fn block(&mut self, key: AuthorizationId) {
        if let Some(pending) = self.pending.get_mut(&key) {
            pending.kind = PendingKind::Blocked;
        }
    }

    fn handle_expire(
        &mut self,
        key: AuthorizationId,
        result: Result<SessionFenceDelivery, SessionFenceRelayError>,
    ) {
        match result {
            Ok(SessionFenceDelivery::RetryScheduled)
            | Err(SessionFenceRelayError::Busy | SessionFenceRelayError::Stale) => {
                self.pending.remove(&key);
            }
            Ok(SessionFenceDelivery::InDoubt | SessionFenceDelivery::Quarantined) => {
                self.pending.remove(&key);
            }
            Err(SessionFenceRelayError::Unknown) => self.mark_unknown(key, PendingKind::Expire),
            _ => self.block(key),
        }
    }

    fn handle_dispatch(
        &mut self,
        key: AuthorizationId,
        result: Result<SessionFenceDelivery, SessionFenceRelayError>,
        report: &mut SessionFenceRelayTick,
    ) {
        match result {
            Ok(SessionFenceDelivery::BrokerConfirmed) => {
                self.pending.remove(&key);
                report.broker_confirmed += 1;
            }
            Ok(
                SessionFenceDelivery::RetryScheduled
                | SessionFenceDelivery::InDoubt
                | SessionFenceDelivery::Quarantined,
            )
            | Err(SessionFenceRelayError::Busy | SessionFenceRelayError::Stale) => {
                self.pending.remove(&key);
            }
            Ok(SessionFenceDelivery::Sending) => {
                if let Some(pending) = self.pending.get_mut(&key) {
                    pending.kind = PendingKind::Sending;
                }
            }
            Ok(SessionFenceDelivery::Leased) => {
                if let Some(pending) = self.pending.get_mut(&key) {
                    pending.kind = PendingKind::Dispatch;
                }
            }
            Err(SessionFenceRelayError::Unknown) => self.mark_unknown(key, PendingKind::Dispatch),
            _ => self.block(key),
        }
    }

    async fn reconcile_local(&mut self, key: AuthorizationId, report: &mut SessionFenceRelayTick) {
        let Some(pending) = self.pending.get(&key) else {
            return;
        };
        if matches!(pending.kind, PendingKind::Blocked) {
            return;
        }
        if pending.started.elapsed() > MAX_SENDING_WAIT {
            self.block(key);
            return;
        }
        let attempt = pending.attempt.clone();
        match pending.kind {
            PendingKind::Expire | PendingKind::Sending => {
                let result = expire_session_fence_attempt(
                    &self.pool,
                    &self.authority,
                    &attempt,
                    self.timeout,
                )
                .await;
                if matches!(pending.kind, PendingKind::Sending)
                    && matches!(result, Err(SessionFenceRelayError::Busy))
                {
                    return;
                }
                self.handle_expire(key, result);
            }
            PendingKind::Dispatch => {
                match reconcile_session_fence_attempt(
                    &self.pool,
                    &self.authority,
                    &attempt,
                    self.timeout,
                )
                .await
                {
                    Ok(SessionFenceDelivery::Leased) => {
                        let result = resume_session_fence(
                            &self.pool,
                            &self.authority,
                            &attempt,
                            self.transport.as_ref(),
                            self.timeout,
                        )
                        .await;
                        self.handle_dispatch(key, result, report);
                    }
                    result => self.handle_dispatch(key, result, report),
                }
            }
            PendingKind::Blocked => {}
        }
    }

    async fn tenant_page(
        &self,
    ) -> Result<(Vec<AuthorizationId>, Option<AuthorizationId>), SessionFenceRelayError> {
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        let rows = match self.cursor {
            Some(cursor) => sqlx::query(
                "SELECT DISTINCT r.target_tenant_id AS tenant_id FROM unified_auth_session_rotation_outbox o \
                 JOIN unified_auth_session_rotation r ON r.operation_id=o.operation_id \
                 WHERE o.delivery_state IN ('PENDING','LEASED','SENDING') AND r.target_tenant_id>? ORDER BY tenant_id LIMIT ?",
            )
            .bind(cursor.as_bytes().as_slice())
            .bind(i64::from(TENANT_PAGE_SIZE + 1))
            .fetch_all(&mut *tx)
            .await,
            None => {
                sqlx::query("SELECT DISTINCT r.target_tenant_id AS tenant_id FROM unified_auth_session_rotation_outbox o \
                 JOIN unified_auth_session_rotation r ON r.operation_id=o.operation_id \
                 WHERE o.delivery_state IN ('PENDING','LEASED','SENDING') ORDER BY tenant_id LIMIT ?")
                    .bind(i64::from(TENANT_PAGE_SIZE + 1))
                    .fetch_all(&mut *tx)
                    .await
            }
        }
        .map_err(|_| SessionFenceRelayError::Unknown)?;
        let mut tenants = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: Vec<u8> = row
                .try_get("tenant_id")
                .map_err(|_| SessionFenceRelayError::Unknown)?;
            let bytes: [u8; 16] = bytes
                .try_into()
                .map_err(|_| SessionFenceRelayError::Conflict)?;
            if bytes == [0; 16] {
                return Err(SessionFenceRelayError::Conflict);
            }
            tenants.push(AuthorizationId::from_bytes(bytes));
        }
        let next = if tenants.len() > usize::from(TENANT_PAGE_SIZE) {
            tenants.truncate(usize::from(TENANT_PAGE_SIZE));
            tenants.last().copied()
        } else {
            None
        };
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        tx.rollback()
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        Ok((tenants, next))
    }

    async fn has_durable_blocked(&self) -> Result<bool, SessionFenceRelayError> {
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        let blocked: i64 = sqlx::query_scalar("SELECT CAST(EXISTS(SELECT 1 FROM unified_auth_session_rotation_outbox WHERE delivery_state IN ('IN_DOUBT','QUARANTINED') LIMIT 1) AS SIGNED)")
            .fetch_one(&mut *tx).await.map_err(|_| SessionFenceRelayError::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        tx.rollback()
            .await
            .map_err(|_| SessionFenceRelayError::Unknown)?;
        match blocked {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(SessionFenceRelayError::Conflict),
        }
    }
}
