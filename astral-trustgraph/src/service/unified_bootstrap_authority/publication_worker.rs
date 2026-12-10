//! Bounded worker for signed, already committed unified governance changes.

use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use astral_db::{
    unified_publication::{
        commit_unified_publication, prepare_authorized_unified_publication,
        reconcile_unified_publication, DynamicCardBootstrapError, DynamicRuleSetBootstrapError,
        PreparedPublication, PublicationReadBudget, PublicationWriteBudget, PublicationWriteError,
    },
    unified_publication_lease::{
        claim_publication_lease, reconcile_publication_lease, release_publication_lease,
        PublicationLeaseError, PublicationLeaseGrant, PublicationLeaseRequest,
    },
    unified_publication_pending::{scan_pending_publications, PendingPublicationCursor},
};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationScope, PublicationScopeKind,
};
use futures_util::FutureExt;
use tokio::{sync::watch, task::JoinHandle};
use uuid::Uuid;

use super::{scope_key, ScopeKey, UnifiedBootstrapSelfAuthority};

const PAGE_SIZE: usize = 8;
const MAX_UNCERTAIN: usize = 64;
const MAX_RECONCILE_ATTEMPTS: u8 = 3;
const POLL_INTERVAL: Duration = Duration::from_secs(3);

enum Pending {
    Claim {
        request: PublicationLeaseRequest,
        prepared: PreparedPublication,
        attempts: u8,
    },
    Publication {
        prepared: PreparedPublication,
        attempts: u8,
    },
    Blocked,
}

enum AnchorError {
    Unknown,
    Conflict,
    Unowned,
}

impl From<DynamicCardBootstrapError> for AnchorError {
    fn from(value: DynamicCardBootstrapError) -> Self {
        match value {
            DynamicCardBootstrapError::Unknown => Self::Unknown,
            DynamicCardBootstrapError::Conflict => Self::Conflict,
            DynamicCardBootstrapError::Missing | DynamicCardBootstrapError::Invalid => {
                Self::Unowned
            }
        }
    }
}

impl From<DynamicRuleSetBootstrapError> for AnchorError {
    fn from(value: DynamicRuleSetBootstrapError) -> Self {
        match value {
            DynamicRuleSetBootstrapError::Unknown => Self::Unknown,
            DynamicRuleSetBootstrapError::Conflict => Self::Conflict,
            DynamicRuleSetBootstrapError::Missing | DynamicRuleSetBootstrapError::Invalid => {
                Self::Unowned
            }
        }
    }
}

/// An owned worker loop. UNKNOWN results retain their exact claim or plan for
/// bounded reconciliation; they are never blindly replayed in this process.
pub struct UnifiedPublicationRunner {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    cursor: Option<PendingPublicationCursor>,
    pending: BTreeMap<ScopeKey, Pending>,
    stopping: Arc<AtomicBool>,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct UnifiedPublicationTick {
    pub scanned: usize,
    pub published: usize,
    pub pending: usize,
    pub blocked: usize,
}

impl UnifiedPublicationRunner {
    pub fn new(authority: Arc<UnifiedBootstrapSelfAuthority>) -> Self {
        Self {
            authority,
            cursor: None,
            pending: BTreeMap::new(),
            stopping: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Re-open the bounded reconciliation budget only after an operator has
    /// investigated the exact scope. This never changes durable state itself.
    pub fn resume_after_intervention(&mut self, scope: PublicationScope) -> bool {
        let key = scope_key(scope);
        match self.pending.get_mut(&key) {
            Some(Pending::Claim { attempts, .. } | Pending::Publication { attempts, .. })
                if *attempts >= MAX_RECONCILE_ATTEMPTS =>
            {
                *attempts = 0;
                true
            }
            Some(Pending::Blocked) => {
                self.pending.remove(&key);
                true
            }
            _ => false,
        }
    }

    fn budget(&self) -> Result<PublicationWriteBudget, PublicationWriteError> {
        let limits = self.authority.limits;
        let read = PublicationReadBudget::new(
            limits.max_revisions,
            limits.max_events,
            limits.max_batches,
            limits.max_batch_items,
            limits.timeout,
        )
        .map_err(|_| PublicationWriteError::InvalidRequest)?;
        PublicationWriteBudget::new(read, limits.max_bindings, limits.timeout)
    }

    /// One bounded page and at most one reconciliation of each uncertain
    /// local attempt. The caller must retain this runner across ticks.
    pub async fn run_once(&mut self) -> Result<UnifiedPublicationTick, PublicationWriteError> {
        let mut report = UnifiedPublicationTick::default();
        let pending_keys: Vec<_> = self.pending.keys().copied().collect();
        for key in pending_keys {
            if self.stopping.load(Ordering::Acquire) {
                break;
            }
            if let Some(pending) = self.pending.remove(&key) {
                self.reconcile(key, pending, &mut report).await;
            }
        }
        if self.stopping.load(Ordering::Acquire) {
            return Ok(self.report(report));
        }
        let page = scan_pending_publications(
            &self.authority.pool,
            &self.authority.database,
            self.cursor.as_ref(),
            NonZeroUsize::new(PAGE_SIZE).expect("nonzero page size"),
            self.authority.limits.timeout,
        )
        .await
        .map_err(|_| PublicationWriteError::Unknown)?;
        self.cursor = page.next;
        report.scanned = page.scopes.len();
        for scope in page.scopes {
            if self.stopping.load(Ordering::Acquire) {
                break;
            }
            let key = scope_key(scope);
            if self.pending.contains_key(&key) {
                continue;
            }
            if self.pending.len() >= MAX_UNCERTAIN {
                break;
            }
            self.start_scope(scope, &mut report).await;
        }
        Ok(self.report(report))
    }

    fn report(&self, mut report: UnifiedPublicationTick) -> UnifiedPublicationTick {
        report.pending = self.pending.len();
        report.blocked = self
            .pending
            .values()
            .filter(|item| match item {
                Pending::Blocked => true,
                Pending::Claim { attempts, .. } | Pending::Publication { attempts, .. } => {
                    *attempts >= MAX_RECONCILE_ATTEMPTS
                }
            })
            .count();
        report
    }

    async fn start_scope(&mut self, scope: PublicationScope, report: &mut UnifiedPublicationTick) {
        let key = scope_key(scope);
        let anchor = match self.authority.anchors.get(&key) {
            Some(anchor) => anchor.clone(),
            None => {
                let resolved = match scope.kind {
                    PublicationScopeKind::CardBindings => self
                        .authority
                        .resolve_card_anchor(scope)
                        .await
                        .map_err(AnchorError::from),
                    PublicationScopeKind::SharedRuleSet => self
                        .authority
                        .resolve_rule_set_anchor(scope)
                        .await
                        .map_err(AnchorError::from),
                };
                match resolved {
                    Ok(anchor) => anchor,
                    Err(AnchorError::Unknown) => return,
                    Err(AnchorError::Conflict) => {
                        self.pending.insert(key, Pending::Blocked);
                        return;
                    }
                    Err(AnchorError::Unowned) => {
                        metrics::counter!("astral_unified_publication_unowned_scope_scans_total")
                            .increment(1);
                        return;
                    }
                }
            }
        };
        let Ok(verifier) = self.authority.governance_admission_verifier() else {
            self.pending.insert(key, Pending::Blocked);
            return;
        };
        let Ok(budget) = self.budget() else {
            self.pending.insert(key, Pending::Blocked);
            return;
        };
        let prepared = match prepare_authorized_unified_publication(
            &self.authority.pool,
            &self.authority.database,
            &anchor,
            budget,
            &verifier,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(PublicationWriteError::NoChanges | PublicationWriteError::Stale) => return,
            Err(PublicationWriteError::Unknown) => return, // read-only; a later scan is safe
            Err(error) => {
                tracing::error!(?error, tenant_id = %scope.tenant_id, aggregate_id = %scope.aggregate_id,
                    "unified publication input requires intervention");
                self.pending.insert(key, Pending::Blocked);
                return;
            }
        };
        if self.stopping.load(Ordering::Acquire) {
            return;
        }
        let request = match PublicationLeaseRequest::new(
            scope,
            self.authority.database.server_id(),
            self.authority.database.database_name().into(),
            self.authority.instance_id.as_bytes().to_vec(),
            AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            Duration::from_secs(60),
        ) {
            Ok(request) => request,
            Err(_) => {
                self.pending.insert(key, Pending::Blocked);
                return;
            }
        };
        match claim_publication_lease(
            &self.authority.pool,
            &request,
            self.authority.limits.timeout,
        )
        .await
        {
            Ok(grant) => self.commit(key, prepared, grant, report).await,
            Err(PublicationLeaseError::Busy | PublicationLeaseError::Stale) => {}
            Err(PublicationLeaseError::Unknown) => {
                self.pending.insert(
                    key,
                    Pending::Claim {
                        request,
                        prepared,
                        attempts: 0,
                    },
                );
            }
            Err(error) => {
                tracing::error!(?error, tenant_id = %key.1, aggregate_id = %key.2,
                    operation_id = %prepared.plan().last_operation_id,
                    "unified publication lease requires intervention");
                self.pending.insert(key, Pending::Blocked);
            }
        }
    }

    async fn commit(
        &mut self,
        key: ScopeKey,
        prepared: PreparedPublication,
        grant: PublicationLeaseGrant,
        report: &mut UnifiedPublicationTick,
    ) {
        if self.stopping.load(Ordering::Acquire) {
            return;
        }
        let release = match commit_unified_publication(
            &self.authority.pool,
            &grant,
            &prepared,
            self.authority.limits.timeout,
        )
        .await
        {
            Ok(_) => {
                report.published += 1;
                true
            }
            Err(PublicationWriteError::Stale | PublicationWriteError::NoChanges) => true,
            Err(PublicationWriteError::Unknown) => {
                self.pending.insert(
                    key,
                    Pending::Publication {
                        prepared,
                        attempts: 0,
                    },
                );
                false
            }
            Err(error) => {
                tracing::error!(?error, tenant_id = %key.1, aggregate_id = %key.2,
                    operation_id = %prepared.plan().last_operation_id,
                    "unified publication commit requires intervention");
                self.pending.insert(key, Pending::Blocked);
                true
            }
        };
        // Release is a separate fenced operation. UNKNOWN is not retried;
        // expiry still prevents stale ownership from publishing later.
        if release && !self.stopping.load(Ordering::Acquire) {
            let _ = release_publication_lease(
                &self.authority.pool,
                &grant,
                self.authority.limits.timeout,
            )
            .await;
        }
    }

    async fn reconcile(
        &mut self,
        key: ScopeKey,
        pending: Pending,
        report: &mut UnifiedPublicationTick,
    ) {
        match pending {
            Pending::Blocked => {
                self.pending.insert(key, Pending::Blocked);
            }
            Pending::Claim {
                request,
                prepared,
                attempts,
            } => {
                if attempts >= MAX_RECONCILE_ATTEMPTS {
                    self.pending.insert(
                        key,
                        Pending::Claim {
                            request,
                            prepared,
                            attempts,
                        },
                    );
                    return;
                }
                match reconcile_publication_lease(
                    &self.authority.pool,
                    &request,
                    self.authority.limits.timeout,
                )
                .await
                {
                    Ok(grant) => self.commit(key, prepared, grant, report).await,
                    Err(PublicationLeaseError::Stale) => {}
                    Err(PublicationLeaseError::Unknown) => {
                        if attempts + 1 == MAX_RECONCILE_ATTEMPTS {
                            tracing::error!(tenant_id = %key.1, aggregate_id = %key.2,
                                operation_id = %prepared.plan().last_operation_id,
                                "unified publication claim reconciliation budget exhausted");
                        }
                        self.pending.insert(
                            key,
                            Pending::Claim {
                                request,
                                prepared,
                                attempts: attempts + 1,
                            },
                        );
                    }
                    Err(error) => {
                        tracing::error!(
                            ?error,
                            tenant_id = %key.1,
                            aggregate_id = %key.2,
                            operation_id = %prepared.plan().last_operation_id,
                            "unified publication claim outcome needs intervention"
                        );
                        self.pending.insert(
                            key,
                            Pending::Claim {
                                request,
                                prepared,
                                attempts: MAX_RECONCILE_ATTEMPTS,
                            },
                        );
                    }
                }
            }
            Pending::Publication { prepared, attempts } => {
                if attempts >= MAX_RECONCILE_ATTEMPTS {
                    self.pending
                        .insert(key, Pending::Publication { prepared, attempts });
                    return;
                }
                match reconcile_unified_publication(
                    &self.authority.pool,
                    &prepared,
                    self.authority.limits.timeout,
                )
                .await
                {
                    Ok(_) => report.published += 1,
                    Err(PublicationWriteError::Unknown) => {
                        if attempts + 1 == MAX_RECONCILE_ATTEMPTS {
                            tracing::error!(tenant_id = %key.1, aggregate_id = %key.2,
                                operation_id = %prepared.plan().last_operation_id,
                                "unified publication reconciliation budget exhausted");
                        }
                        self.pending.insert(
                            key,
                            Pending::Publication {
                                prepared,
                                attempts: attempts + 1,
                            },
                        );
                    }
                    Err(error) => {
                        tracing::error!(?error, tenant_id = %key.1, aggregate_id = %key.2,
                            operation_id = %prepared.plan().last_operation_id,
                            "unified publication result needs intervention");
                        self.pending.insert(
                            key,
                            Pending::Publication {
                                prepared,
                                attempts: MAX_RECONCILE_ATTEMPTS,
                            },
                        );
                    }
                }
            }
        }
    }
}

/// Owner handle retained until the worker has stopped or its shutdown fails.
pub struct UnifiedPublicationWorker {
    stop: watch::Sender<bool>,
    stopping: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
    terminal_error: Option<&'static str>,
}

struct WorkerLiveness(Arc<AtomicBool>);

impl Drop for WorkerLiveness {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
        metrics::gauge!("astral_unified_publication_worker_ready").set(0.0);
        metrics::gauge!("astral_unified_publication_worker_alive").set(0.0);
    }
}

impl UnifiedPublicationWorker {
    pub fn start(authority: Arc<UnifiedBootstrapSelfAuthority>) -> Self {
        let mut runner = UnifiedPublicationRunner::new(authority);
        let stopping = runner.stopping.clone();
        let ready = Arc::new(AtomicBool::new(false));
        let task_ready = ready.clone();
        let (stop, mut receiver) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _liveness = WorkerLiveness(task_ready.clone());
            metrics::gauge!("astral_unified_publication_worker_alive").set(1.0);
            let result = std::panic::AssertUnwindSafe(async {
            loop {
                if *receiver.borrow() {
                    break;
                }
                match runner.run_once().await {
                    Ok(report) => {
                        task_ready.store(report.pending == 0, Ordering::Release);
                        metrics::gauge!("astral_unified_publication_worker_ready")
                            .set(if report.pending == 0 { 1.0 } else { 0.0 });
                        metrics::gauge!("astral_unified_publication_worker_pending")
                            .set(report.pending as f64);
                        metrics::gauge!("astral_unified_publication_worker_blocked")
                            .set(report.blocked as f64);
                        metrics::counter!("astral_unified_publication_worker_published_total")
                            .increment(report.published as u64);
                    }
                    Err(error) => {
                        task_ready.store(false, Ordering::Release);
                        metrics::gauge!("astral_unified_publication_worker_ready").set(0.0);
                        tracing::error!(?error, "unified publication worker scan failed");
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(POLL_INTERVAL) => {},
                    changed = receiver.changed() => { if changed.is_err() || *receiver.borrow() { break; } }
                }
            }
            }).catch_unwind().await;
            tracing::info!(
                pending = runner.pending.len(),
                "unified publication worker stopped; leases expire or are reconciled on restart"
            );
            if result.is_err() {
                panic!("unified publication worker panicked; publication state requires reconciliation");
            }
        });
        Self {
            stop,
            stopping,
            ready,
            task: Some(task),
            terminal_error: None,
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Cancellation while waiting leaves the join handle owned by this worker.
    pub(crate) async fn wait_unexpected_exit(&mut self) -> &'static str {
        let Some(task) = self.task.as_mut() else {
            return self
                .terminal_error
                .unwrap_or("unified publication worker missing");
        };
        let result = task.await;
        self.task.take();
        let reason = match result {
            Ok(()) => "unified publication worker stopped unexpectedly",
            Err(_) => "unified publication worker failed",
        };
        self.terminal_error = Some(reason);
        reason
    }

    pub async fn shutdown(mut self, timeout: Duration) -> Result<(), &'static str> {
        let already_finished = self.task.as_ref().is_some_and(JoinHandle::is_finished);
        self.stopping.store(true, Ordering::Release);
        let _ = self.stop.send(true);
        let Some(task) = self.task.as_mut() else {
            return Err(self
                .terminal_error
                .unwrap_or("unified publication worker missing"));
        };
        let result = match tokio::time::timeout(timeout, &mut *task).await {
            Ok(Ok(())) if !already_finished => Ok(()),
            Ok(Ok(())) => Err("unified publication worker stopped unexpectedly"),
            Ok(Err(_)) => Err("unified publication worker failed"),
            Err(_) => {
                task.abort();
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut *task).await;
                Err("unified publication worker shutdown timed out; outcome unknown")
            }
        };
        self.task.take();
        result
    }
}

impl Drop for UnifiedPublicationWorker {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        let _ = self.stop.send(true);
        if let Some(task) = self.task.as_ref() {
            task.abort();
        }
    }
}

#[cfg(test)]
#[path = "publication_worker/lifecycle_tests.rs"]
mod lifecycle_tests;
