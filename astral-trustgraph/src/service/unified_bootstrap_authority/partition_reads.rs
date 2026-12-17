//! One task owns directory publication. HTTP readers never acquire its locks.
//! Only authenticated, typed reads enter this bounded directory.
use super::rule_set_read::PreparedDetail;
use super::{
    capture_bound_unified_snapshot_at_database_time, BoundUnifiedRequest,
    UnifiedBootstrapSelfAuthority as Authority, UnifiedPolicyRepositoryError as Error,
};
use crate::service::unified_governance_fence_node::GovernanceFenceNode;
use astral_common::unified_gateway::VerifiedUnifiedGatewayContext;
use astral_db::unified_governance_fence::SessionFenceVerifier;
use astral_db::unified_partition_lease::{
    coordinate_partition, LeaseError, PartitionFences, PartitionLease, PartitionMember,
};
use astral_types::unified_authorization::AuthorizationId as Id;
use policy_engine::UnifiedMemoryReadSlot as Slot;
use std::{
    collections::VecDeque,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

mod admission;
mod directory;
mod loading;
#[cfg(test)]
mod tests;
pub(super) use admission::Reads;
use admission::{Input, Job};
use directory::Directory;

const MAX_TENANTS: usize = 128;
const MAX_PER_TENANT: usize = 32;
const QUEUE: usize = 64;
const REFRESH: Duration = Duration::from_secs(2);
const LOAD_BUDGET: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Context,
    Collection,
    Detail(Id),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    tenant: Id,
    card: Id,
    session: Id,
    token: Id,
    target: Target,
}

impl Key {
    fn new(gateway: &VerifiedUnifiedGatewayContext, target: Target) -> Self {
        let c = gateway.context();
        Self {
            tenant: c.identity.tenant_id,
            card: c.identity.user_card_id,
            session: c.session_id,
            token: c.token_id,
            target,
        }
    }
}

enum Payload {
    Context,
    Collection(NonZeroU64),
    Detail(Arc<PreparedDetail>),
}

struct Loaded {
    slot: Arc<Slot>,
    lease: Option<PartitionLease>,
    payload: Payload,
}

impl Loaded {
    fn matches(&self, key: Key) -> bool {
        match (key.target, &self.payload) {
            (Target::Context, Payload::Context) | (Target::Collection, Payload::Collection(_)) => {
                true
            }
            (Target::Detail(id), Payload::Detail(detail)) => detail.matches(key.tenant, id),
            _ => false,
        }
    }
}

fn same_term(a: PartitionLease, b: PartitionLease) -> bool {
    a.tenant == b.tenant
        && a.writer == b.writer
        && a.epoch == b.epoch
        && a.revision == b.revision
        && a.head == b.head
}

enum Owner {
    Cluster(Arc<GovernanceFenceNode>, Arc<SessionFenceVerifier>),
    #[cfg(feature = "test-support")]
    Fixture(Instant),
}

struct Worker {
    directory: Arc<Directory>,
    authority: Arc<Authority>,
    owner: Owner,
    signer: Arc<ed25519_dalek::SigningKey>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.directory.clear();
    }
}

#[derive(Clone, Copy)]
enum LoadError {
    AwaitingPublisher,
    Unavailable,
}
impl From<Error> for LoadError {
    fn from(_: Error) -> Self {
        Self::Unavailable
    }
}

impl Worker {
    fn member(node: &GovernanceFenceNode) -> PartitionMember {
        PartitionMember {
            node: node.node_id(),
            incarnation: node.incarnation(),
            generation: node.runtime_generation().get(),
        }
    }

    async fn lease(
        &self,
        node: &GovernanceFenceNode,
        sessions: &SessionFenceVerifier,
        tenant: Id,
    ) -> Result<PartitionLease, LeaseError> {
        let a = &self.authority;
        let guard = a.rollback_request_guard.get().ok_or(LeaseError::Blocked)?;
        let member = Self::member(node);
        coordinate_partition(
            &a.pool,
            &a.database,
            PartitionFences {
                local: a
                    .local_request_fence
                    .as_deref()
                    .ok_or(LeaseError::Blocked)?,
                membership: node.membership(),
                governance: a
                    .governance_fence_verifier
                    .as_deref()
                    .ok_or(LeaseError::Blocked)?,
                admission: &a
                    .governance_admission_verifier()
                    .map_err(|_| LeaseError::Blocked)?,
                sessions,
            },
            member,
            tenant,
            guard,
        )
        .await
    }

    async fn renew(&self, tenant: Id) {
        let started = Instant::now();
        let result = match &self.owner {
            Owner::Cluster(node, sessions) => {
                tokio::time::timeout(LOAD_BUDGET, self.lease(node, sessions, tenant)).await
            }
            #[cfg(feature = "test-support")]
            Owner::Fixture(_) => return,
        };
        metrics::histogram!("astral_partition_renewal_seconds")
            .record(started.elapsed().as_secs_f64());
        let elapsed_ms = started.elapsed().as_millis() as u64;
        match result {
            Ok(Ok(lease)) => {
                let renewed = self.directory.renew(tenant, lease);
                let remaining_ms = lease
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as u64;
                tracing::debug!(
                    renewed,
                    elapsed_ms,
                    remaining_ms,
                    epoch = lease.epoch,
                    "partition read lease observation"
                );
                metrics::counter!("astral_partition_renewed_scopes_total")
                    .increment(renewed as u64);
            }
            _ => {
                let change = match result {
                    Ok(Err(LeaseError::Publishing { batch, digest })) => self
                        .authority
                        .local_request_fence
                        .as_ref()
                        .and_then(|fence| fence.watch_publication(batch, digest)),
                    _ => None,
                };
                tracing::debug!(
                    elapsed_ms,
                    preparing = change.is_some(),
                    "partition read renewal blocked"
                );
                self.directory.withdraw(tenant, change.as_ref());
                metrics::counter!("astral_partition_renewal_blocked_total").increment(1);
            }
        }
    }

    async fn run(self, mut receiver: mpsc::Receiver<Job>) {
        use futures_util::{stream::FuturesUnordered, FutureExt, StreamExt};

        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let publisher = match &self.owner {
            Owner::Cluster(node, _) => Some(Self::member(node)),
            #[cfg(feature = "test-support")]
            Owner::Fixture(_) => None,
        };
        // Background discovery only. Leave a connection for an independent
        // read when the pool permits. Resident HTTP reads never enter here.
        let width = (self.authority.read_pool.options().get_max_connections() as usize)
            .saturating_sub(1)
            .clamp(1, MAX_PER_TENANT);
        let mut ready = VecDeque::new();
        let mut due = VecDeque::new();
        let mut waiting = FuturesUnordered::new();
        let mut changes = FuturesUnordered::new();
        let mut rescan = false;
        while !receiver.is_closed() {
            if let Some(tenant) = due.pop_front() {
                self.renew(tenant).await;
                rescan = true;
                continue;
            }
            if rescan {
                rescan = false;
                if let Some(member) = publisher {
                    let (renew, watch) = self.directory.retiring_writers(member);
                    changes.clear();
                    for change in watch {
                        changes.push(change.resolved());
                    }
                    if !renew.is_empty() {
                        due.extend(renew);
                        continue;
                    }
                }
            }
            tokio::select! {
                biased;
                _ = tick.tick() => {
                    due = self.directory.maintain().into();
                    rescan = true;
                    continue;
                }
                Some(resumed) = waiting.next(), if !waiting.is_empty() => {
                    ready.extend(resumed);
                }
                _ = changes.next(), if !changes.is_empty() => {
                    // A notification only schedules a new proof. A timer
                    // remains as a fallback for missed and idle work.
                    rescan = true;
                    continue;
                }
                _ = std::future::ready(()), if !ready.is_empty() => {}
                job = receiver.recv() => {
                    let Some(job) = job else { break };
                    if job.deferred() {
                        waiting.push(job.resume());
                    } else {
                        ready.push_back(job);
                    }
                }
            }
            // Admission bounds all outstanding jobs, including these queues.
            // Drain only work already available. Never wait to fill a group.
            while let Ok(job) = receiver.try_recv() {
                if job.deferred() {
                    waiting.push(job.resume());
                } else {
                    ready.push_back(job);
                }
            }
            while let Some(Some(resumed)) = waiting.next().now_or_never() {
                ready.extend(resumed);
            }
            let group = next_group(&mut ready, width);
            if group.is_empty() {
                continue;
            }
            let inputs: Vec<_> = group.iter().map(|job| &job.input).collect();
            let results = self.initialize(&inputs).await;
            for (job, result) in group.into_iter().zip(results) {
                match result {
                    Ok(()) => job.ready(),
                    Err(LoadError::AwaitingPublisher) => waiting.push(job.resume()),
                    Err(LoadError::Unavailable) => job.blocked(),
                }
            }
        }
    }
}

// Start with the oldest job and preserve FIFO order for all other tenants.
fn next_group(ready: &mut VecDeque<Job>, width: usize) -> Vec<Job> {
    let Some(first) = ready.pop_front() else {
        return Vec::new();
    };
    let tenant = first.input.key().tenant;
    let mut group = vec![first];
    while group.len() < width {
        let Some(i) = ready
            .iter()
            .position(|job| job.input.key().tenant == tenant)
        else {
            break;
        };
        if let Some(job) = ready.remove(i) {
            group.push(job);
        }
    }
    group
}

fn worker(
    authority: Arc<Authority>,
    owner: Owner,
) -> Result<(Worker, Reads, mpsc::Receiver<Job>), Error> {
    if !authority
        .local_request_fence
        .as_ref()
        .is_some_and(|f| f.requires_service_lease())
    {
        return Err(Error);
    }
    let directory = Arc::new(Directory::default());
    let engine = authority.policy_engine().map_err(|_| Error)?;
    let (reads, receiver) = Reads::channel(engine, directory.clone(), QUEUE);
    let signer = Arc::new(authority.signer.clone());
    Ok((
        Worker {
            directory: directory.clone(),
            authority,
            owner,
            signer,
        },
        reads,
        receiver,
    ))
}

impl Authority {
    /// Persistent operations retained by the memory routes still need live
    /// rollback checks on both sides. Pure local allows never call this.
    pub(super) async fn read_source_observation(
        &self,
    ) -> Result<Option<astral_db::unified_rollback_source::SourceRollbackObservation>, Error> {
        if !self.distributed_governance_required {
            return Ok(None);
        }
        let guard = self.rollback_request_guard.get().ok_or(Error)?;
        guard.verified_head().await.map(Some).map_err(|error| {
            tracing::error!(?error, "partition source witness rejected operation");
            Error
        })
    }

    pub(super) fn start_partition_reads(
        self: &Arc<Self>,
        node: Arc<GovernanceFenceNode>,
        sessions: SessionFenceVerifier,
    ) -> Result<(Reads, tokio::task::JoinHandle<()>), Error> {
        if !self.distributed_governance_required
            || self.governance_fence_verifier.is_none()
            || self.rollback_request_guard.get().is_none()
            || self.governance_rollback().is_err()
        {
            return Err(Error);
        }
        let (worker, reads, receiver) =
            worker(self.clone(), Owner::Cluster(node, Arc::new(sessions)))?;
        let task = tokio::spawn(worker.run(receiver));
        Ok((reads, task))
    }

    #[cfg(feature = "test-support")]
    pub(super) async fn fixture_partition(
        self: &Arc<Self>,
        bound: BoundUnifiedRequest,
        deadline: Instant,
    ) -> Result<Reads, Error> {
        let (worker, reads, receiver) = worker(self.clone(), Owner::Fixture(deadline))?;
        let (send, ready) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let input = Input::Context(bound.gateway().clone());
            if matches!(worker.initialize(&[&input]).await.as_slice(), [Ok(())]) {
                let _ = send.send(());
                worker.run(receiver).await;
            }
        });
        ready.await.map_err(|_| Error)?;
        Ok(reads)
    }
}
