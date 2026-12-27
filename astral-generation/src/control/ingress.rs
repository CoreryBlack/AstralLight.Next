//! Reserved before T0. Once the synchronous cut succeeds the node owns the
//! record even if the HTTP peer disappears before the first poll of replicate.
//! No task here requests TRY, executes a source transaction or releases a cut.
use super::{Cluster, Error, Instant, Proposal};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{timeout, timeout_at},
};

// KiB charged for both the content and maximum bounded command metadata.
// At most 128 small registrations in flight, including the queued work.
const TOTAL: usize = 64 * 1024;
const ORDINARY: usize = 48 * 1024;
const OVERHEAD: usize = 512;
const SLOTS: usize = TOTAL / OVERHEAD;
const REPLICATION_BUDGET: Duration = Duration::from_secs(90);

struct Quota {
    all: Arc<Semaphore>,
    ordinary: Arc<Semaphore>,
}
impl Quota {
    fn new() -> Self {
        Self {
            all: Arc::new(Semaphore::new(TOTAL)),
            ordinary: Arc::new(Semaphore::new(ORDINARY)),
        }
    }
    fn acquire(&self, length: usize, restriction: bool) -> Result<Allocation, Error> {
        if !(1..=crate::book::MAX_CONTENT).contains(&length) {
            return Err(Error::Invalid);
        }
        let units = (length.div_ceil(1024) + OVERHEAD) as u32;
        let reserve = |s: &Arc<Semaphore>| {
            s.clone()
                .try_acquire_many_owned(units)
                .map_err(|_| Error::Capacity)
        };
        let ordinary = (!restriction)
            .then(|| reserve(&self.ordinary))
            .transpose()?;
        Ok(Allocation {
            _ordinary: ordinary,
            _all: reserve(&self.all)?,
        })
    }
}

struct Allocation {
    _ordinary: Option<OwnedSemaphorePermit>,
    _all: OwnedSemaphorePermit,
}
struct Job {
    listener: Option<crate::local::Listener>,
    plan: Proposal,
    allocation: Allocation,
    done: oneshot::Sender<Result<(), Error>>,
}
pub(super) struct Ingress {
    jobs: mpsc::Sender<Job>,
    quota: Quota,
    worker: JoinHandle<()>,
}

impl Drop for Ingress {
    fn drop(&mut self) {
        self.worker.abort();
    }
}
impl Ingress {
    pub(super) fn start(cluster: Arc<Cluster>) -> Self {
        let (jobs, mut rx) = mpsc::channel::<Job>(SLOTS);
        let worker = tokio::spawn(async move {
            let mut running = FuturesUnordered::new();
            loop {
                tokio::select! {
                    _ = running.next(), if !running.is_empty() => {}
                    job = rx.recv() => match job {
                        Some(job) => running.push(dispatch(cluster.clone(), job)),
                        None => break,
                    }
                }
            }
        });
        Self {
            jobs,
            quota: Quota::new(),
            worker,
        }
    }
    pub(super) fn healthy(&self) -> bool {
        !self.worker.is_finished()
    }
    pub(super) async fn drain(&self) -> Result<(), Error> {
        let _idle = timeout(
            REPLICATION_BUDGET,
            self.quota.all.acquire_many(TOTAL as u32),
        )
        .await
        .map_err(|_| Error::Unknown)?
        .map_err(|_| Error::Isolated)?;
        if !self.healthy() {
            return Err(Error::Isolated);
        }
        Ok(())
    }
    pub(super) fn reserve(&self, plan: &Proposal) -> Result<Slot<'_>, Error> {
        let allocation = self.quota.acquire(plan.material.len(), plan.restriction)?;
        let permit = self.jobs.try_reserve().map_err(|_| Error::Isolated)?;
        Ok(Slot { allocation, permit })
    }
}

async fn dispatch(cluster: Arc<Cluster>, job: Job) {
    let Job {
        plan,
        allocation,
        listener,
        done,
    } = job;
    let operation = plan.id;
    let result = timeout(REPLICATION_BUDGET, cluster.register_owned(plan, listener))
        .await
        .unwrap_or(Err(Error::Unknown));
    if let Err(error) = result {
        tracing::warn!(%operation, ?error, "ingress retained for exact reconciliation");
    }
    drop(allocation);
    if done.send(result).is_err() {
        tracing::info!(%operation, "caller left before registration outcome");
    }
}

pub(super) struct Slot<'a> {
    allocation: Allocation,
    permit: mpsc::Permit<'a, Job>,
}
impl<'a> Slot<'a> {
    pub(super) fn cut(self, plan: Proposal, deadline: Instant) -> Registration<'a> {
        Registration {
            pending: Some((self, plan)),
            deadline,
        }
    }
}

/// The preflight owner releases the transaction before dispatch. On
/// cancellation the obligation survives, but the decision owner does not.
#[must_use]
pub struct Registration<'a> {
    pending: Option<(Slot<'a>, Proposal)>,
    deadline: Instant,
}

impl Registration<'_> {
    fn send(&mut self, observe: bool) -> Option<oneshot::Receiver<Result<(), Error>>> {
        let (slot, plan) = self.pending.take()?;
        let (done, result) = oneshot::channel();
        slot.permit.send(Job {
            listener: if observe {
                crate::local::Listener::capture(&plan, self.deadline)
            } else {
                None
            },
            plan,
            allocation: slot.allocation,
            done,
        });
        Some(result)
    }
    pub async fn replicate(self) -> Result<(), Error> {
        self.dispatch(false).await
    }
    pub(crate) async fn dispatch(mut self, observe: bool) -> Result<(), Error> {
        let result = self.send(observe).ok_or(Error::Isolated)?;
        timeout_at(self.deadline.into(), result)
            .await
            .map_err(|_| Error::Unknown)?
            .map_err(|_| Error::Unknown)?
    }
}
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        drop(self.send(false));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Id, Instance, Scope};
    use std::collections::BTreeMap;

    #[test]
    fn ordinary_load_cannot_consume_the_restriction_reserve() {
        let quota = Quota::new();
        let ordinary = quota.acquire(crate::book::MAX_CONTENT, false).unwrap();
        assert!(matches!(
            quota.acquire(8 * 1024 * 1024, false),
            Err(Error::Capacity)
        ));
        let protected = quota.acquire(16 * 1024 * 1024, true).unwrap();
        assert!(matches!(
            quota.acquire(8 * 1024 * 1024, true),
            Err(Error::Capacity)
        ));
        drop((ordinary, protected));
        assert_eq!(quota.all.available_permits(), TOTAL);
        assert_eq!(quota.ordinary.available_permits(), ORDINARY);
    }

    #[tokio::test]
    async fn caller_cancellation_does_not_cancel_or_duplicate_the_node_obligation() {
        let (tx, mut rx) = mpsc::channel(1);
        let quota = Quota::new();
        let id = Id::from_bytes([5; 16]);
        let proposal = Proposal {
            id,
            digest: [3; 32],
            actor: id,
            kind: Change::Rotation,
            origin: Instance::fresh(1),
            scopes: vec![Scope::Session { session: id }],
            qualification: Vec::new(),
            writes: BTreeMap::new(),
            reads: BTreeMap::new(),
            material: vec![4; 32],
            restriction: true,
            edit: None,
            expires_ms: 8000,
        };
        for before_poll in [true, false] {
            let slot = Slot {
                allocation: quota.acquire(32, true).unwrap(),
                permit: tx.try_reserve().unwrap(),
            };
            let handoff = slot.cut(proposal.clone(), Instant::now());
            if before_poll {
                drop(handoff.replicate());
            } else {
                assert_eq!(handoff.replicate().await, Err(Error::Unknown));
            }
            let job = rx.try_recv().unwrap();
            assert_eq!(job.plan, proposal);
            assert!(job.done.is_closed());
            assert!(rx.try_recv().is_err());
            assert!(quota.all.available_permits() < TOTAL);
        }
        assert_eq!(quota.all.available_permits(), TOTAL);
    }
}
