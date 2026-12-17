//! Single-flight admission on cold misses only. No hot read takes the queue
//! mutex. A job owns its reservation until completion or cancellation.
use super::{
    BoundUnifiedRequest, Directory, Id, Key, NonZeroU64, Payload, PreparedDetail, Slot, Target,
    VerifiedUnifiedGatewayContext,
};
use policy_engine::unified_request_fence::PendingPublication;
use policy_engine::PolicyEngine;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};

pub(super) enum Input {
    Context(VerifiedUnifiedGatewayContext),
    Collection(VerifiedUnifiedGatewayContext),
    Detail(VerifiedUnifiedGatewayContext, Id),
}

impl Input {
    pub(super) fn gateway(&self) -> &VerifiedUnifiedGatewayContext {
        match self {
            Self::Context(g) | Self::Collection(g) | Self::Detail(g, _) => g,
        }
    }

    pub(super) fn key(&self) -> Key {
        match self {
            Self::Context(g) => Key::new(g, Target::Context),
            Self::Collection(g) => Key::new(g, Target::Collection),
            Self::Detail(g, id) => Key::new(g, Target::Detail(*id)),
        }
    }
}

const RETRY_DELAY: Duration = Duration::from_millis(250);

// Only a confirmed freeze of a previously resident key can defer a read.
// Callers share a single, non-extending deadline and one background load.
pub(super) const CUTOVER_BUDGET: Duration = Duration::from_millis(1500);
struct Flight {
    until: Instant,
    ready: watch::Sender<bool>,
}
type Ticket = (Instant, watch::Receiver<bool>);
impl Flight {
    fn ticket(&self) -> Ticket {
        (self.until, self.ready.subscribe())
    }
}

#[derive(Default)]
struct Reservations {
    loading: BTreeMap<Key, Option<Flight>>,
    // Store only opaque keys. Neither facts nor a previous decision are
    // retained here, and a live directory entry always takes precedence.
    blocked: BTreeMap<Key, Instant>,
}

type Pending = Arc<Mutex<Reservations>>;
pub(super) struct Job {
    pub(super) input: Input,
    pending: Pending,
    retry_after: Option<Instant>,
    waiting: Option<PendingPublication>,
    until: Instant,
    observations: usize,
    installed: bool,
}
impl Job {
    pub(super) fn deferred(&self) -> bool {
        self.waiting.is_some()
    }

    pub(super) async fn resume(mut self) -> Option<Self> {
        // Never delay other directory jobs while a peer advances the row.
        // Only a proven, rolled-back read can request another observation.
        const PAUSES_MS: [u64; 5] = [10, 25, 50, 100, 150];
        let ready = if let Some(publication) = self.waiting.take() {
            matches!(
                tokio::time::timeout_at(self.until.into(), publication.resolved()).await,
                Ok(true)
            )
        } else if let Some(delay) = PAUSES_MS.get(self.observations) {
            self.observations += 1;
            let until = (Instant::now() + Duration::from_millis(*delay)).min(self.until);
            tokio::time::sleep_until(until.into()).await;
            true
        } else {
            false
        };
        if ready && Instant::now() < self.until {
            Some(self)
        } else {
            self.blocked();
            None
        }
    }

    pub(super) fn ready(mut self) {
        self.installed = true;
    }

    pub(super) fn blocked(mut self) {
        self.retry_after = Some(Instant::now() + RETRY_DELAY);
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.lock() {
            let key = self.input.key();
            if let Some(Some(flight)) = pending.loading.remove(&key) {
                flight.ready.send_replace(self.installed);
            }
            if let Some(after) = self.retry_after {
                let now = Instant::now();
                pending.blocked.retain(|_, deadline| *deadline > now);
                if pending.blocked.len() < super::QUEUE {
                    pending.blocked.insert(key, after);
                }
            }
        }
    }
}

#[derive(Clone)]
pub(in super::super) struct Reads {
    // One pinned engine for all read scopes served by this directory. No
    // mutation permit, user identity or decision lives on the shared engine.
    engine: Arc<PolicyEngine>,
    directory: Arc<Directory>,
    sender: mpsc::Sender<Job>,
    pending: Pending,
}

impl Reads {
    pub(in super::super) fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    pub(super) fn channel(
        engine: PolicyEngine,
        directory: Arc<Directory>,
        capacity: usize,
    ) -> (Self, mpsc::Receiver<Job>) {
        let (sender, receiver) = mpsc::channel(capacity);
        (
            Self {
                engine: Arc::new(engine),
                directory,
                sender,
                pending: Arc::default(),
            },
            receiver,
        )
    }

    async fn lookup(
        &self,
        key: Key,
        gateway: &VerifiedUnifiedGatewayContext,
        build: impl FnOnce() -> Input,
    ) -> Option<Arc<super::directory::Entry>> {
        if self.sender.is_closed() {
            metrics::counter!("astral_partition_read_total","outcome"=>"closed").increment(1);
            return None;
        }
        if let Some(entry) = self.directory.get(key) {
            metrics::counter!("astral_partition_read_total","outcome"=>"hit").increment(1);
            return Some(entry);
        }
        let transport = gateway.local_transport_deadline()?;
        let (outcome, ticket) = self.enqueue(key, transport, build);
        metrics::counter!("astral_partition_read_total","outcome"=>outcome).increment(1);
        if let Some((until, mut ready)) = ticket {
            let until = until.min(transport);
            let started = Instant::now();
            let installed = matches!(
                tokio::time::timeout_at(until.into(), ready.wait_for(|ok| *ok)).await,
                Ok(Ok(_))
            );
            metrics::histogram!("astral_partition_cutover_wait_seconds")
                .record(started.elapsed().as_secs_f64());
            if !installed || Instant::now() >= until {
                return None;
            }
        }
        if self.sender.is_closed() || Instant::now() >= transport {
            return None;
        }
        // Includes an installation racing the initial miss. The notification
        // carries no facts or decision, so always look up the current slot.
        self.directory.get(key)
    }

    fn enqueue(
        &self,
        key: Key,
        transport: Instant,
        build: impl FnOnce() -> Input,
    ) -> (&'static str, Option<Ticket>) {
        // Cold path only. Do not retain the mutex across I/O, publication or
        // suspension. Join an existing key even when the job queue is full.
        let Ok(mut pending) = self.pending.lock() else {
            return ("unavailable", None);
        };
        if let Some(flight) = pending.loading.get(&key) {
            return ("coalesced", flight.as_ref().map(Flight::ticket));
        }
        let now = Instant::now();
        if now >= transport || pending.blocked.get(&key).is_some_and(|after| now < *after) {
            return ("backoff", None);
        }
        if self.directory.get(key).is_some() {
            return ("installed", None);
        }
        if !self.directory.has_room(key) {
            return ("capacity", None);
        }
        if pending.loading.len() >= super::QUEUE {
            return ("full", None);
        }
        let Ok(permit) = self.sender.try_reserve() else {
            return ("full", None);
        };
        let (waiting, until) = match self.directory.pending_publication(key) {
            Some((change, until)) => (Some(change), until.min(transport)),
            None => (None, (now + CUTOVER_BUDGET).min(transport)),
        };
        let flight = waiting.as_ref().map(|_| Flight {
            until,
            ready: watch::Sender::new(false),
        });
        let ticket = flight.as_ref().map(Flight::ticket);
        pending.loading.insert(key, flight);
        pending.blocked.remove(&key);
        drop(pending);
        permit.send(Job {
            input: build(),
            pending: self.pending.clone(),
            retry_after: None,
            waiting,
            until,
            observations: 0,
            installed: false,
        });
        ("queued", ticket)
    }

    pub(in super::super) async fn acquire(&self, bound: &BoundUnifiedRequest) -> Option<Arc<Slot>> {
        let entry = self
            .lookup(
                Key::new(bound.gateway(), Target::Context),
                bound.gateway(),
                || Input::Context(bound.gateway().clone()),
            )
            .await?;
        Some(entry.slot.clone())
    }

    pub(in super::super) async fn collection(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
    ) -> Option<(Arc<Slot>, NonZeroU64)> {
        let entry = self
            .lookup(Key::new(gateway, Target::Collection), gateway, || {
                Input::Collection(gateway.clone())
            })
            .await?;
        let Payload::Collection(tree) = entry.payload else {
            return None;
        };
        Some((entry.slot.clone(), tree))
    }

    pub(in super::super) async fn detail(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        set: Id,
    ) -> Option<(Arc<Slot>, Arc<PreparedDetail>)> {
        let entry = self
            .lookup(Key::new(gateway, Target::Detail(set)), gateway, || {
                Input::Detail(gateway.clone(), set)
            })
            .await?;
        let Payload::Detail(detail) = &entry.payload else {
            return None;
        };
        Some((entry.slot.clone(), detail.clone()))
    }
}
