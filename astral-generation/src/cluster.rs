//! Transport, storage and the replicated decision book share one lifetime.
//! No part of this object is touched by the ordinary read hot path.
use crate::{
    network::Network,
    signed::Record,
    store::{LogStore, Machine},
    Book, Command, Config, Error, Fingerprint, Id, Instance, Roster,
};
use ed25519_dalek::SigningKey;
use lapin::Connection;
use openraft::{BasicNode, Raft, SnapshotPolicy};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinHandle, time::timeout};
mod acknowledgement;
mod archive;
mod calibration;
mod departure;
mod transfer;

#[cfg(test)]
mod consensus;
#[cfg(test)]
mod continuity;
#[cfg(test)]
mod cross_host;

const RPC: Duration = Duration::from_secs(10);
const START: Duration = Duration::from_secs(60);
// Initial members serialize ownership recovery, then construct and verify
// their cold roots. This bounds only the non-serving, post-JOIN rendezvous.
// Every subsequent barrier, clock and term check still needs fresh proof.
const FIRST_RENDEZVOUS: Duration = Duration::from_secs(180);

/// Keep delayed data or business messages off both control connections.
pub struct Transport<'a> {
    pub decisions: &'a Connection,
    pub restrictions: Arc<Connection>,
    pub contents: Arc<Connection>,
}

pub struct Cluster {
    archive_active: std::sync::atomic::AtomicBool,
    data: crate::data::Lane,
    pub(crate) delivery: crate::store::Delivery,
    store: LogStore,
    roster: Arc<Roster>,
    signer: Arc<SigningKey>,
    identity: Instance,
    raft: Raft<Config>,
    network: Network,
    priority: crate::priority::Lane,
    worker: JoinHandle<()>,
    state: watch::Receiver<Arc<Book>>,
}
impl Drop for Cluster {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl Cluster {
    pub async fn connect(
        roster: Roster,
        identity: Instance,
        key: SigningKey,
        path: &Path,
        genesis: bool,
        transport: Transport<'_>,
    ) -> Result<Arc<Self>, Error> {
        roster.validate()?;
        let node = identity.node;
        if identity.boot.as_bytes() == &[0; 16] {
            return Err(Error::Invalid);
        }
        if roster.members.get(&node) != Some(key.verifying_key().as_bytes()) {
            return Err(Error::Invalid);
        }
        let roster = Arc::new(roster);
        let signer = Arc::new(key);
        let pins = roster.clone();
        let file = path.to_owned();
        let store =
            tokio::task::spawn_blocking(move || LogStore::open(&file, &pins, node, genesis))
                .await
                .map_err(|_| Error::Storage)?
                .map_err(|e| {
                    tracing::error!(error=%e,"generation WAL unavailable");
                    Error::Storage
                })?;
        let (machine, state) = Machine::load(store.clone(), roster.clone())
            .await
            .map_err(|_| Error::Storage)?;
        let delivery = machine.delivery.clone();
        let (network, consumer) =
            Network::connect(transport.decisions, node, roster.clone(), signer.clone()).await?;
        // OpenRaft also uses this as ReadIndex's per-peer deadline. A
        // tunneled round trip includes request and reply through the broker.
        // Keep the configured value below both election and egress cutoffs.
        let heartbeat_interval = match std::env::var("ASTRAL_GENERATION_HEARTBEAT_MS") {
            Ok(raw) => raw
                .parse::<u64>()
                .ok()
                .filter(|n| (250..=1200).contains(n))
                .ok_or(Error::Invalid)?,
            Err(std::env::VarError::NotPresent) => 500,
            Err(_) => return Err(Error::Invalid),
        };
        let settings = openraft::Config {
            cluster_name: hex::encode(roster.cluster),
            // OpenRaft 0.9 uses the heartbeat interval as the hard deadline
            // for a data append too. Bound the bytes of each replication
            // batch in LogStore independently of the entry count.
            heartbeat_interval,
            election_timeout_min: 1800,
            election_timeout_max: 3200,
            max_payload_entries: 8,
            snapshot_max_chunk_size: crate::book::PART as u64,
            install_snapshot_timeout: 4_000,
            snapshot_policy: SnapshotPolicy::LogsSinceLast(256),
            max_in_snapshot_log_to_keep: 64,
            ..Default::default()
        }
        .validate()
        .map_err(|_| Error::Invalid)?;
        let raft = Raft::new(
            node,
            Arc::new(settings),
            network.clone(),
            store.clone(),
            machine,
        )
        .await
        .map_err(|e| {
            tracing::error!(error=%e,"generation recovery failed");
            Error::Storage
        })?;
        let nw = network.clone();
        let service = raft.clone();
        let data = crate::data::Lane::start(
            transport.contents,
            crate::data::Local {
                me: identity,
                roster: roster.clone(),
                signer: signer.clone(),
                store: store.content.clone(),
            },
            state.clone(),
            network.alive.clone(),
        )
        .await?;
        let priority = crate::priority::Lane::start(
            transport.restrictions,
            identity,
            roster.clone(),
            state.clone(),
            delivery.clone(),
            network.alive.clone(),
        )
        .await?;
        let worker = tokio::spawn(async move { nw.run(service, consumer).await });
        let cluster = Arc::new(Self {
            archive_active: std::sync::atomic::AtomicBool::new(false),
            data,
            priority,
            store,
            identity,
            network,
            roster,
            raft,
            worker,
            state,
            signer,
            delivery,
        });
        if genesis
            && cluster.roster.members.keys().next() == Some(&node)
            && !cluster
                .raft
                .is_initialized()
                .await
                .map_err(|_| Error::Storage)?
        {
            let voters = cluster
                .roster
                .members
                .keys()
                .map(|&id| (id, BasicNode::new(id.to_string())))
                .collect::<BTreeMap<_, _>>();
            cluster
                .raft
                .initialize(voters)
                .await
                .map_err(|_| Error::Storage)?;
        }
        Ok(cluster)
    }
    pub(crate) fn accepts_edit(&self) -> bool {
        self.store.accepts_edit()
    }
    pub fn cluster_id(&self) -> Fingerprint {
        self.roster.cluster
    }
    pub(crate) fn delivery_stream(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.network.alive.clone()
    }
    pub fn instance(&self) -> Instance {
        self.identity
    }
    pub fn subscribe(&self) -> watch::Receiver<Arc<Book>> {
        self.state.clone()
    }
    pub fn book(&self) -> Arc<Book> {
        self.state.borrow().clone()
    }
    pub(crate) fn streaming(&self) -> bool {
        !self.worker.is_finished()
            && self.network.live()
            && self.priority.live()
            && self.data.live()
            && self.raft.metrics().borrow().running_state.is_ok()
    }
    pub fn connected(&self) -> bool {
        self.coordinator_term().is_some()
    }
    pub(crate) fn coordinator_term(&self) -> Option<u64> {
        if !self.streaming() {
            return None;
        }
        let metrics = self.raft.metrics();
        let m = metrics.borrow();
        (m.running_state.is_ok()
            && m.current_leader.is_some_and(|leader| {
                leader != self.identity.node
                    || self.roster.members.len() == 1
                    || m.millis_since_quorum_ack.is_some_and(|age| age < 2400)
            }))
        .then_some(m.current_term)
    }
    async fn leader(&self) -> Result<u64, Error> {
        if !self.network.live() {
            return Err(Error::Transport);
        }
        self.raft
            .wait(Some(RPC))
            .metrics(|m| m.current_leader.is_some(), "generation leader")
            .await
            .map_err(|_| Error::Pending)?
            .current_leader
            .ok_or(Error::Pending)
    }
    pub async fn wait(
        &self,
        budget: Duration,
        mut condition: impl FnMut(&Book) -> bool,
    ) -> Result<Arc<Book>, Error> {
        let mut events = self.subscribe();
        let current = timeout(budget, events.wait_for(|b| condition(b)))
            .await
            .map_err(|_| Error::Pending)?
            .map_err(|_| Error::Isolated)?;
        Ok(current.clone())
    }
    async fn catch_up(&self, position: u64) -> Result<Arc<Book>, Error> {
        self.wait(RPC, |b| b.position() >= position)
            .await
            .map_err(|_| Error::Unknown)
    }
    /// Startup and unknown-result reconciliation only.
    pub async fn barrier(&self) -> Result<Arc<Book>, Error> {
        // ReadIndex can lose one heartbeat even though another voter has
        // already responded in this term. Obtain a new proof within the
        // original deadline. Never resubmit a management command here.
        timeout(RPC, async {
            for attempt in 0..3 {
                match self.read_prefix().await {
                    Err(Error::Pending | Error::Unknown) if attempt < 2 && self.streaming() => {
                        tracing::debug!(attempt, "retrying read-only majority proof");
                    }
                    result => return result,
                }
            }
            Err(Error::Pending)
        })
        .await
        .map_err(|_| Error::Pending)?
    }
    async fn read_prefix(&self) -> Result<Arc<Book>, Error> {
        let leader = self.leader().await?;
        let position = if self.identity.node == leader {
            timeout(RPC, self.raft.ensure_linearizable())
                .await
                .map_err(|_| Error::Pending)?
                .map_err(|_| Error::Pending)?
                .ok_or(Error::Pending)?
                .index
        } else {
            self.network.barrier(leader, RPC).await?
        };
        self.catch_up(position).await
    }
    /// Success proves local application as well as majority commitment.
    /// A lost response is never retried with a new operation identity.
    pub(crate) async fn propose(&self, command: Command) -> Result<u64, Error> {
        let leader = self.leader().await?;
        let record = Record::sign(&self.roster, self.identity, &self.signer, command)?;
        let (position, outcome) = if leader == self.identity.node {
            let response = timeout(RPC, self.raft.client_write(record))
                .await
                .map_err(|_| Error::Unknown)?
                .map_err(|_| Error::Unknown)?;
            (response.log_id.index, response.data)
        } else {
            self.network.submit(leader, record, RPC).await?
        };
        self.catch_up(position).await?;
        outcome?;
        Ok(position)
    }
    #[cfg(test)]
    pub(crate) async fn register(&self, plan: crate::Proposal) -> Result<(), Error> {
        self.register_owned(plan, None).await
    }
    pub(crate) async fn register_owned(
        &self,
        plan: crate::Proposal,
        listener: Option<crate::local::Listener>,
    ) -> Result<(), Error> {
        let wal = crate::Phase::start("ingress_wal", plan.id);
        let (mut plan, body) = self.store.content.persist_intent(plan).await?;
        let op = plan.id;
        let seal = body.address();
        wal.finish();
        if let Some(listener) = listener {
            listener.committed(&plan);
        }
        let book = self.book();
        let notice = if plan.restriction && book.holder_count() > 1 {
            crate::priority::Notice::new(&book, &mut plan, seal).ok()
        } else {
            None
        };
        let formal = self.replicate(book, plan, body);
        let Some(notice) = notice else {
            return formal.await;
        };
        tokio::pin!(formal);
        tokio::select! {
            biased;
            result=self.priority.announce(notice,&self.signer)=>{
                if let Err(error)=result{
                    tracing::warn!(?error,operation=%op,"priority send incomplete; waiting for committed OPEN");
                }
                formal.await
            }
            result=&mut formal=>result,
        }
    }
    async fn replicate(
        &self,
        book: Arc<Book>,
        header: crate::Proposal,
        body: crate::store::StoredBody,
    ) -> Result<(), Error> {
        let address = body.address();
        let op = address.op;
        let publish = crate::Phase::start("fanout", op);
        let custody = self.data.replicate(&book, &body).await?;
        drop(book);
        let submit = self
            .propose(Command::Open {
                header: Box::new(header),
                custody,
            })
            .await;
        let state = match submit {
            Ok(_) => self.book(),
            Err(Error::Unknown | Error::Pending | Error::Transport) => self.barrier().await?,
            Err(error) => return Err(error),
        };
        // Only a positive read of this exact proof can resolve an uncertain
        // registration. A lost response never causes another OPEN.
        let r = state.receipt(op).ok_or(Error::Unknown)?;
        if r.proposal != address.proposal || r.origin != self.identity || r.divergence.is_some() {
            return Err(Error::Conflict);
        }
        if !r.status.terminal() {
            state.load_once(address, async { Ok(body) }).await?;
        }
        publish.finish();
        self.store.content.replicated(op, address.proposal).await?;
        let state = self.book();
        if state.receipt(op).is_some_and(|r| r.status.terminal()) {
            self.store
                .content
                .release_bodies(state, Some(vec![op]))
                .await?;
        }
        Ok(())
    }
    /// Only the data plane and the local durable replica can supply a body.
    /// No request-side fallback to SQL or a partially decoded proposal.
    pub async fn ensure_content(&self, book: &Book, op: Id) -> Result<(), Error> {
        if book.cluster != self.roster.cluster || !book.holds(self.identity) {
            return Err(Error::Isolated);
        }
        self.data.materialize(book, op).await
    }
    /// A startup slot orders durable membership reconciliation, not reads.
    /// No timeout can transfer it or replace a registered service instance.
    pub async fn acquire_recovery(&self) -> Result<(), Error> {
        timeout(Duration::from_secs(180), async {
            for _ in 0..256 {
                let Ok(book) = self.barrier().await else {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                };
                if book.recovering() == Some(self.identity) {
                    return Ok(());
                }
                // An outstanding old boot is conclusive even when its open
                // change never reaches ACTIVATE. Waiting for that change
                // first would hide the reason for isolation behind a timeout.
                if book.holders().any(|old| old.node == self.identity.node && old != self.identity) {
                    tracing::error!(node=self.identity.node,boot=%self.identity.boot,"generation recovery blocked by unretired boot");
                    return Err(Error::Isolated);
                }
                if book.recovering().is_some() || book.active().next().is_some() {
                    self.wait(Duration::from_secs(150), |b| {
                        b.recovering().is_none() && b.active().next().is_none()
                    })
                    .await?;
                    continue;
                }
                self.store.content.verify_ingress(book).await?;
                match self.propose(Command::Recover).await {
                    Ok(_) => return Ok(()),
                    Err(Error::Pending) => continue,
                    Err(Error::Unknown)
                        if self.admission_prefix().await?.0.recovering() == Some(self.identity) =>
                    {
                        return Ok(())
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(Error::Pending)
        })
        .await
        .map_err(|_| Error::Pending)?
    }
    /// Read-only proof. On an election or an unavailable response, a
    /// subsequent attempt must obtain its own majority index and local
    /// application in one term. Never resubmit RECOVER or JOIN here.
    async fn admission_prefix(&self) -> Result<(Arc<Book>, u64), Error> {
        timeout(START, async {
            for attempt in 1..=12 {
                if !self.network.live() {
                    return Err(Error::Transport);
                }
                let before = self.coordinator_term();
                match self.barrier().await {
                    Ok(book) => {
                        if let Some(term) =
                            self.coordinator_term().filter(|term| Some(*term) == before)
                        {
                            return Ok((book, term));
                        }
                    }
                    Err(error @ (Error::Pending | Error::Unknown | Error::Transport)) => {
                        tracing::warn!(
                            node = self.identity.node,
                            attempt,
                            ?error,
                            applied = self.book().position(),
                            "generation admission proof unavailable"
                        );
                    }
                    Err(error) => return Err(error),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(Error::Pending)
        })
        .await
        .map_err(|_| Error::Pending)?
    }
    #[cfg(test)]
    pub(crate) async fn join(&self, root: Fingerprint) -> Result<Arc<Book>, Error> {
        self.join_in_term(root).await.map(|(state, _)| state)
    }
    pub(crate) async fn join_in_term(&self, root: Fingerprint) -> Result<(Arc<Book>, u64), Error> {
        // Retrying a read barrier during election is safe. Never replay a
        // state-changing Join after an unobserved outcome.
        let join = crate::Phase::start("catch_up", self.identity.boot);
        let (base, _) = self.admission_prefix().await?;
        if base.recovering() != Some(self.identity) {
            return Err(Error::Isolated);
        }
        self.store.content.verify_ingress(base.clone()).await?;
        let requested = Command::Join {
            root,
            at: base.activation(),
        };
        if let Err(e) = self.propose(requested).await {
            if e != Error::Unknown || !self.admission_prefix().await?.0.holds(self.identity) {
                return Err(e);
            }
        }
        let local = self.book();
        if !local.holds(self.identity) {
            return Err(Error::Isolated);
        }
        if !local.admitted(self.identity) {
            drop(local);
            let gathering = crate::Phase::start("initial_rendezvous", self.identity.boot);
            let admitted = self
                .wait(FIRST_RENDEZVOUS, |b| {
                    b.admitted(self.identity) || !b.holds(self.identity)
                })
                .await?;
            if !admitted.admitted(self.identity) {
                return Err(Error::Isolated);
            }
            gathering.finish();
        }
        let ready = crate::Phase::start("admission_prefix", self.identity.boot);
        let (book, term) = self.admission_prefix().await?;
        ready.finish();
        if !book.admitted(self.identity)
            || book.root() != Some(root)
            || self.coordinator_term() != Some(term)
        {
            return Err(Error::Isolated);
        }
        join.finish();
        Ok((book, term))
    }
    pub async fn shutdown(&self) -> Result<(), Error> {
        self.worker.abort();
        self.raft.shutdown().await.map_err(|_| Error::Storage)
    }
}

impl Cluster {
    pub fn serve_authority(
        &self,
        export: impl Fn(Instance, Fingerprint) -> Option<Box<dyn FnOnce() -> Option<Vec<u8>> + Send>>
            + Send
            + Sync
            + 'static,
    ) -> Result<(), Error> {
        self.network
            .export
            .set(Arc::new(export))
            .map_err(|_| Error::Conflict)
    }
    pub async fn peer_authority(&self, book: &Book) -> Result<Vec<u8>, Error> {
        let root = book.root().ok_or(Error::Pending)?;
        let peers = book
            .holders()
            .filter(|peer| peer.node != self.identity.node)
            .collect::<Vec<_>>();
        tokio::time::timeout(Duration::from_secs(60), async {
            for peer in peers {
                if let Ok(bytes) = self.network.authority(peer, self.identity, root).await {
                    if self.book().root() != Some(root) || !self.book().holds(peer) {
                        return Err(Error::Pending);
                    }
                    tracing::info!(
                        node = peer.node,
                        bytes = bytes.len(),
                        "received current authority from holder"
                    );
                    return Ok(bytes);
                }
            }
            Err(Error::Pending)
        })
        .await
        .map_err(|_| Error::Unknown)?
    }
}
