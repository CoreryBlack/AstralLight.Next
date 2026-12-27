//! Rabbit transports short-lived signed Raft RPCs. A broker publisher
//! confirm never counts as a Raft vote, effect receipt or application ack.
use crate::{signed::Record, Config, Error, Roster};
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use lapin::{
    options::{BasicAckOptions, BasicConsumeOptions, BasicQosOptions, QueueDeclareOptions},
    types::{AMQPValue, FieldTable},
    BasicProperties, Channel, Connection, Consumer,
};
use openraft::{
    error::{InstallSnapshotError, RPCError, RaftError, Unreachable},
    network::RPCOption,
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
    BasicNode, Raft, RaftNetwork, RaftNetworkFactory,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::oneshot, task::JoinSet};
use uuid::Uuid;

type Waiters = Arc<Mutex<HashMap<Uuid, (u64, oneshot::Sender<Answer>)>>>;
const MAX_FRAME: usize = 6 * 1024 * 1024;
const MAX_OUTSTANDING: usize = 1024;
const MAX_RECEIVERS: usize = 64;

#[derive(Serialize, Deserialize)]
#[serde(remote = "InstallSnapshotRequest::<Config>")]
struct Checkpoint {
    vote: openraft::Vote<u64>,
    meta: openraft::SnapshotMeta<u64, BasicNode>,
    offset: u64,
    #[serde(with = "crate::book::binary")]
    data: Vec<u8>,
    done: bool,
}
#[derive(Serialize, Deserialize)]
enum Message {
    Authority(
        crate::Instance,
        crate::Instance,
        crate::Fingerprint,
        Uuid,
        u32,
    ),
    Append(AppendEntriesRequest<Config>),
    Vote(VoteRequest<u64>),
    Snapshot(#[serde(with = "Checkpoint")] InstallSnapshotRequest<Config>),
    Submit(Box<Record>),
    ReadBarrier,
    AppliedThrough(u64),
    CheckTime(crate::Instance),
    Response(Answer),
}
#[derive(Serialize, Deserialize)]
enum Answer {
    Chunk(
        crate::Instance,
        crate::Fingerprint,
        u32,
        u32,
        #[serde(with = "crate::book::binary")] Vec<u8>,
    ),
    Append(AppendEntriesResponse<u64>),
    Vote(VoteResponse<u64>),
    Snapshot(InstallSnapshotResponse<u64>),
    Written(u64, Result<(), Error>),
    Barrier(u64),
    Observed(u64, Option<crate::Instance>),
    Sample(crate::Instance, i64, i64),
    Unavailable,
}
const DOMAIN: &[u8] = b"astral/raft/rpc/v2\0";

#[derive(Serialize, Deserialize)]
struct Wire {
    cluster: crate::Fingerprint,
    to: u64,
    nonce: Uuid,
    timestamp: u64,
    body: Message,
}
impl Wire {
    fn decode(bytes: &[u8], roster: &Roster, local: u64) -> Result<(u64, Uuid, Message), Error> {
        Self::decode_at(bytes, roster, local, unix_ms()?)
    }
    fn decode_at(
        bytes: &[u8],
        roster: &Roster,
        local: u64,
        now: u64,
    ) -> Result<(u64, Uuid, Message), Error> {
        let (from, w) = crate::signed::frame::decode::<Self>(DOMAIN, MAX_FRAME, bytes, roster)?;
        if w.cluster != roster.cluster
            || w.to != local
            || from == local
            || now.abs_diff(w.timestamp) >= 60_000
        {
            return Err(Error::Invalid);
        }
        let message = w.body;
        let origin = match &message {
            Message::Append(r) => r.vote.leader_id().node_id,
            Message::Vote(r) => r.vote.leader_id().node_id,
            Message::Snapshot(r) => {
                if r.data.len() > crate::book::PART
                    || r.offset
                        .checked_add(r.data.len() as u64)
                        .is_none_or(|n| n > crate::store::CHECKPOINT_LIMIT as u64)
                {
                    return Err(Error::Capacity);
                }
                r.vote.leader_id().node_id
            }
            Message::Submit(r) => {
                r.verify(roster)?;
                r.by.node
            }
            _ => from,
        };
        if origin != from {
            return Err(Error::Invalid);
        }
        Ok((from, w.nonce, message))
    }
}
mod probe;
#[cfg(test)]
mod tests;
pub(crate) fn unix_ms() -> Result<u64, Error> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Isolated)?
            .as_millis(),
    )
    .map_err(|_| Error::Isolated)
}

struct RequestGuard(Waiters, Uuid);
impl Drop for RequestGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.0.lock() {
            set.remove(&self.1);
        }
    }
}
#[derive(Clone)]
pub(crate) struct Network {
    transfer: Arc<arc_swap::ArcSwapOption<Transfer>>,
    pub(crate) export: Arc<std::sync::OnceLock<Exporter>>,
    local: u64,
    roster: Arc<Roster>,
    signer: Arc<SigningKey>,
    channel: Channel,
    waiting: Waiters,
    pub(crate) alive: Arc<AtomicBool>,
    pub(crate) departing: Arc<std::sync::OnceLock<crate::Instance>>,
    pub(crate) clock: Arc<std::sync::OnceLock<(crate::Instance, crate::Clock)>>,
}
fn queue(roster: &Roster, node: u64) -> String {
    format!("astral.raft.v2.{}.{}", hex::encode(roster.cluster), node)
}

/// A separate connection and bounded inbox are used for restriction traffic.
pub(crate) async fn inbox(
    connection: &Connection,
    name: String,
    capacity: i32,
    qos: u16,
) -> Result<(Channel, Consumer), Error> {
    let channel = connection
        .create_channel()
        .await
        .map_err(|_| Error::Transport)?;
    let mut args = FieldTable::default();
    args.insert("x-message-ttl".into(), AMQPValue::LongInt(60_000));
    args.insert("x-max-length-bytes".into(), AMQPValue::LongInt(capacity));
    channel
        .queue_declare(
            name.clone().into(),
            QueueDeclareOptions {
                exclusive: true,
                auto_delete: true,
                ..Default::default()
            },
            args,
        )
        .await
        .map_err(|_| Error::Transport)?;
    channel
        .basic_qos(qos, BasicQosOptions::default())
        .await
        .map_err(|_| Error::Transport)?;
    let consumer = channel
        .basic_consume(
            name.into(),
            "".into(),
            BasicConsumeOptions {
                exclusive: true,
                ..Default::default()
            },
            FieldTable::default(),
        )
        .await
        .map_err(|_| Error::Transport)?;
    Ok((channel, consumer))
}
impl Network {
    pub async fn connect(
        connection: &Connection,
        local: u64,
        roster: Arc<Roster>,
        signer: Arc<SigningKey>,
    ) -> Result<(Self, Consumer), Error> {
        let (channel, consumer) = inbox(
            connection,
            queue(&roster, local),
            32 * 1024 * 1024,
            MAX_RECEIVERS as u16,
        )
        .await?;
        Ok((
            Self {
                local,
                roster,
                signer,
                channel,
                transfer: Default::default(),
                export: Default::default(),
                waiting: Default::default(),
                alive: Arc::new(AtomicBool::new(true)),
                departing: Default::default(),
                clock: Default::default(),
            },
            consumer,
        ))
    }
    pub fn live(&self) -> bool {
        self.alive.load(Ordering::Acquire) && self.channel.status().connected()
    }
    async fn send(&self, to: u64, nonce: Uuid, body: Message) -> Result<(), Error> {
        let mut stage = probe::Span::new(self.local, "encode_sign", Some(nonce));
        let w = Wire {
            cluster: self.roster.cluster,
            to,
            nonce,
            timestamp: unix_ms()?,
            body,
        };
        let bytes = crate::signed::frame::encode(DOMAIN, MAX_FRAME, self.local, &w, &self.signer)?;
        stage.mark(nonce, bytes.len(), "publish");
        let props = BasicProperties::default()
            .with_message_id(nonce.to_string().into())
            .with_content_type("application/octet-stream".into());
        let confirmation = self
            .channel
            .basic_publish(
                "".into(),
                queue(&self.roster, to).into(),
                Default::default(),
                &bytes,
                props,
            )
            .await
            .map_err(|_| Error::Transport)?;
        confirmation.await.map_err(|_| Error::Transport)?;
        stage.finish(true);
        Ok(())
    }
    async fn call(&self, to: u64, request: Message, timeout: Duration) -> Result<Answer, Error> {
        if !self.live() || !self.roster.members.contains_key(&to) || to == self.local {
            return Err(Error::Transport);
        }
        // Count semantic control RPCs separately from Raft heartbeats and
        // replication. A failure before enqueueing still counts as an attempt.
        if matches!(
            request,
            Message::Submit(_) | Message::ReadBarrier | Message::AppliedThrough(_)
        ) {
            tracing::debug!(target:"astral::generation_rpc",peer=to,"generation client RPC");
        }
        let nonce = Uuid::new_v4();
        let (tx, rx) = oneshot::channel();
        {
            let mut waiting = self.waiting.lock().map_err(|_| Error::Isolated)?;
            if waiting.len() >= MAX_OUTSTANDING || waiting.contains_key(&nonce) {
                return Err(Error::Capacity);
            }
            waiting.insert(nonce, (to, tx));
        }
        let _guard = RequestGuard(self.waiting.clone(), nonce);
        tokio::time::timeout(timeout, async {
            self.send(to, nonce, request).await?;
            let span = probe::Span::new(self.local, "reply_wait", Some(nonce));
            let response = rx.await.map_err(|_| Error::Unknown)?;
            span.finish(true);
            Ok(response)
        })
        .await
        .map_err(|_| Error::Unknown)?
    }
    pub async fn submit(
        &self,
        leader: u64,
        record: Record,
        budget: Duration,
    ) -> Result<(u64, Result<(), Error>), Error> {
        match self
            .call(leader, Message::Submit(Box::new(record)), budget)
            .await?
        {
            Answer::Written(index, result) => Ok((index, result)),
            _ => Err(Error::Unknown),
        }
    }
    pub async fn barrier(&self, leader: u64, budget: Duration) -> Result<u64, Error> {
        match self.call(leader, Message::ReadBarrier, budget).await? {
            Answer::Barrier(index) => Ok(index),
            _ => Err(Error::Unknown),
        }
    }
    /// One fresh nonce, signed sender, pin set, destination, exact boot
    /// and full interval. A reply cannot be forwarded as a new sample.
    pub(crate) async fn sample(&self, target: crate::Instance) -> Result<(i64, i64), Error> {
        match self
            .call(
                target.node,
                Message::CheckTime(target),
                Duration::from_millis(1200),
            )
            .await?
        {
            Answer::Sample(by, low, high) if by == target => Ok((low, high)),
            _ => Err(Error::Pending),
        }
    }
    // A shutdown courtesy for a departing peer. This signal never changes
    // the set of serving instances or substitutes for a committed DEPART.
    pub async fn flush_peer(
        &self,
        peer: u64,
        position: u64,
    ) -> Result<Option<crate::Instance>, Error> {
        match self
            .call(
                peer,
                Message::AppliedThrough(position),
                Duration::from_secs(2),
            )
            .await?
        {
            Answer::Observed(through, intent)
                if through >= position && intent.is_none_or(|i| i.node == peer) =>
            {
                Ok(intent)
            }
            _ => Err(Error::Unknown),
        }
    }
    pub async fn run(&self, raft: Raft<Config>, mut consumer: Consumer) {
        struct Disconnected(Arc<AtomicBool>);
        impl Drop for Disconnected {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _live = Disconnected(self.alive.clone());
        let mut jobs = JoinSet::new();
        // Do not allow forwarded client requests awaiting quorum to consume
        // all receive credits needed for their own AppendEntries replies.
        let clients = Arc::new(tokio::sync::Semaphore::new(MAX_RECEIVERS / 2));
        loop {
            tokio::select! {
                Some(done) = jobs.join_next(), if !jobs.is_empty() => {
                    if !matches!(done, Ok(Ok(()))) {
                        break;
                    }
                }
                incoming = consumer.next(), if jobs.len() < MAX_RECEIVERS => {
                    let Some(Ok(delivery)) = incoming else { break };
                    jobs.spawn(self.clone().dispatch(raft.clone(), clients.clone(), delivery));
                }
            }
        }
    }

    async fn dispatch(
        self,
        raft: Raft<Config>,
        clients: Arc<tokio::sync::Semaphore>,
        delivery: lapin::message::Delivery,
    ) -> Result<(), Error> {
        let mut span = probe::Span::new(self.local, "verify_decode", None);
        if let Ok((peer, id, msg)) = Wire::decode(&delivery.data, &self.roster, self.local) {
            span.mark(id, delivery.data.len(), "dispatch");
            if let Message::Response(response) = msg {
                let waiter = {
                    let mut map = self.waiting.lock().map_err(|_| Error::Isolated)?;
                    if map.get(&id).is_some_and(|(target, _)| *target == peer) {
                        map.remove(&id)
                    } else {
                        None
                    }
                };
                span.finish(waiter.is_some_and(|(_, tx)| tx.send(response).is_ok()));
            } else {
                let credit = matches!(
                    &msg,
                    Message::Submit(_) | Message::ReadBarrier | Message::AppliedThrough(_)
                )
                .then(|| clients.try_acquire());
                let answer = if matches!(credit, Some(Err(_))) {
                    Answer::Unavailable
                } else {
                    tokio::time::timeout(Duration::from_secs(8), self.handle(raft, peer, msg))
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or(Answer::Unavailable)
                };
                span.finish(!matches!(answer, Answer::Unavailable));
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    self.send(peer, id, Message::Response(answer)),
                )
                .await;
            }
        }
        // Ephemeral RPC cleanup only. No business state depends on it.
        delivery
            .ack(BasicAckOptions::default())
            .await
            .map_err(|_| Error::Transport)?;
        Ok(())
    }

    async fn handle(&self, raft: Raft<Config>, peer: u64, msg: Message) -> Option<Answer> {
        match msg {
            Message::Authority(instance, recipient, root, id, offset) => {
                if self.clock.get()?.0 != instance
                    || recipient.node != peer
                    || !(offset as usize).is_multiple_of(PART)
                {
                    return None;
                }
                let export = self.export.get()?;
                // Check current holder/recovery identity and committed root on
                // each signed pull. Serialize once, even for a multi-frame root.
                let prepare = export(recipient, root)?;
                let transfer = if offset == 0 {
                    let bytes = tokio::task::spawn_blocking(prepare).await.ok()??;
                    if bytes.is_empty() || bytes.len() > MAX_ROOT {
                        return None;
                    }
                    let t = Arc::new(Transfer {
                        recipient,
                        root,
                        id,
                        bytes,
                    });
                    if t.bytes.len() > PART {
                        let slot = self.transfer.clone();
                        slot.store(Some(t.clone()));
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                            slot.rcu(|entry| entry.clone().filter(|v| v.id != id));
                        });
                    }
                    t
                } else {
                    let t = self.transfer.load_full()?;
                    if (t.id, t.recipient, t.root) != (id, recipient, root) {
                        return None;
                    }
                    t
                };
                let bytes = &transfer.bytes;
                let at = offset as usize;
                if at >= bytes.len() {
                    return None;
                }
                let end = bytes.len().min(at + PART);
                if end == bytes.len() && at > 0 {
                    self.transfer
                        .rcu(|entry| entry.clone().filter(|v| !Arc::ptr_eq(v, &transfer)));
                }
                Some(Answer::Chunk(
                    instance,
                    root,
                    offset,
                    bytes.len() as u32,
                    bytes[at..end].to_vec(),
                ))
            }
            Message::Append(r) => raft.append_entries(r).await.ok().map(Answer::Append),
            Message::Vote(r) => raft.vote(r).await.ok().map(Answer::Vote),
            Message::CheckTime(target) => {
                let (local, clock) = self.clock.get()?;
                if *local != target || local.node != self.local {
                    return None;
                }
                let t = clock.now()?;
                Some(Answer::Sample(*local, t.lower_us, t.upper_us))
            }
            Message::Snapshot(r) => raft.install_snapshot(r).await.ok().map(Answer::Snapshot),
            Message::Submit(r) => {
                let response = raft.client_write(*r).await.ok()?;
                Some(Answer::Written(response.log_id.index, response.data))
            }
            Message::ReadBarrier => Some(Answer::Barrier(
                raft.ensure_linearizable().await.ok()??.index,
            )),
            Message::AppliedThrough(index) => {
                let applied = raft
                    .wait(Some(Duration::from_millis(1600)))
                    .applied_index_at_least(Some(index), "departing generation")
                    .await
                    .ok()?;
                Some(Answer::Observed(
                    applied.last_applied?.index,
                    self.departing.get().copied(),
                ))
            }
            Message::Response(_) => None,
        }
    }
}
pub(crate) struct Peer(Network, u64);
impl RaftNetworkFactory<Config> for Network {
    type Network = Peer;
    async fn new_client(&mut self, target: u64, _: &BasicNode) -> Peer {
        Peer(self.clone(), target)
    }
}
type Rpc<E = openraft::error::Infallible> = RPCError<u64, BasicNode, RaftError<u64, E>>;
fn failed<E: std::error::Error>() -> Rpc<E> {
    RPCError::Unreachable(Unreachable::new(&Error::Transport))
}
impl RaftNetwork<Config> for Peer {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<Config>,
        opt: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, Rpc> {
        match self
            .0
            .call(self.1, Message::Append(rpc), opt.hard_ttl())
            .await
        {
            Ok(Answer::Append(response)) => Ok(response),
            _ => Err(failed()),
        }
    }
    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        opt: RPCOption,
    ) -> Result<VoteResponse<u64>, Rpc> {
        match self
            .0
            .call(self.1, Message::Vote(rpc), opt.hard_ttl())
            .await
        {
            Ok(Answer::Vote(response)) => Ok(response),
            _ => Err(failed()),
        }
    }
    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<Config>,
        opt: RPCOption,
    ) -> Result<InstallSnapshotResponse<u64>, Rpc<InstallSnapshotError>> {
        match self
            .0
            .call(self.1, Message::Snapshot(rpc), opt.hard_ttl())
            .await
        {
            Ok(Answer::Snapshot(response)) => Ok(response),
            _ => Err(failed()),
        }
    }
}

const PART: usize = 256 * 1024;
const MAX_ROOT: usize = 128 * 1024 * 1024;
struct Transfer {
    recipient: crate::Instance,
    root: crate::Fingerprint,
    id: Uuid,
    bytes: Vec<u8>,
}
pub(crate) type Exporter = Arc<
    dyn Fn(
            crate::Instance,
            crate::Fingerprint,
        ) -> Option<Box<dyn FnOnce() -> Option<Vec<u8>> + Send>>
        + Send
        + Sync,
>;
impl Network {
    pub(crate) async fn authority(
        &self,
        peer: crate::Instance,
        recipient: crate::Instance,
        root: crate::Fingerprint,
    ) -> Result<Vec<u8>, Error> {
        let id = Uuid::new_v4();
        let mut result = Vec::new();
        let mut expected = None;
        loop {
            let offset = result.len() as u32;
            let Answer::Chunk(instance, key, start, n, bytes) = self
                .call(
                    peer.node,
                    Message::Authority(peer, recipient, root, id, offset),
                    Duration::from_secs(8),
                )
                .await?
            else {
                return Err(Error::Pending);
            };
            if instance != peer
                || key != root
                || start != offset
                || n <= start
                || n as usize > MAX_ROOT
                || *expected.get_or_insert(n) != n
                || bytes.len() != PART.min((n - start) as usize)
            {
                return Err(Error::Invalid);
            }
            result.extend_from_slice(&bytes);
            if result.len() == n as usize {
                return Ok(result);
            }
        }
    }
}
