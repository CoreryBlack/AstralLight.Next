use super::{
    exchange, reassembly::Pending, Address, Inspection, Link, Packet, Reply, Transfer, IO,
};
use crate::{network::unix_ms, store::ContentStore, Book, Error, Id, Instance, Phase};
use futures_util::StreamExt;
use lapin::{options::BasicAckOptions, Consumer};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{interval, timeout, MissedTickBehavior},
};
use uuid::Uuid;

struct Live(Arc<AtomicBool>);
impl Drop for Live {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release)
    }
}

impl Link {
    fn waiting(&self, id: Uuid, peer: Instance, address: Address, pull: bool) -> bool {
        self.waiting.lock().is_ok_and(|map| {
            map.get(&id)
                .is_some_and(|p| p.address == address && p.peer == peer && p.pull == pull)
        })
    }
    fn resolve(&self, id: Uuid, reply: Reply) {
        let item = self.waiting.lock().ok().and_then(|mut map| map.remove(&id));
        if let Some(p) = item {
            let _ = p.done.try_send(reply);
        }
    }
    async fn fetch(
        &self,
        peer: Instance,
        id: Uuid,
        key: Address,
        parts: Vec<u16>,
    ) -> Result<(), Error> {
        if let Some(bytes) = self.store.load_body(key).await? {
            self.bytes(&[(peer, id)], key, bytes.bytes(), true, &parts)
                .await
                .map(drop)
        } else {
            self.send(peer, id, key, Packet::Missing).await.map(|_| ())
        }
    }
    async fn accept(
        self: &Arc<Self>,
        msg: Transfer,
        incoming: &mut Pending,
        state: &watch::Receiver<Arc<Book>>,
        jobs: &mut JoinSet<Result<(), Error>>,
    ) -> Result<(), Error> {
        let peer = msg.sender;
        let key = msg.address;
        let id = msg.nonce;
        let known = {
            let book = state.borrow();
            if !book.holds(peer) || !book.holds(self.me) {
                return Ok(());
            }
            if book
                .receipt(key.op)
                .is_some_and(|r| r.status.terminal() || r.proposal != key.proposal)
            {
                return Ok(());
            }
            book.custody(key.op).map(|p| p.key)
        };
        match msg.packet {
            Packet::Window => {
                tracing::debug!(target:"astral::generation_transport",local=self.me.node,member=peer.node,"body window observed");
                let _ = timeout(IO, self.send(peer, id, key, Packet::WindowPassed)).await;
            }
            Packet::WindowPassed => {
                // A ticket is consumed once, after verification of both the
                // responder and address. This credits the shared outbound
                // stream only. Every destination still owes its own receipt.
                if let Some(targets) = self.windows.passed(id, peer, key)? {
                    let mut waiting = self.waiting.lock().map_err(|_| Error::Isolated)?;
                    let now = tokio::time::Instant::now();
                    for (target, request) in targets {
                        if let Some(w) = waiting.get_mut(&request) {
                            if !w.pull && w.peer == target && w.address == key {
                                w.last_received = Some(now);
                            }
                        }
                    }
                }
            }
            Packet::Missing => {
                if self.waiting(id, peer, key, true) {
                    self.resolve(id, Reply::Missing)
                }
            }
            Packet::Stored(c) => {
                if self.waiting(id, peer, key, false) {
                    c.verify(&self.roster, key)?;
                    self.resolve(id, Reply::Stored(c));
                }
            }
            Packet::Probe { round } => {
                let reply = if let Some(parts) = incoming.missing(id, peer, key)? {
                    Packet::Need { round, parts }
                } else if let Some(stored) = self.store.verify_body(key).await? {
                    Packet::Stored(self.custody(stored)?)
                } else {
                    Packet::Need {
                        round,
                        parts: exchange::all(key),
                    }
                };
                let _ = timeout(IO, self.send(peer, id, key, reply)).await;
            }
            Packet::Need { round, parts } => self.progress(
                Inspection {
                    id,
                    peer,
                    key,
                    round,
                },
                false,
                parts,
            ),
            Packet::Fetch { parts } => {
                // Only answer for this exact operation under the live
                // holder set. The custodian may trail the requester's OPEN.
                if known.is_some_and(|k| k != key) {
                    return Err(Error::Conflict);
                }
                if jobs.len() < 4 {
                    let link = self.clone();
                    jobs.spawn(async move {
                        match timeout(
                            super::transfer_limit(key.size),
                            link.fetch(peer, id, key, parts),
                        )
                        .await
                        {
                            Ok(Err(Error::Storage | Error::Conflict)) => Err(Error::Storage),
                            _ => Ok(()),
                        }
                    });
                }
            }
            Packet::Chunk {
                pull,
                offset,
                bytes,
            } => {
                if pull {
                    if known != Some(key) || !self.waiting(id, peer, key, true) {
                        return Ok(());
                    }
                } else if known.is_some() {
                    // An OPEN already binds the replica set. A late push
                    // cannot displace a pull or create another reservation.
                    return Ok(());
                }
                let now = Instant::now();
                let remaining = incoming.remaining(id).unwrap_or(key.size as usize);
                let end = offset as usize + bytes.len();
                let mut completed = None;
                for (part, slice) in bytes.chunks(super::PART).enumerate() {
                    let index = offset + (part * super::PART) as u32;
                    #[cfg(test)]
                    if !pull
                        && ((index == 0 && self.omit_first_part.get() == Some(&key.op))
                            || self.loss.chunk(key.op, index, slice.len()))
                    {
                        continue;
                    }
                    completed = incoming.accept(id, peer, key, index, slice, now)?;
                    if completed.is_some() {
                        break;
                    }
                }
                if pull && incoming.remaining(id).unwrap_or(0) < remaining {
                    // Duplicates, invalid offsets and late frames buy no time.
                    if let Some(flight) = self
                        .waiting
                        .lock()
                        .map_err(|_| Error::Isolated)?
                        .get_mut(&id)
                    {
                        flight.last_received = Some(tokio::time::Instant::now());
                    }
                }
                let Some(body) = completed else {
                    if !pull {
                        if let Some(parts) = incoming.gap(id, end) {
                            let _ = timeout(
                                IO,
                                self.send(peer, id, key, Packet::Need { round: 1, parts }),
                            )
                            .await;
                        }
                    }
                    return Ok(());
                };
                let durable = Phase::start("content_sync", key.op);
                let stored = self.store.hold_body(key, body).await?;
                durable.finish();
                let current = state.borrow().clone();
                if current.receipt(key.op).is_some_and(|r| r.status.terminal()) {
                    self.store
                        .release_bodies(current, Some(vec![key.op]))
                        .await?;
                    return Ok(());
                }
                if pull {
                    self.resolve(id, Reply::Received(stored));
                } else {
                    let receipt = self.custody(stored.verified())?;
                    #[cfg(test)]
                    if self.loss.receipt(key.op) {
                        return Ok(());
                    }
                    let _ = timeout(IO, self.send(peer, id, key, Packet::Stored(receipt))).await;
                }
            }
        }
        Ok(())
    }
}
pub(super) async fn run(
    link: Arc<Link>,
    mut consumer: Consumer,
    mut inspections: tokio::sync::mpsc::Receiver<Inspection>,
    state: watch::Receiver<Arc<Book>>,
    live: Arc<AtomicBool>,
) {
    let _live = Live(live);
    let mut pending = Pending::default();
    let mut jobs = JoinSet::new();
    let mut reap = interval(Duration::from_secs(5));
    reap.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            Some(q) = inspections.recv() => {
                if link.waiting(q.id, q.peer, q.key, true) {
                    let approved = state.borrow().custody(q.key.op).is_some_and(|p|
                        p.key == q.key && p.copies.iter().any(|c| c.holder == q.peer));
                    if !approved {
                        link.resolve(q.id, Reply::Missing);
                        continue;
                    }
                    if q.round == 0 {
                        match pending.resume(q.id, q.peer, q.key, Instant::now()) {
                            Ok(parts) => link.progress(q, true, parts),
                            Err(_) => break,
                        }
                        continue;
                    }
                    let parts = match pending.missing(q.id, q.peer, q.key) {
                        Ok(Some(parts)) => parts,
                        Ok(None) => exchange::all(q.key),
                        Err(_) => break,
                    };
                    link.progress(q, true, parts)
                }
            }
            _ = reap.tick() => pending.collect(Instant::now()),
            Some(job) = jobs.join_next(), if !jobs.is_empty() => {
                if !matches!(job, Ok(Ok(()))) {
                    break;
                }
            }
            delivery = consumer.next() => {
                let Some(Ok(delivery)) = delivery else { break };
                let Ok(now) = unix_ms() else { break };
                if let Ok(msg) = Transfer::decode(&delivery.data, &link.roster, link.me, now) {
                    let operation = msg.address.op;
                    match link.accept(msg, &mut pending, &state, &mut jobs).await {
                        Ok(()) => {}
                        Err(Error::Capacity) => {
                            tracing::warn!(%operation, "body capacity withheld a transfer");
                        }
                        Err(error) => {
                            tracing::error!(%operation, ?error, "body custody cannot be proved");
                            break;
                        }
                    }
                }
                // Ephemeral cleanup only. Never used as a storage receipt.
                if delivery.ack(BasicAckOptions::default()).await.is_err() {
                    break;
                }
            }
        }
    }
}

pub(super) async fn cleanup(
    store: ContentStore,
    mut state: watch::Receiver<Arc<Book>>,
    live: Arc<AtomicBool>,
) {
    let _live = Live(live);
    let mut prior = state.borrow_and_update().clone();
    if store.release_bodies(prior.clone(), None).await.is_err() {
        return;
    }
    while state.changed().await.is_ok() {
        let current = state.borrow_and_update().clone();
        let Ok(changes) = current.changes_since(&prior) else {
            break;
        };
        let retired: Vec<Id> = changes
            .into_iter()
            .filter(|k| current.receipt(*k).is_some_and(|r| r.status.terminal()))
            .collect();
        if !retired.is_empty()
            && store
                .release_bodies(current.clone(), Some(retired))
                .await
                .is_err()
        {
            break;
        }
        prior = current;
    }
}
