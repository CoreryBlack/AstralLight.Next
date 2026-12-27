//! Independent deny-only fast path. A header is signed once, never contains
//! business material and is meaningful only to the exact admitted boots. It
//! cannot advance a cursor, acknowledge a drain, amend the book or release a
//! cut. Lost notices are covered by the durable OPEN on the ordinary channel.
use crate::{
    book::{Address, MAX_CONTENT},
    network::{inbox, unix_ms},
    store::Delivery,
    Book, Error, Fingerprint, Instance, Proposal, Roster,
};
use ed25519_dalek::SigningKey;
use futures_util::{future::join_all, StreamExt};
use lapin::{BasicProperties, Channel, Connection};
use serde::{Deserialize, Serialize};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{watch, Semaphore},
    task::JoinHandle,
};

const MAX_NOTICE: usize = 1024 * 1024;
const DOMAIN: &[u8] = b"astral/restriction/v2\0";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Notice {
    cluster: Fingerprint,
    issued_ms: u64,
    at: u64,
    holders: Vec<Instance>,
    header: Proposal,
    length: u32,
    content: Fingerprint,
}
fn queue(cluster: Fingerprint, node: u64) -> String {
    format!("astral.cut.v2.{}.{node}", hex::encode(cluster))
}

impl Notice {
    pub(crate) fn new(book: &Book, plan: &mut Proposal, seal: Address) -> Result<Self, Error> {
        let material = std::mem::take(&mut plan.material);
        let header = plan.clone();
        plan.material = material;
        Ok(Self {
            cluster: book.cluster,
            issued_ms: unix_ms()?,
            at: book.position(),
            holders: book.holders().collect(),
            header,
            length: seal.size,
            content: seal.digest,
        })
    }
    fn encode(&self, key: &SigningKey) -> Result<Vec<u8>, Error> {
        crate::signed::frame::encode(DOMAIN, MAX_NOTICE, self.header.origin.node, self, key)
    }
    fn decode(bytes: &[u8], roster: &Roster, now: u64) -> Result<Self, Error> {
        let (node, msg) = crate::signed::frame::decode::<Self>(DOMAIN, MAX_NOTICE, bytes, roster)?;
        let p = &msg.header;
        if msg.cluster != roster.cluster
            || p.origin.node != node
            || msg.issued_ms.abs_diff(now) >= 60_000
            || p.expires_ms <= 0
            || p.expires_ms as u64 <= now
            || !p.restriction
            || !p.material.is_empty()
            || !(1..=MAX_CONTENT).contains(&(msg.length as usize))
            || msg.content == [0; 32]
            || msg.holders.len() > roster.members.len()
            || p.qualification.is_empty()
        {
            return Err(Error::Invalid);
        }
        Book::validate_header(p.origin, p)?;
        Ok(msg)
    }
    fn accept(&self, local: Instance, book: &Book, delivery: &Delivery) -> Result<(), Error> {
        let p = &self.header;
        if local.node == p.origin.node
            || self.cluster != book.cluster
            || self.at == 0
            || self.at > book.position()
            || !book.admitted(local)
            || !book.holders().eq(self.holders.iter().copied())
        {
            return Err(Error::Isolated);
        }
        let proposal = p.commitment(self.length as usize, self.content);
        if let Some(r) = book.receipt(p.id) {
            // OPEN installs synchronously. A delayed duplicate after ACTIVATE
            // must not manufacture a new local hold.
            return if r.proposal == proposal {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        book.validate_base(p)?;
        book.validate_edit(p)?;
        delivery.early(local, p, proposal)
    }
}

/// Losing the consumer, including a task cancellation, invalidates the same
/// local delivery predicate used by the ordinary stream and socket terminals.
struct Live(Arc<AtomicBool>);
impl Drop for Live {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release)
    }
}
pub(crate) struct Lane {
    _connection: Arc<Connection>,
    channel: Channel,
    budget: Semaphore,
    worker: JoinHandle<()>,
}
impl Drop for Lane {
    fn drop(&mut self) {
        self.worker.abort()
    }
}
impl Lane {
    pub(crate) async fn start(
        connection: Arc<Connection>,
        local: Instance,
        roster: Arc<Roster>,
        state: watch::Receiver<Arc<Book>>,
        delivery: Delivery,
        alive: Arc<AtomicBool>,
    ) -> Result<Self, Error> {
        let (channel, mut consumer) = inbox(
            &connection,
            queue(roster.cluster, local.node),
            16 * 1024 * 1024,
            8,
        )
        .await?;
        let live = Live(alive);
        let worker = tokio::spawn(async move {
            let _live = live;
            while let Some(Ok(packet)) = consumer.next().await {
                // Retain the watch borrow only across the synchronous CAS:
                // publication of a terminal receipt cannot race past this cut.
                if let Ok(msg) =
                    unix_ms().and_then(|now| Notice::decode(&packet.data, &roster, now))
                {
                    // Receipt of an authenticated header precedes qualification
                    // and the local restriction. Never count this as a drain.
                    crate::Phase::start("priority_received", msg.header.id).finish();
                    if let Err(error) = msg.accept(local, &state.borrow(), &delivery) {
                        tracing::debug!(?error,operation=%msg.header.id,"ignored unqualified priority header");
                    }
                }
                // This transport acknowledgement has no authority. The
                // signer never treats it as an execution acknowledgement.
                if packet.ack(Default::default()).await.is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            _connection: connection,
            channel,
            budget: Semaphore::new(32),
            worker,
        })
    }
    pub(crate) fn live(&self) -> bool {
        !self.worker.is_finished() && self.channel.status().connected()
    }
    pub(crate) async fn announce(&self, notice: Notice, key: &SigningKey) -> Result<(), Error> {
        let plan = &notice.header;
        let _slot = self.budget.try_acquire().map_err(|_| Error::Capacity)?;
        let timer = crate::Phase::start("priority_send", plan.id);
        let bytes = notice.encode(key)?;
        let properties = BasicProperties::default().with_message_id(plan.id.to_string().into());
        let sends = notice
            .holders
            .iter()
            .filter(|i| **i != plan.origin)
            .map(|i| async {
                let published = self
                    .channel
                    .basic_publish(
                        "".into(),
                        queue(notice.cluster, i.node).into(),
                        Default::default(),
                        &bytes,
                        properties.clone(),
                    )
                    .await?;
                published.await
            });
        let result = tokio::time::timeout(Duration::from_secs(1), join_all(sends))
            .await
            .map_err(|_| Error::Transport)?;
        if result.iter().any(Result::is_err) {
            return Err(Error::Transport);
        }
        timer.finish();
        Ok(())
    }
}

#[cfg(test)]
mod tests;
