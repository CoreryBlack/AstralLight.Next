//! Authenticated data plane, with its own AMQP connection and replica
//! store. A transfer earns one signed durable receipt, never a vote per
//! chunk. The restriction lane operates independently of this connection.
use crate::{
    book::{Address, Custody, Proof, PART},
    store::{ContentStore, StoredBody},
    Book, Error, Id, Instance, Phase, Roster,
};
use ed25519_dalek::SigningKey;
use futures_util::{stream, StreamExt};
use lapin::{BasicProperties, Channel, Connection};
use std::{
    collections::HashMap,
    sync::{atomic::AtomicBool, Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};
use uuid::Uuid;

mod exchange;
mod frame;
mod reassembly;
mod receive;
mod window;
use frame::{Packet, Target, Transfer};
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::uncompressed_fixture;

const MAX_FLIGHTS: usize = 256;
const REPAIRS: u8 = 3;
// Single-message I/O and the maximum silence within a body flight.
// Accounting for a slow but advancing stream must never renew a signature,
// a reservation in Pending, or the single deadline across custodians.
const IO: Duration = Duration::from_secs(12);

fn transfer_limit(size: u32) -> Duration {
    // One window fits in the ordinary I/O budget. Allow up to 4 s per
    // extra MiB, but leave 15 s before the 60 s reassembly expiry.
    let additional = size.div_ceil(1024 * 1024).saturating_sub(1);
    (IO + Duration::from_secs(4 * u64::from(additional))).min(Duration::from_secs(45))
}

/// A response always matches one pending exchange and boot. Missing and
/// lost exchanges are different, but neither proves a durable copy.
enum Reply {
    Need(u8, Vec<u16>),
    Stored(Custody),
    Received(StoredBody),
    Missing,
}
struct Waiting {
    peer: Instance,
    address: Address,
    pull: bool,
    done: mpsc::Sender<Reply>,
    last_progress: Option<u8>,
    last_received: Option<tokio::time::Instant>,
}
struct Flight<'a>(&'a Link, Uuid);
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.0.waiting.lock() {
            map.remove(&self.1);
        }
    }
}

struct Inspection {
    id: Uuid,
    peer: Instance,
    key: Address,
    round: u8,
}
struct Link {
    inspections: mpsc::Sender<Inspection>,
    me: Instance,
    roster: Arc<Roster>,
    signer: Arc<SigningKey>,
    store: ContentStore,
    channel: Channel,
    waiting: Mutex<HashMap<Uuid, Waiting>>,
    windows: window::Windows,
    #[cfg(test)]
    omit_first_part: std::sync::OnceLock<Id>,
    #[cfg(test)]
    loss: tests::Loss,
}

impl Link {
    fn custody(&self, body: crate::store::StoredAddress) -> Result<Custody, Error> {
        Custody::sign(self.roster.cluster, body.key(), self.me, &self.signer)
    }
    async fn send(
        &self,
        peer: Instance,
        id: Uuid,
        key: Address,
        packet: Packet,
    ) -> Result<usize, Error> {
        self.send_many(&[(peer, id)], key, packet).await
    }

    async fn send_many(
        &self,
        targets: &[Target],
        key: Address,
        packet: Packet,
    ) -> Result<usize, Error> {
        use lapin::types::{AMQPValue, FieldTable};
        let (&(peer, id), extra) = targets
            .split_first()
            .filter(|_| targets.len() <= frame::FANOUT)
            .ok_or(Error::Invalid)?;
        let mut envelope = Transfer::new(self.roster.cluster, self.me, peer, id, key, packet)?;
        let mut props = BasicProperties::default()
            .with_message_id(id.to_string().into())
            .with_content_type("application/octet-stream".into());
        if !extra.is_empty() {
            let mut headers = FieldTable::default();
            let routes = extra
                .iter()
                .map(|(dest, _)| AMQPValue::LongString(route(&self.roster, dest.node).into()))
                .collect::<Vec<_>>();
            headers.insert("CC".into(), AMQPValue::FieldArray(routes.into()));
            props = props.with_headers(headers);
            envelope.copies.extend_from_slice(extra);
        }
        let bytes = envelope.encode(&self.signer)?;
        let route = route(&self.roster, peer.node);
        let confirm = self
            .channel
            .basic_publish("".into(), route.into(), Default::default(), &bytes, props)
            .await
            .map_err(|_| Error::Transport)?;
        confirm.await.map_err(|_| Error::Transport)?;
        Ok(bytes.len())
    }
}

fn route(pins: &Roster, node: u64) -> String {
    format!("astral.body.v3.{}.{node}", hex::encode(pins.cluster))
}

pub(crate) struct Lane {
    link: Arc<Link>,
    connection: Arc<Connection>,
    reader: JoinHandle<()>,
    cleanup: JoinHandle<()>,
}
impl Drop for Lane {
    fn drop(&mut self) {
        self.reader.abort();
        self.cleanup.abort();
    }
}
pub(crate) struct Local {
    pub me: Instance,
    pub roster: Arc<Roster>,
    pub signer: Arc<SigningKey>,
    pub store: ContentStore,
}
impl Lane {
    pub async fn start(
        connection: Arc<Connection>,
        local: Local,
        book: watch::Receiver<Arc<Book>>,
        live: Arc<AtomicBool>,
    ) -> Result<Self, Error> {
        let Local {
            me,
            roster,
            signer,
            store,
        } = local;
        let (channel, consumer) =
            crate::network::inbox(&connection, route(&roster, me.node), 16 * 1024 * 1024, 32)
                .await?;
        let (inspections, requests) = mpsc::channel(MAX_FLIGHTS);
        let link = Arc::new(Link {
            inspections,
            me,
            roster,
            signer,
            channel,
            store,
            waiting: Default::default(),
            windows: Default::default(),
            #[cfg(test)]
            omit_first_part: std::sync::OnceLock::new(),
            #[cfg(test)]
            loss: tests::Loss::default(),
        });
        let reader = tokio::spawn(receive::run(
            link.clone(),
            consumer,
            requests,
            book.clone(),
            live.clone(),
        ));
        let cleanup = tokio::spawn(receive::cleanup(link.store.clone(), book, live));
        Ok(Self {
            link,
            connection,
            reader,
            cleanup,
        })
    }
    #[cfg(test)]
    pub(crate) fn omit_offer_fragment(&self, op: Id) {
        self.link.omit_first_part.set(op).unwrap();
    }
    pub fn live(&self) -> bool {
        !self.reader.is_finished()
            && !self.cleanup.is_finished()
            && self.connection.status().connected()
            && self.link.channel.status().connected()
    }

    /// Called only after the origin has synced the complete ingress record
    /// and its body in the same transaction. Independent sends can overlap.
    pub async fn replicate(&self, b: &Book, body: &StoredBody) -> Result<Proof, Error> {
        let key = body.address();
        let bytes = body.bytes();
        let phase = Phase::start("content_custody", key.op);
        let me = self.link.me;
        if key.origin != me || !b.admitted(me) || !key.valid() || bytes.len() != key.size as usize {
            return Err(Error::Isolated);
        }
        let required = self.link.roster.members.len() / 2 + 1;
        let mut copies = vec![self.link.custody(body.verified())?];
        let peers = b.holders().filter(|i| *i != me).collect::<Vec<_>>();
        if peers.len() + 1 < required {
            return Err(Error::Pending);
        }
        let deadline = tokio::time::Instant::now() + transfer_limit(key.size);
        let mut pending = self.link.offers(&peers, key)?.into_iter();
        let mut offers = stream::FuturesUnordered::new();
        while copies.len() < required {
            while offers.len() < frame::FANOUT {
                let Some(request) = pending.next() else { break };
                offers.push(self.link.request(request, key, Some(bytes)));
            }
            match tokio::time::timeout_at(deadline, offers.next()).await {
                Ok(Some(Ok(Reply::Stored(c)))) => copies.push(c),
                Ok(Some(Err(Error::Conflict | Error::Isolated))) => return Err(Error::Isolated),
                Ok(Some(_)) => continue,
                Ok(None) | Err(_) => return Err(Error::Unknown),
            }
        }
        copies.sort_unstable_by_key(|c| c.holder.node);
        phase.finish();
        Ok(Proof { key, copies })
    }

    /// Read each active proposal at most once per local publication. A
    /// damaged replica is evidence of divergence, not a cache miss.
    pub async fn materialize(&self, b: &Book, op: Id) -> Result<(), Error> {
        if b.material(op).is_some() {
            return Ok(());
        }
        let proof = b.custody(op).ok_or(Error::Conflict)?;
        let k = proof.key;
        b.load_once(k, async {
            let phase = Phase::start("content_load", op);
            let bytes = match self.link.store.load_body(k).await? {
                Some(bytes) => bytes,
                None => {
                    let fetch = Phase::start("content_fetch", op);
                    // One buffer and one total deadline, even when falling
                    // back from an unavailable holder to the next signer.
                    let found = tokio::time::timeout(transfer_limit(k.size), async {
                        for peer in proof.copies.iter().map(|c| c.holder) {
                            if peer.node == self.link.me.node {
                                continue;
                            }
                            match self.link.pull(peer, k).await {
                                Ok(Reply::Received(bytes)) => return Ok(bytes),
                                Err(Error::Isolated | Error::Conflict) => {
                                    return Err(Error::Isolated)
                                }
                                _ => continue,
                            }
                        }
                        Err(Error::Pending)
                    })
                    .await
                    .map_err(|_| Error::Unknown)??;
                    fetch.finish();
                    found
                }
            };
            phase.finish();
            Ok(bytes)
        })
        .await
    }
}
