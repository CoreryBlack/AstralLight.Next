//! Recovery runs only after an unanswered transfer. The receiving side
//! tells us which authenticated indexes it lacks. An ambiguous business
//! operation is never executed again by this transport.
use super::{
    Address, Error, Flight, Inspection, Instance, Link, Packet, Reply, Waiting, IO, MAX_FLIGHTS,
    PART, REPAIRS,
};
use std::time::Duration;
use tokio::{
    sync::mpsc,
    time::{timeout, timeout_at, Instant},
};
use uuid::Uuid;

struct Group<'a> {
    targets: Vec<super::Target>,
    // Hold the final one or two outstanding marker tickets until the
    // request finishes. The broker may return them after the last byte
    // is queued, especially when the whole stream fits in one burst.
    sent: tokio::sync::OnceCell<Result<super::window::Stream<'a>, Error>>,
}
pub(super) struct Request<'a> {
    flight: Flight<'a>,
    peer: Instance,
    rx: mpsc::Receiver<Reply>,
    group: Option<std::sync::Arc<Group<'a>>>,
}

const INTERVAL: Duration = Duration::from_millis(750);
pub(super) fn all(key: Address) -> Vec<u16> {
    (0..(key.size as usize).div_ceil(PART) as u16).collect()
}

// The first wait retains the ordinary timeout. Only a new, verified
// observation from this flight can move its idle deadline. The outer
// deadline is fixed before the first byte, including all repair rounds.
fn next_deadline(
    deadline: Instant,
    hard_stop: Instant,
    observed: Option<Instant>,
) -> Option<Instant> {
    let at = observed.filter(|at| *at <= deadline)?;
    let next = (at + IO).min(hard_stop);
    (next > deadline).then_some(next)
}

async fn answer(
    rx: &mut mpsc::Receiver<Reply>,
    round: u8,
    received: impl Fn() -> Option<Instant>,
) -> Result<Option<Reply>, Error> {
    let mut deadline = Instant::now() + INTERVAL;
    loop {
        match timeout_at(deadline, rx.recv()).await {
            Ok(None) => return Err(Error::Transport),
            Err(_) => {
                // Do not issue overlapping pulls while the original stream
                // is making progress. The outer I/O deadline never moves.
                let Some(later) = received()
                    .map(|at| at + INTERVAL)
                    .filter(|at| *at > deadline)
                else {
                    return Ok(None);
                };
                deadline = later;
            }
            Ok(Some(Reply::Need(n, _))) if n != round => continue,
            Ok(Some(reply)) => return Ok(Some(reply)),
        }
    }
}

impl Link {
    pub(super) async fn bytes(
        &self,
        targets: &[super::Target],
        k: Address,
        bytes: &[u8],
        pull: bool,
        parts: &[u16],
    ) -> Result<super::window::Stream<'_>, Error> {
        let mut sent = 0;
        let mut stream = super::window::Stream::default();
        let started = Instant::now();
        let mut part = 0;
        let mut span = super::frame::MAX_SPAN;
        while part < bytes.len().div_ceil(PART) {
            if !parts.is_empty() && parts.binary_search(&(part as u16)).is_err() {
                part += 1;
                continue;
            }
            timeout(IO, stream.credit(self, targets, k, sent))
                .await
                .map_err(|_| Error::Unknown)??;
            let take = if parts.is_empty() {
                span
            } else {
                (1..span)
                    .find(|n| parts.binary_search(&((part + n) as u16)).is_err())
                    .unwrap_or(span)
            };
            let data = &bytes[part * PART..((part + take) * PART).min(bytes.len())];
            let result = self
                .send_many(
                    targets,
                    k,
                    Packet::Chunk {
                        pull,
                        offset: (part * PART) as u32,
                        bytes: data.to_vec(),
                    },
                )
                .await;
            match result {
                // Span overflow is local, before a frame can be published.
                // Switch this stream to individual frames after one miss.
                Err(Error::Capacity) if take > 1 => {
                    span = 1;
                    continue;
                }
                size => sent += size?,
            }
            part += take;
        }
        let windows = stream.windows;
        tracing::debug!(operation=%k.op, members=targets.len(), pull, windows, wire_bytes=sent, elapsed_ns=started.elapsed().as_nanos() as u64, "body stream sent");
        #[cfg(test)]
        if bytes.len() > super::window::BURST {
            eprintln!("BODY_STREAM member={} destinations={} pull={pull} windows={windows} wire_bytes={sent} repair_parts={} elapsed_ns={}",targets[0].0.node,targets.len(),parts.len(),started.elapsed().as_nanos());
        }
        Ok(stream)
    }
    async fn transmit(
        &self,
        peer: Instance,
        id: Uuid,
        key: Address,
        offer: Option<&[u8]>,
        parts: Vec<u16>,
    ) -> Result<(), Error> {
        match offer {
            Some(bytes) => self
                .bytes(&[(peer, id)], key, bytes, false, &parts)
                .await
                .map(drop),
            None => self
                .send(peer, id, key, Packet::Fetch { parts })
                .await
                .map(|_| ()),
        }
    }
    // Only the peer named by this flight (or our own receiver for a pull)
    // can report a gap. Never let duplicate hints displace a final receipt.
    pub(super) fn progress(&self, inspection: Inspection, pull: bool, parts: Vec<u16>) {
        let Inspection {
            id,
            peer,
            key,
            round,
        } = inspection;
        if let Ok(mut map) = self.waiting.lock() {
            if let Some(p) = map.get_mut(&id) {
                if p.peer == peer
                    && p.address == key
                    && p.pull == pull
                    && p.last_progress.is_none_or(|n| n < round)
                    && round <= REPAIRS
                    && (if round == 0 { pull } else { !parts.is_empty() })
                {
                    p.last_progress = Some(round);
                    let _ = p.done.try_send(Reply::Need(round, parts));
                }
            }
        }
    }
    fn reserve(&self, peer: Instance, key: Address, pull: bool) -> Result<Request<'_>, Error> {
        if peer.node == self.me.node
            || !self.roster.members.contains_key(&peer.node)
            || !key.valid()
        {
            return Err(Error::Invalid);
        }
        let id = Uuid::new_v4();
        let (done, rx) = mpsc::channel(usize::from(REPAIRS) + 2);
        {
            let mut pending = self.waiting.lock().map_err(|_| Error::Isolated)?;
            if pending.len() >= MAX_FLIGHTS || pending.contains_key(&id) {
                return Err(Error::Capacity);
            }
            pending.insert(
                id,
                Waiting {
                    peer,
                    address: key,
                    pull,
                    done,
                    last_progress: None,
                    last_received: None,
                },
            );
        }
        Ok(Request {
            flight: Flight(self, id),
            peer,
            rx,
            group: None,
        })
    }

    pub(super) fn offers(
        &self,
        peers: &[Instance],
        key: Address,
    ) -> Result<Vec<Request<'_>>, Error> {
        let mut requests = Vec::with_capacity(peers.len());
        for batch in peers.chunks(super::frame::FANOUT) {
            let mut group = batch
                .iter()
                .map(|peer| self.reserve(*peer, key, false))
                .collect::<Result<Vec<_>, _>>()?;
            let outbound = std::sync::Arc::new(Group {
                targets: group.iter().map(|r| (r.peer, r.flight.1)).collect(),
                sent: Default::default(),
            });
            for r in &mut group {
                r.group = Some(outbound.clone());
            }
            requests.extend(group);
        }
        Ok(requests)
    }

    pub(super) async fn pull(&self, peer: Instance, key: Address) -> Result<Reply, Error> {
        self.request(self.reserve(peer, key, true)?, key, None)
            .await
    }

    pub(super) async fn request<'a>(
        &'a self,
        request: Request<'a>,
        key: Address,
        offer: Option<&[u8]>,
    ) -> Result<Reply, Error> {
        let Request {
            flight,
            peer,
            mut rx,
            group,
        } = request;
        let id = flight.1;
        let received = || self.waiting.lock().ok()?.get(&id)?.last_received;
        let start = Instant::now();
        let exchange = async {
            if let Some(bytes) = offer {
                // All waiters exist before the only initial publish. The
                // receiver-specific nonce is also bound to its own receipt.
                let group = group.as_ref().ok_or(Error::Isolated)?;
                group
                    .sent
                    .get_or_init(|| self.bytes(&group.targets, key, bytes, false, &[]))
                    .await
                    .as_ref()
                    .map_err(|e| *e)?;
                #[cfg(test)]
                if self.loss.hold_repair.get() == Some(&key.op) {
                    tokio::time::sleep_until(start + IO + Duration::from_millis(50)).await;
                }
            } else {
                // Inspect and transfer ownership on the sole receiver task.
                // Round zero is local only and cannot be supplied by a peer.
                self.inspections
                    .try_send(Inspection {
                        id,
                        peer,
                        key,
                        round: 0,
                    })
                    .map_err(|_| Error::Capacity)?;
                let initial = match rx.recv().await {
                    Some(Reply::Need(0, parts)) => parts,
                    Some(reply) => return Ok(reply),
                    None => return Err(Error::Transport),
                };
                self.transmit(peer, id, key, None, initial).await?;
            }
            for round in 1..=REPAIRS {
                if let Some(reply) = answer(&mut rx, round, received).await? {
                    if let Reply::Need(_, parts) = reply {
                        self.transmit(peer, id, key, offer, parts).await?;
                        if offer.is_some() && round < REPAIRS {
                            // Repair and probe travel on the same ordered
                            // connection. A lost storage receipt need not
                            // consume another full idle interval.
                            self.send(peer, id, key, Packet::Probe { round: round + 1 })
                                .await?;
                        }
                        continue;
                    }
                    return Ok(reply);
                }
                let query = crate::Phase::start("content_reconcile", key.op);
                if offer.is_some() {
                    self.send(peer, id, key, Packet::Probe { round }).await?;
                } else {
                    self.inspections
                        .try_send(Inspection {
                            id,
                            peer,
                            key,
                            round,
                        })
                        .map_err(|_| Error::Capacity)?;
                }
                match answer(&mut rx, round, || None).await? {
                    Some(Reply::Need(_, parts)) => {
                        tracing::debug!(operation=%key.op,round,missing=parts.len(),"resuming exact content transfer");
                        self.transmit(peer, id, key, offer, parts).await?;
                    }
                    Some(reply) => {
                        query.finish();
                        return Ok(reply);
                    }
                    None => continue,
                }
                query.finish();
            }
            // Exhausting the repair budget does not invalidate a late,
            // matching receipt within the original I/O deadline.
            if offer.is_none() {
                // An idle custodian must not consume the remaining budget
                // needed to continue the same transfer from another signer.
                return answer(&mut rx, 0, received).await?.ok_or(Error::Pending);
            }
            while let Some(reply) = rx.recv().await {
                if !matches!(reply, Reply::Need(..)) {
                    return Ok(reply);
                }
            }
            Err(Error::Transport)
        };
        let hard_stop = start + super::transfer_limit(key.size);
        let mut deadline = start + IO;
        tokio::pin!(exchange);
        loop {
            match timeout_at(deadline, &mut exchange).await {
                Ok(result) => return result,
                Err(_) => {
                    deadline =
                        next_deadline(deadline, hard_stop, received()).ok_or(Error::Unknown)?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::transfer_limit;
    #[test]
    fn body_progress_can_cross_one_io_window_but_cannot_renew_the_operation() {
        let start = Instant::now();
        let first = start + IO;
        let sample = Some(start + Duration::from_secs(9));
        assert_eq!(transfer_limit(435_200), IO);
        assert_eq!(next_deadline(first, first, sample), None);
        let hard = start + transfer_limit(4 * 1024 * 1024);
        assert_eq!(next_deadline(first, hard, None), None);
        assert_eq!(
            next_deadline(first, hard, Some(first + Duration::from_millis(1))),
            None
        );
        let next = next_deadline(first, hard, sample).unwrap();
        assert_eq!(next, start + Duration::from_secs(21));
        assert_eq!(next_deadline(next, hard, sample), None);
        assert_eq!(next_deadline(next, hard, Some(next)), Some(hard));
        assert_eq!(next_deadline(hard, hard, Some(hard)), None);
        assert_eq!(transfer_limit(u32::MAX), Duration::from_secs(45));
    }
}
