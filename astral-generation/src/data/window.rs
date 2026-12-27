//! Bound encoded bytes queued by one stream without making a broker ACK or
//! a transport watermark count as custody. Data and watermark share the
//! targeted FIFO. Every resumed burst still requires whole-body verification.
use super::{Address, Error, Instance, Link, Packet, Target, MAX_FLIGHTS, REPAIRS};
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::sync::oneshot;
use uuid::Uuid;

pub(super) const BURST: usize = 3 * 1024 * 1024;
const RECHECK: Duration = Duration::from_millis(750);

struct Ticket {
    peers: Vec<Target>,
    key: Address,
    ready: oneshot::Sender<()>,
}

#[derive(Default)]
pub(super) struct Windows(Mutex<HashMap<Uuid, Ticket>>);
struct Window<'a> {
    owner: &'a Windows,
    nonce: Uuid,
    receiver: oneshot::Receiver<()>,
}

impl Drop for Window<'_> {
    fn drop(&mut self) {
        if let Ok(mut entries) = self.owner.0.lock() {
            entries.remove(&self.nonce);
        }
    }
}

impl Windows {
    fn begin(&self, peers: Vec<Target>, key: Address) -> Result<Window<'_>, Error> {
        let nonce = Uuid::new_v4();
        let (ready, receiver) = oneshot::channel();
        let mut entries = self.0.lock().map_err(|_| Error::Isolated)?;
        if entries.len() >= MAX_FLIGHTS || entries.contains_key(&nonce) {
            return Err(Error::Capacity);
        }
        entries.insert(nonce, Ticket { peers, key, ready });
        Ok(Window {
            owner: self,
            nonce,
            receiver,
        })
    }

    pub(super) fn passed(
        &self,
        nonce: Uuid,
        peer: Instance,
        key: Address,
    ) -> Result<Option<Vec<Target>>, Error> {
        let mut entries = self.0.lock().map_err(|_| Error::Isolated)?;
        if entries
            .get(&nonce)
            .is_some_and(|t| t.peers.iter().any(|(member, _)| *member == peer) && t.key == key)
        {
            if let Some(ticket) = entries.remove(&nonce) {
                drop(entries);
                let _ = ticket.ready.send(());
                return Ok(Some(ticket.peers));
            }
        }
        Ok(None)
    }
}

// Keep enough data in flight to overlap encoding, delivery, and the return
// path. Limit each of the four possible streams to three 1 MiB intervals
// plus one wire frame per interval, below the 16 MiB receiver queue.
const IN_FLIGHT: usize = 3;

#[derive(Default)]
pub(super) struct Stream<'a> {
    outstanding: std::collections::VecDeque<Window<'a>>,
    mark: usize,
    pub(super) windows: usize,
}

impl<'a> Stream<'a> {
    pub(super) async fn credit(
        &mut self,
        link: &'a Link,
        targets: &[Target],
        key: Address,
        sent: usize,
    ) -> Result<(), Error> {
        if sent - self.mark < BURST / IN_FLIGHT {
            return Ok(());
        }
        let window = link.windows.begin(targets.to_vec(), key)?;
        let watermark = |nonce| {
            targets
                .iter()
                .map(|(peer, _)| (*peer, nonce))
                .collect::<Vec<_>>()
        };
        link.send_many(&watermark(window.nonce), key, Packet::Window)
            .await?;
        self.outstanding.push_back(window);
        self.mark = sent;
        self.windows += 1;
        tracing::debug!(target:"astral::generation_transport",members=targets.len(),windows=self.windows,wire_bytes=sent,"body window queued");
        if self.outstanding.len() < IN_FLIGHT {
            return Ok(());
        }
        let mut oldest = self.outstanding.pop_front().ok_or(Error::Isolated)?;
        for _ in 1..REPAIRS {
            if let Ok(result) = tokio::time::timeout(RECHECK, &mut oldest.receiver).await {
                return result.map_err(|_| Error::Transport);
            }
            // Re-send just the original watermark. It creates no receipts.
            link.send_many(&watermark(oldest.nonce), key, Packet::Window)
                .await?;
        }
        (&mut oldest.receiver).await.map_err(|_| Error::Transport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Id;

    #[test]
    fn only_this_streams_peer_can_return_its_window_and_cancellation_releases_capacity() {
        let windows = Windows::default();
        let source = Instance::fresh(1);
        let peer = Instance::fresh(2);
        let key = Address {
            op: Id::from_bytes([4; 16]),
            origin: source,
            proposal: [7; 32],
            digest: [8; 32],
            size: 256,
            restriction: false,
        };
        let target = (peer, Uuid::new_v4());
        let mut ticket = windows.begin(vec![target], key).unwrap();
        let other = Address {
            digest: [5; 32],
            ..key
        };
        windows
            .passed(ticket.nonce, Instance::fresh(2), key)
            .unwrap();
        windows.passed(ticket.nonce, peer, other).unwrap();
        windows.passed(Uuid::new_v4(), peer, key).unwrap();
        assert_eq!(
            ticket.receiver.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        assert_eq!(
            windows.passed(ticket.nonce, peer, key).unwrap(),
            Some(vec![target])
        );
        assert_eq!(ticket.receiver.try_recv(), Ok(()));
        assert_eq!(windows.passed(ticket.nonce, peer, key).unwrap(), None);
        let full = (0..MAX_FLIGHTS)
            .map(|_| windows.begin(vec![target], key).unwrap())
            .collect::<Vec<_>>();
        assert!(matches!(
            windows.begin(vec![target], key),
            Err(Error::Capacity)
        ));
        drop(full);
        assert!(windows.0.lock().unwrap().is_empty());
    }
}
