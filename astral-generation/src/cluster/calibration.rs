//! Clock cross-checks travel on the authenticated control channel. They
//! do not participate in business RPCs, grant service authority, or advance
//! an expiry. Only this boot's kernel sample can supply a local UTC bound.
use super::Cluster;
use crate::{Clock, Error};
use futures_util::future::join_all;

impl Cluster {
    pub(crate) fn bind_clock(&self, clock: Clock) -> Result<(), Error> {
        self.network
            .clock
            .set((self.instance(), clock))
            .map_err(|_| Error::Conflict)
    }
    pub(crate) async fn compare_time(&self, clock: &Clock, round: u64) -> Result<(), Error> {
        let members = self.book();
        let local = self.instance();
        if !members.admitted(local) {
            return Err(Error::Pending);
        }
        let peers = members
            .holders()
            .filter(|p| *p != local)
            .collect::<Vec<_>>();
        if peers.is_empty() {
            return clock.now().ok_or(Error::Isolated).map(|_| ());
        }
        // Rotate the comparison pair, with one independent request per
        // peer. The worst case is two concurrent samples per clock tick.
        let start = local.node.wrapping_add(round) % peers.len() as u64;
        let targets = peers
            .iter()
            .cycle()
            .skip(start as usize)
            .take(peers.len().min(2));
        let results = join_all(targets.map(|&target| async move {
            let sent = clock.now().ok_or(Error::Isolated)?;
            let (low, high) = self.network.sample(target).await?;
            if !self.book().admitted(target) {
                return Err(Error::Pending);
            }
            clock.compare_peer(sent, low, high).ok_or(Error::Isolated)?;
            tracing::debug!(node=local.node, peer=target.node, boot=%target.boot,
                local_width_us=sent.upper_us-sent.lower_us, peer_width_us=high-low,
                rtt_ns=sent.sampled.elapsed().as_nanos() as u64,"generation clock comparison");
            Ok(())
        }))
        .await;
        if results.contains(&Err(Error::Isolated)) {
            return Err(Error::Isolated);
        }
        if !results.contains(&Ok(())) {
            return Err(Error::Pending);
        }
        Ok(())
    }
}
