//! Closing a serving instance is a committed fact. An AMQP reply, a term
//! change or a peer's shutdown intent can only change how long we wait.
use super::{Cluster, Command, Error, RPC};
use std::future::Future;
use tokio::time::timeout;

impl Cluster {
    /// Don't spend the RPC timeout waiting on a former leader. A change
    /// makes even a locally cancelled write unknown until reconciled.
    async fn during_term<T>(&self, op: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        let leader = self.leader().await?;
        let mut metrics = self.raft.metrics();
        let term = metrics.borrow().current_term;
        tokio::select! {
            biased;
            result = op => result,
            _ = metrics.wait_for(|m| m.current_leader != Some(leader) || m.current_term != term) => Err(Error::Unknown),
        }
    }

    async fn commit_departure(&self) -> Result<(), Error> {
        let mut reconcile = false;
        for _ in 0..6 {
            if self.book().retired(self.identity) {
                return Ok(());
            }
            if reconcile {
                let current = match self.during_term(self.barrier()).await {
                    Ok(book) => book,
                    Err(Error::Pending | Error::Unknown) => continue,
                    Err(error) => return Err(error),
                };
                if current.retired(self.identity) {
                    return Ok(());
                }
                if !current.holds(self.identity) || current.active().next().is_some() {
                    return Err(Error::Pending);
                }
            }
            match self.during_term(self.propose(Command::Depart)).await {
                Ok(_) if self.book().retired(self.identity) => return Ok(()),
                Err(Error::Unknown | Error::Pending) => reconcile = true,
                Err(error) => return Err(error),
                Ok(_) => return Err(Error::Unknown),
            }
        }
        Err(Error::Unknown)
    }

    /// Stop admissions and prove the local exit drained before calling.
    pub(crate) async fn depart(&self) -> Result<(), Error> {
        let before = self.book();
        if before.retired(self.identity) {
            return Ok(());
        }
        if !before.holds(self.identity) {
            return Err(Error::Isolated);
        }
        self.store.content.verify_ingress(before.clone()).await?;
        let _ = self.network.departing.set(self.identity);
        let own = tokio::select! {
            result = timeout(2 * RPC, self.commit_departure()) => result.unwrap_or(Err(Error::Unknown)),
            applied = self.wait(2 * RPC, |b| b.retired(self.identity)) => applied.map(|_|()),
        };
        if !self.book().retired(self.identity) {
            return Err(own.err().unwrap_or(Error::Unknown));
        }

        // Keep voting while a concurrent, locally drained peer finishes.
        // A signed intent may extend this wait. It cannot retire that boot.
        // Allow peers receiving the same shutdown signal to finish their
        // HTTP drains. Expiry is never proof that a peer has stopped.
        let _ = self
            .wait(std::time::Duration::from_secs(3), |b| b.holder_count() == 0)
            .await;
        let current = self.book();
        let position = current.position();
        let _ = self.raft.trigger().heartbeat().await;
        let others = current.holders().filter(|i| i.node != self.identity.node);
        let exiting = futures_util::future::join_all(others.map(|i| async move {
            let who = self
                .network
                .flush_peer(i.node, position)
                .await
                .ok()
                .flatten();
            (who == Some(i)).then_some(i)
        }))
        .await;
        let exiting = exiting.into_iter().flatten().collect::<Vec<_>>();
        if !exiting.is_empty() {
            let _ = self
                .wait(2 * RPC, |b| exiting.iter().all(|i| b.retired(*i)))
                .await;
        }
        // The last commit can belong to a peer removed from holders BEFORE
        // our own call started. Flush to the pinned voters, not just holders.
        let last = self.book();
        if last.holder_count() == 0 || last.position() > position {
            let _ = self.raft.trigger().heartbeat().await;
            let final_position = last.position();
            let voters = self
                .roster
                .members
                .keys()
                .copied()
                .filter(|&n| n != self.identity.node);
            futures_util::future::join_all(voters.map(|node| async move {
                if self.network.flush_peer(node, final_position).await.is_err() {
                    tracing::debug!(
                        peer = node,
                        position = final_position,
                        "peer did not observe final shutdown prefix"
                    );
                }
            }))
            .await;
        }
        tracing::debug!(
            node = self.identity.node,
            position = last.position(),
            remaining = last.holder_count(),
            "committed generation departure"
        );
        Ok(())
    }
}
