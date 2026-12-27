//! A bounded observation of the replicated startup slot. The holder is
//! bound to this boot, local fence and exact pinned voter. It cannot grant a
//! live read, transfer an object, or exclude a disconnected service.
use super::{GovernanceFenceNode, GovernanceFenceNodeError as Error};
use astral_generation::Cluster;
use policy_engine::unified_request_fence::LocalRequestFence;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub struct GovernanceFenceNodeOwnership {
    cluster: Option<Arc<Cluster>>,
    node_owner: Arc<()>,
    fence: Arc<LocalRequestFence>,
}
pub struct GovernanceFenceOwnershipObservation {
    owner: Arc<GovernanceFenceNodeOwnership>,
    observed_at: Instant,
    deadline: Instant,
}
impl GovernanceFenceOwnershipObservation {
    pub(crate) fn observed_at(&self) -> Instant {
        self.observed_at
    }
    pub(crate) fn is_current_for(&self, node: &GovernanceFenceNode) -> bool {
        self.owner.current(node) && Instant::now() < self.deadline
    }
}
impl GovernanceFenceNodeOwnership {
    #[cfg(feature = "test-support")]
    pub fn isolated_fixture(node: &GovernanceFenceNode) -> Result<Self, Error> {
        node.fence.isolate().map_err(|_| Error::Unknown)?;
        Ok(Self {
            cluster: None,
            node_owner: node.owner.clone(),
            fence: node.fence.clone(),
        })
    }
    fn current(&self, node: &GovernanceFenceNode) -> bool {
        if !Arc::ptr_eq(&self.node_owner, &node.owner) || !Arc::ptr_eq(&self.fence, &node.fence) {
            return false;
        }
        match &self.cluster {
            Some(cluster) => {
                cluster.connected()
                    && cluster.cluster_id() == *node.membership.digest()
                    && cluster.book().recovering() == Some(cluster.instance())
                    && node
                        .membership
                        .members()
                        .get(cluster.instance().node as usize - 1)
                        .is_some_and(|v| v.node_id() == node.node)
            }
            None => cfg!(feature = "test-support"),
        }
    }
    pub async fn observe(
        self: &Arc<Self>,
        node: &GovernanceFenceNode,
        timeout: Duration,
    ) -> Result<GovernanceFenceOwnershipObservation, Error> {
        if timeout.is_zero() || timeout > Duration::from_secs(5) {
            return Err(Error::Invalid);
        }
        let observed_at = Instant::now();
        let deadline = observed_at
            .checked_add(Duration::from_secs(5))
            .ok_or(Error::Invalid)?;
        if !self.current(node) {
            let _ = self.fence.isolate();
            return Err(Error::Unknown);
        }
        Ok(GovernanceFenceOwnershipObservation {
            owner: self.clone(),
            observed_at,
            deadline,
        })
    }
}
impl Drop for GovernanceFenceNodeOwnership {
    fn drop(&mut self) {
        // Releasing an uncommitted startup slot cannot open the listener.
        if self
            .cluster
            .as_ref()
            .is_none_or(|c| !c.book().admitted(c.instance()))
        {
            let _ = self.fence.isolate();
        }
    }
}
