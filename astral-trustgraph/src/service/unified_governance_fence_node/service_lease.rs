//! Renew only while the pinned writer's active plans are locally fenced.
//!
//! This is a deny-only candidate, not proof of deployment-wide writer,
//! transport, membership ownership, or recovery admission.

use super::*;
use astral_db::unified_governance_fence::lock_active_fence_snapshot;
use policy_engine::unified_request_fence::{LocalServiceLeaseEpoch, MAX_LOCAL_SERVICE_LEASE};

struct UnsettledRenewal<'a> {
    fence: &'a LocalRequestFence,
    complete: bool,
}
impl Drop for UnsettledRenewal<'_> {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.fence.isolate();
        }
    }
}

impl GovernanceFenceNode {
    /// Test-only renewal without a session ownership proof. Observe the
    /// complete signed active barrier set on the pinned writer,
    /// recheck this exact READY incarnation, and renew only while every plan
    /// remains installed in the local fence. The database snapshot locks stay
    /// held until after the local transition. No broker call occurs under DB
    /// locks. A failure, cancellation, timeout or uncertain cleanup isolates.
    /// This must never be used for production service admission.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn renew_candidate_service_lease(
        &self,
        epoch: &LocalServiceLeaseEpoch,
        valid_for: Duration,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        self.renew_candidate_service_lease_from(epoch, Instant::now(), valid_for, timeout)
            .await
    }

    /// Renew only after checking the dedicated node ownership session. The
    /// local deadline is anchored before the ownership query, so a successor
    /// which acquired the same lock and waited the maximum lease window does
    /// not overlap this renewal. All serving incarnations and writer failover
    /// must independently obey the same protocol.
    pub async fn renew_owned_candidate_service_lease(
        &self,
        ownership: &super::GovernanceFenceNodeOwnership,
        epoch: &LocalServiceLeaseEpoch,
        valid_for: Duration,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if valid_for.is_zero()
            || valid_for > MAX_LOCAL_SERVICE_LEASE
            || timeout.is_zero()
            || timeout > valid_for
        {
            return Err(Error::Invalid);
        }
        let started = Instant::now();
        let deadline = started.checked_add(timeout).ok_or(Error::Invalid)?;
        let mut guard = UnsettledRenewal {
            fence: &self.fence,
            complete: false,
        };
        let result = tokio::time::timeout_at(deadline.into(), async {
            ownership.check(self).await?;
            self.renew_candidate_service_lease_from(epoch, started, valid_for, timeout)
                .await
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        if result.is_ok() {
            guard.complete = true;
        }
        result
    }

    async fn renew_candidate_service_lease_from(
        &self,
        epoch: &LocalServiceLeaseEpoch,
        started: Instant,
        valid_for: Duration,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if valid_for.is_zero()
            || valid_for > MAX_LOCAL_SERVICE_LEASE
            || timeout.is_zero()
            || timeout > valid_for
        {
            return Err(Error::Invalid);
        }
        let deadline = started.checked_add(timeout).ok_or(Error::Invalid)?;
        let mut guard = UnsettledRenewal {
            fence: &self.fence,
            complete: false,
        };
        let result = tokio::time::timeout_at(deadline.into(), async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let mut snapshot = lock_active_fence_snapshot(
                &mut tx,
                &self.database,
                &self.membership,
                &self.verifier,
                &self.governance,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let node = snapshot
                .nodes()
                .iter()
                .find(|node| node.node_id() == self.node)
                .ok_or(Error::Unknown)?;
            if node.state() != FenceNodeState::Ready
                || node.incarnation_id() != Some(self.incarnation)
                || node.generation() != self.runtime_generation().get()
                || !self.fence.service_lease_epoch_is_current(epoch)
            {
                return Err(Error::Unknown);
            }
            snapshot
                .recheck_writer(&self.database)
                .await
                .map_err(|_| Error::Unknown)?;
            if Instant::now() >= deadline {
                return Err(Error::Unknown);
            }
            let plans: Vec<_> = snapshot.plans().iter().map(|item| item.plan()).collect();
            self.fence
                .renew_service_lease_for_plans(epoch, started, valid_for, &plans)
                .map_err(|_| Error::Unknown)?;
            drop(snapshot);
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            if Instant::now() >= deadline || !self.fence.service_lease_epoch_is_current(epoch) {
                return Err(Error::Unknown);
            }
            Ok(())
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        if result.is_ok() {
            guard.complete = true;
        }
        metrics::histogram!("astral_unified_node_candidate_lease_renew_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_node_candidate_lease_renew_total", "outcome" => if result.is_ok() { "renewed" } else { "isolated" }).increment(1);
        result
    }
}
