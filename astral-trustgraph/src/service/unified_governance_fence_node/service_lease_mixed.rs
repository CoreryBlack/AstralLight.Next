//! Candidate service lease renewal against both durable fence families.
//!
//! This component is not wired to a worker and does not prove ingress or
//! writer coverage. Failure or cancellation isolates the local fence.

use astral_db::{
    unified_governance_fence::{FenceNodeState, SessionFenceVerifier},
    unified_session_barrier::lock_combined_recovery_fences,
};
use policy_engine::unified_request_fence::{LocalServiceLeaseEpoch, MAX_LOCAL_SERVICE_LEASE};
use sqlx::Connection;
use std::time::{Duration, Instant};

use super::{GovernanceFenceNode, GovernanceFenceNodeError, GovernanceFenceNodeOwnership};

struct IsolateUnlessComplete<'a> {
    node: &'a GovernanceFenceNode,
    complete: bool,
}

impl Drop for IsolateUnlessComplete<'_> {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.node.fence.isolate();
        }
    }
}

impl GovernanceFenceNode {
    /// Retain database membership and both active sets through a single local
    /// lease update. Node ownership is checked before the database snapshot;
    /// the deadline starts before that check and cannot be extended by delays.
    pub async fn renew_owned_mixed_candidate_service_lease(
        &self,
        ownership: &GovernanceFenceNodeOwnership,
        verifier: &SessionFenceVerifier,
        epoch: &LocalServiceLeaseEpoch,
        valid_for: Duration,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if valid_for.is_zero()
            || valid_for > MAX_LOCAL_SERVICE_LEASE
            || timeout.is_zero()
            || timeout > valid_for
            || !verifier.matches_membership(&self.membership)
            || verifier.matches_identity_key(&self.signer.verifying_key().to_bytes())
        {
            return Err(Error::Invalid);
        }
        let started = Instant::now();
        let deadline = started.checked_add(timeout).ok_or(Error::Invalid)?;
        let mut guard = IsolateUnlessComplete {
            node: self,
            complete: false,
        };
        let result = tokio::time::timeout_at(deadline.into(), async {
            ownership.check(self).await?;
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let mut combined = lock_combined_recovery_fences(
                &mut tx,
                &self.database,
                &self.membership,
                &self.verifier,
                &self.governance,
                verifier,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let member = combined
                .sessions()
                .state()
                .membership()
                .nodes()
                .iter()
                .find(|member| member.node_id() == self.node)
                .ok_or(Error::Unknown)?;
            if member.state() != FenceNodeState::Ready
                || member.incarnation_id() != Some(self.incarnation)
                || member.generation() != self.runtime_generation().get()
                || !self.fence.service_lease_epoch_is_current(epoch)
            {
                return Err(Error::Unknown);
            }
            self.database
                .verify_in_tx(combined.transaction())
                .await
                .map_err(|_| Error::Unknown)?;
            if Instant::now() >= deadline {
                return Err(Error::Unknown);
            }
            let governance: Vec<_> = combined
                .governance()
                .iter()
                .map(|item| item.plan())
                .collect();
            let sessions: Vec<_> = combined
                .sessions()
                .plans()
                .iter()
                .map(|item| &item.signed_plan().material)
                .collect();
            self.fence
                .renew_service_lease_for_mixed_plans(
                    epoch,
                    started,
                    valid_for,
                    &governance,
                    &sessions,
                )
                .map_err(|_| Error::Unknown)?;
            drop(combined);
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
        result
    }
}
