//! Owned lease renewal against both durable fence families.
//!
//! This is the production renewal path for recovered nodes. It does not prove
//! external ingress or writer coverage. Failure or cancellation isolates.

use astral_db::{
    unified_governance_fence::{ActiveFencePhase, FenceNodeState, SessionFenceVerifier},
    unified_session_barrier::{lock_combined_recovery_fences, ActiveSessionBarrierPhase},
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
        let mut stage = "owner_check";
        let mut guard = IsolateUnlessComplete {
            node: self,
            complete: false,
        };
        let result = tokio::time::timeout_at(deadline.into(), async {
            ownership.check(self).await?;
            stage = "pool_acquire";
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            stage = "lock_combined_recovery_fences";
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
            stage = "verify_member_state";
            let member = combined
                .sessions()
                .state()
                .membership()
                .nodes()
                .iter()
                .find(|member| member.node_id() == self.node)
                .ok_or(Error::Unknown)?;
            let member_ready = member.state() == FenceNodeState::Ready;
            let incarnation_current = member.incarnation_id() == Some(self.incarnation);
            let generation_current = member.generation() == self.runtime_generation().get();
            let lease_epoch_current = self.fence.service_lease_epoch_is_current(epoch);
            if !member_ready || !incarnation_current || !generation_current || !lease_epoch_current
            {
                tracing::error!(
                    member_ready,
                    incarnation_current,
                    generation_current,
                    lease_epoch_current,
                    "mixed recovery lease member check failed"
                );
                return Err(Error::Unknown);
            }
            stage = "verify_database_authority";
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
            let published = combined
                .governance()
                .iter()
                .filter(|item| item.phase() == ActiveFencePhase::Published)
                .map(|item| item.plan().batch_id())
                .chain(
                    combined
                        .sessions()
                        .plans()
                        .iter()
                        .filter(|item| item.phase() == ActiveSessionBarrierPhase::Published)
                        .map(|item| item.signed_plan().material.operation_id()),
                )
                .collect();
            stage = "renew_local_lease";
            if let Err(error) = self.fence.renew_service_lease_for_mixed_plans(
                epoch,
                started,
                valid_for,
                &governance,
                &sessions,
                &published,
            ) {
                tracing::error!(?error, "mixed local service lease update rejected");
                return Err(Error::Unknown);
            }
            drop(combined);
            stage = "rollback_observation_transaction";
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            stage = "recheck_local_lease";
            if Instant::now() >= deadline || !self.fence.service_lease_epoch_is_current(epoch) {
                return Err(Error::Unknown);
            }
            Ok(())
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        if result.is_ok() {
            guard.complete = true;
        } else {
            tracing::error!(
                stage,
                elapsed_ms = started.elapsed().as_millis(),
                timeout_ms = timeout.as_millis(),
                "owned mixed candidate service lease renewal failed"
            );
        }
        result
    }
}
