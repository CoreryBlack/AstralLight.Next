//! One witnessed refresh source commit. No token or node permit is issued.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use astral_db::{
    unified_rollback_source::RollbackSourceWriter,
    unified_rollback_witness::{IndependentRollbackWitness, ReservedWitnessIntent},
};
use astral_types::unified_authorization::AuthorizationId;
use policy_engine::unified_request_fence::{LocalRequestFence, LocalSessionFencePlan};
use sqlx::Connection;

use super::{
    PendingWitnessRefreshObservation, RefreshFencePrepareReceipt, RefreshFenceReconcileAuthorities,
    RefreshFencedSourceError, RefreshFencedSourceReconcileRequest, RefreshFencedSourceRequest,
    UnifiedLoginService,
};

/// Process-local at-most-once dispatch. It is not an authorization decision.
pub struct PreparedWitnessedRefreshCommit {
    instance: AuthorizationId,
    operation: AuthorizationId,
    plan: [u8; 32],
    mutation: [u8; 32],
    started: AtomicBool,
}

pub struct WitnessedRefreshCommitOptions<'a> {
    pub source: &'a RollbackSourceWriter,
    pub witness: &'a IndependentRollbackWitness,
    pub reservation: &'a ReservedWitnessIntent,
    pub local_fence: &'a LocalRequestFence,
    pub timeout: Duration,
}

struct PendingIsolation<'a> {
    fence: &'a LocalRequestFence,
    armed: bool,
}

impl PendingIsolation<'_> {
    fn isolate_now(&mut self) -> Result<(), RefreshFencedSourceError> {
        self.fence
            .isolate()
            .map_err(|_| RefreshFencedSourceError::Unknown)?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for PendingIsolation<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.fence.isolate();
        }
    }
}

fn check_local(
    fence: &LocalRequestFence,
    plan: &LocalSessionFencePlan,
    request: RefreshFencedSourceRequest<'_>,
) -> Result<(), RefreshFencedSourceError> {
    use RefreshFencedSourceError as Error;
    match (request.local_fence, request.local_drain) {
        (Some(owner), Some(drain))
            if std::ptr::eq(owner, fence) && !request.owned_preflight.is_empty() =>
        {
            if !request
                .node_receipts
                .iter()
                .any(|ack| ack.evidence_digest() == drain.digest())
            {
                return Err(Error::Conflict);
            }
            fence
                .recheck_session_drain_for_owned_commit(drain, plan, request.owned_preflight)
                .map_err(|_| Error::Unknown)
        }
        (None, None) if request.owned_preflight.is_empty() => {
            let drain = fence
                .drain_active_session_plan(plan)
                .map_err(|_| Error::Unknown)?;
            if !request
                .node_receipts
                .iter()
                .any(|ack| ack.evidence_digest() == drain.digest())
            {
                return Err(Error::Conflict);
            }
            fence
                .recheck_session_drain_evidence(&drain, plan)
                .map_err(|_| Error::Unknown)
        }
        _ => Err(Error::Conflict),
    }
}

impl UnifiedLoginService {
    pub fn prepare_witnessed_refresh_commit(
        &self,
        prepare: &RefreshFencePrepareReceipt,
    ) -> Result<PreparedWitnessedRefreshCommit, RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        if self.rollback_witness_pin.is_none() {
            return Err(Error::Conflict);
        }
        Ok(PreparedWitnessedRefreshCommit {
            instance: self.instance_id,
            operation: prepare.signed_plan().material.operation_id(),
            plan: prepare
                .signed_plan()
                .material
                .digest()
                .map_err(|_| Error::Conflict)?,
            mutation: prepare
                .refresh_witness_mutation_digest()
                .map_err(|_| Error::Conflict)?,
            started: AtomicBool::new(false),
        })
    }

    /// Reread the independent pending witness before opening the source
    /// transaction, check local drain and every durable FENCED ACK, then
    /// dispatch COMMIT at most once. Any failure or cancellation isolates the
    /// local node. Even success returns only a pending-witness observation.
    /// Complete writer coverage, witness finalization and node recovery remain
    /// independent obligations; never use this result to deliver a token.
    pub async fn commit_witnessed_fenced_refresh(
        &self,
        intent: &PreparedWitnessedRefreshCommit,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFencedSourceRequest<'_>,
        options: WitnessedRefreshCommitOptions<'_>,
    ) -> Result<PendingWitnessRefreshObservation, RefreshFencedSourceError> {
        use RefreshFencedSourceError as Error;
        if self.rollback_witness_pin
            != Some((
                *options.reservation.witness_fingerprint(),
                *options.reservation.root_key(),
            ))
            || !options.source.matches_witness(
                &self.authority.fingerprint(),
                options.reservation.root_key(),
            )
        {
            return Err(Error::Conflict);
        }
        let mut isolation = PendingIsolation {
            fence: options.local_fence,
            armed: true,
        };
        if !self.matches_refresh_witness(request.prepare, options.source, options.reservation)
            || options.timeout.is_zero()
            || options.timeout > self.timeout
            || options.timeout > Duration::from_secs(30)
            || intent.instance != self.instance_id
            || intent.operation != request.prepare.signed_plan().material.operation_id()
            || intent.plan
                != request
                    .prepare
                    .signed_plan()
                    .material
                    .digest()
                    .map_err(|_| Error::Conflict)?
            || intent.mutation
                != request
                    .prepare
                    .refresh_witness_mutation_digest()
                    .map_err(|_| Error::Conflict)?
        {
            return Err(Error::Conflict);
        }
        let deadline = Instant::now()
            .checked_add(options.timeout)
            .ok_or(Error::Conflict)?;
        if intent
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Unknown);
        }
        tokio::time::timeout_at(deadline.into(), async {
            let reservation = options
                .witness
                .reobserve_reserved(options.reservation)
                .await
                .map_err(|_| Error::Unknown)?;
            if !self.matches_refresh_witness(request.prepare, options.source, &reservation) {
                return Err(Error::Conflict);
            }
            let local =
                LocalSessionFencePlan::from_material(&request.prepare.signed_plan().material)
                    .map_err(|_| Error::Conflict)?;
            check_local(options.local_fence, &local, request)?;
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let staged = self
                .stage_witnessed_fenced_refresh_source(
                    &mut tx,
                    authorities,
                    request,
                    options.source,
                    &reservation,
                    options.timeout,
                )
                .await;
            let staged = match staged {
                Ok(staged) => staged,
                Err(error) => {
                    tx.rollback().await.map_err(|_| Error::Unknown)?;
                    return Err(error);
                }
            };
            if staged.operation_id() != intent.operation
                || staged.plan_digest() != &intent.plan
                || !reservation.is_live()
                || Instant::now() >= deadline
                || self.refresh_verifier.verify(request.refresh_token).is_err()
                || check_local(options.local_fence, &local, request).is_err()
            {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            let committed = self.commit_rotation(tx).await;
            drop(connection);
            isolation.isolate_now()?;
            let current = options
                .witness
                .reobserve_reserved(&reservation)
                .await
                .map_err(|_| Error::Unknown)?;
            let observed = self
                .reconcile_pending_witnessed_fenced_refresh_source(
                    authorities,
                    RefreshFencedSourceReconcileRequest {
                        prepare: request.prepare,
                        refresh_token: request.refresh_token,
                    },
                    options.source,
                    &current,
                    options.timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
            if observed.operation_id() != intent.operation || Instant::now() >= deadline {
                return Err(Error::Unknown);
            }
            // An ambiguous COMMIT is resolved only by the exact durable read.
            let _ = committed;
            Ok(observed)
        })
        .await
        .unwrap_or(Err(Error::Unknown))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn cancellation_isolates_node_before_returning_control() {
        let fence = Arc::new(LocalRequestFence::new(8, 8).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        let ready = Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn({
            let fence = Arc::clone(&fence);
            let ready = Arc::clone(&ready);
            async move {
                let _guard = PendingIsolation {
                    fence: &fence,
                    armed: true,
                };
                ready.notify_one();
                std::future::pending::<()>().await;
            }
        });
        ready.notified().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(fence.is_isolated(), Ok(true));
    }
}
