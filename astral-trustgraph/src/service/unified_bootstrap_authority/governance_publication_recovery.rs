//! Recover an authorized committed batch and publish without its HTTP body.
//!
//! This is internal materialization, not a fresh authorization, broker ACK,
//! node application or service admission.

use super::{
    FencePublicationCoordinatorError as Error, FencePublishedStageError,
    RecoveredFencePublishedReceipt, UnifiedBootstrapSelfAuthority,
};
use astral_db::unified_governance_fence::{
    recover_committed_fence_ledger_in_transaction, RecoveredCommittedFenceLedger,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan};
use sqlx::Connection;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// One process-local dispatch of the exact recovered durable operation.
pub struct PreparedRecoveredFencePublication {
    authority_instance: AuthorizationId,
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    plan_digest: [u8; 32],
    request_digest: [u8; 32],
    started: AtomicBool,
}

impl UnifiedBootstrapSelfAuthority {
    /// Independently recover the historical COMMITTED signed ledger. It does
    /// not establish that the projection or any node is currently ready.
    pub async fn recover_committed_fence_after_restart(
        &self,
        plan: &FencePlan,
        request_digest: &[u8; 32],
        timeout: Duration,
    ) -> Result<RecoveredCommittedFenceLedger, Error> {
        if timeout.is_zero() || timeout > self.limits.timeout || timeout > Duration::from_secs(30) {
            return Err(Error::Conflict);
        }
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if !verifier.matches_membership(plan.membership()) {
            return Err(Error::Conflict);
        }
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let ledger = recover_committed_fence_ledger_in_transaction(
                &mut tx,
                &self.database,
                plan,
                request_digest,
                verifier,
                &governance,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            Ok(ledger)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_fence_committed_restart_recovery_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_fence_committed_restart_recovery_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
        result
    }

    /// Bind the signed ledger to the pinned plan and original request digest.
    /// The stage rechecks all facts on the writer before any durable change.
    pub fn prepare_recovered_fence_publication(
        &self,
        ledger: &RecoveredCommittedFenceLedger,
        plan: &FencePlan,
        request_digest: &[u8; 32],
    ) -> Result<PreparedRecoveredFencePublication, Error> {
        if *request_digest == [0; 32]
            || ledger.plan_digest() != plan.digest()
            || ledger.ledger().capture().header.batch_id != plan.batch_id()
            || &ledger.ledger().capture().header.batch_digest != plan.batch_digest()
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|v| v.matches_membership(plan.membership()))
        {
            return Err(Error::Conflict);
        }
        Ok(PreparedRecoveredFencePublication {
            authority_instance: self.instance_id,
            batch_id: plan.batch_id(),
            batch_digest: *plan.batch_digest(),
            plan_digest: *plan.digest(),
            request_digest: *request_digest,
            started: AtomicBool::new(false),
        })
    }

    /// Execute once. Any timeout, cancellation or ambiguous COMMIT requires
    /// read-only `recover_fence_published_after_restart` using the same plan
    /// and request digest; absence cannot be interpreted as a rollback.
    pub async fn commit_recovered_fence_publication(
        &self,
        intent: &PreparedRecoveredFencePublication,
        plan: &FencePlan,
        request_digest: &[u8; 32],
        timeout: Duration,
    ) -> Result<RecoveredFencePublishedReceipt, Error> {
        if timeout.is_zero()
            || timeout > self.limits.timeout
            || timeout > Duration::from_secs(30)
            || intent.authority_instance != self.instance_id
            || intent.batch_id != plan.batch_id()
            || &intent.batch_digest != plan.batch_digest()
            || &intent.plan_digest != plan.digest()
            || &intent.request_digest != request_digest
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let deadline = started.checked_add(timeout).ok_or(Error::Conflict)?;
        if intent
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Unknown);
        }
        let result = tokio::time::timeout_at(deadline.into(), async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let staged = match self
                .stage_recovered_fence_published(&mut tx, plan, request_digest)
                .await
            {
                Ok(value) => value,
                Err(error) => {
                    tx.rollback().await.map_err(|_| Error::Unknown)?;
                    return Err(match error {
                        FencePublishedStageError::Conflict => Error::Conflict,
                        FencePublishedStageError::Unknown => Error::Unknown,
                    });
                }
            };
            if Instant::now() >= deadline {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            let message_id = staged.staged().message_id();
            let digest = *staged.staged().wire_digest();
            let committed = tx.commit().await;
            drop(staged);
            drop(connection);
            let receipt = self
                .recover_fence_published_after_restart(plan, request_digest)
                .await
                .map_err(|_| Error::Unknown)?;
            if receipt.message_id() != message_id
                || receipt.wire_digest() != &digest
                || Instant::now() >= deadline
            {
                return Err(Error::Unknown);
            }
            if committed.is_err() {
                metrics::counter!("astral_unified_recovered_fence_publication_ambiguous_total")
                    .increment(1);
            }
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_recovered_fence_publication_commit_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_recovered_fence_publication_commit_total", "outcome" => match &result { Ok(_) => "published", Err(Error::Conflict) => "conflict", Err(Error::Unknown) => "unknown" }).increment(1);
        result
    }
}
