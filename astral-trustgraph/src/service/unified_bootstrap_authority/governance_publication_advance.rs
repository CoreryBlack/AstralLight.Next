//! Advance an authorized committed batch to its PUBLISHED outbox once.
//!
//! This candidate never delivers to the broker, marks a node applied, or
//! releases any scope. Unknown COMMIT results require exact reconciliation.

use super::{
    FenceDeliveryAttempt, FenceDeliveryError, FenceDeliveryLease, FenceDeliveryState,
    FenceNoticeContext, FencePublicationCoordinatorError as Error, FencePublishedReceipt,
    FencePublishedStageError, FenceReadinessBudget, UnifiedBootstrapSelfAuthority,
};
use astral_db::unified_governance_fence::CommittedFenceReceipt;
use astral_mq::{
    unified_governance_fence::GovernanceFenceTransport, unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan, GovernanceBatch};
use sqlx::Connection;
use std::{
    sync::atomic::{AtomicU8, Ordering},
    time::Instant,
};

const IDLE: u8 = 0;
const RUNNING: u8 = 1;
const COMMIT_ATTEMPTED: u8 = 2;

/// Retain the exact plan, batch, request digest and context across UNKNOWN.
/// This handle is process-local and cannot itself authorize an external effect.
pub struct PreparedFencePublicationAdvance {
    authority_instance: AuthorizationId,
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    plan_digest: [u8; 32],
    request_digest: [u8; 32],
    context: SessionFenceContext,
    state: AtomicU8,
}

pub enum FencePublicationAdvanceOutcome {
    /// Every attempted stage was explicitly rolled back; this same intent may
    /// be observed again within a new finite budget. No COMMIT was sent.
    Pending { checks: u8 },
    /// Exact durable outbox independently reconciled; not broker delivery.
    Published(Box<FencePublishedReceipt>),
}

pub enum PublishedNoticeDispatch {
    /// The publication exists, but this invocation made no broker call.
    Deferred,
    /// Construction failed before any dispatch call; the publication remains durable.
    Unavailable(FenceDeliveryError),
    /// Retain the exact attempt across UNKNOWN and reconcile before retrying.
    Attempted {
        attempt: Box<FenceDeliveryAttempt>,
        outcome: Result<FenceDeliveryState, FenceDeliveryError>,
    },
}

pub enum FencePublicationDeliveryOutcome {
    Pending {
        checks: u8,
    },
    Published {
        receipt: Box<FencePublishedReceipt>,
        dispatch: PublishedNoticeDispatch,
    },
}

impl UnifiedBootstrapSelfAuthority {
    /// Advance publication and make at most one initial broker attempt. The
    /// caller must retain the original context, stable owner/token and plan
    /// across cancellation and UNKNOWN. Broker confirmation is not APPLIED.
    pub async fn advance_and_dispatch_fence_publication<T: GovernanceFenceTransport + ?Sized>(
        &self,
        intent: &PreparedFencePublicationAdvance,
        notice: FenceNoticeContext<'_>,
        request_digest: &[u8; 32],
        budget: FenceReadinessBudget,
        lease: FenceDeliveryLease,
        transport: &T,
    ) -> Result<FencePublicationDeliveryOutcome, Error> {
        let FenceNoticeContext {
            plan,
            batch,
            context,
        } = notice;
        let FenceDeliveryLease {
            owner,
            token,
            ttl: lease_ttl,
        } = lease;
        if owner.as_bytes() == &[0; 16]
            || token.as_bytes() == &[0; 16]
            || owner == token
            || lease_ttl.subsec_nanos() != 0
            || !(20..=60).contains(&lease_ttl.as_secs())
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let deadline = started.checked_add(budget.timeout).ok_or(Error::Conflict)?;
        let result = tokio::time::timeout_at(deadline.into(), async {
            match self
                .advance_fence_publication(intent, plan, batch, request_digest, context, budget)
                .await?
            {
                FencePublicationAdvanceOutcome::Pending { checks } => {
                    Ok(FencePublicationDeliveryOutcome::Pending { checks })
                }
                FencePublicationAdvanceOutcome::Published(receipt) => {
                    let dispatch = match deadline
                        .checked_duration_since(Instant::now())
                        .filter(|v| !v.is_zero())
                    {
                        None => PublishedNoticeDispatch::Deferred,
                        Some(remaining) => {
                            match self.published_notice_delivery(notice, &receipt, 0, lease) {
                                Err(error) => PublishedNoticeDispatch::Unavailable(error),
                                Ok(attempt) => {
                                    let outcome = self
                                        .dispatch_fence_notice(&attempt, transport, remaining)
                                        .await;
                                    PublishedNoticeDispatch::Attempted {
                                        attempt: Box::new(attempt),
                                        outcome,
                                    }
                                }
                            }
                        }
                    };
                    Ok(FencePublicationDeliveryOutcome::Published { receipt, dispatch })
                }
            }
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_publication_and_dispatch_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_publication_and_dispatch_total", "outcome" => match &result {
            Ok(FencePublicationDeliveryOutcome::Pending { .. }) => "pending",
            Ok(FencePublicationDeliveryOutcome::Published { dispatch: PublishedNoticeDispatch::Deferred, .. }) => "deferred",
            Ok(FencePublicationDeliveryOutcome::Published { dispatch: PublishedNoticeDispatch::Unavailable(_), .. }) => "unavailable",
            Ok(FencePublicationDeliveryOutcome::Published { dispatch: PublishedNoticeDispatch::Attempted { outcome: Ok(_), .. }, .. }) => "attempted",
            Ok(FencePublicationDeliveryOutcome::Published { dispatch: PublishedNoticeDispatch::Attempted { outcome: Err(_), .. }, .. }) => "unknown_delivery",
            Err(_) => "unknown",
        }).increment(1);
        result
    }

    /// Bind one historical committed receipt to the original immutable intent.
    /// Actual signature, writer, context and publication checks are repeated
    /// under lock before staging and again by the commit owner.
    pub fn prepare_fence_publication_advance(
        &self,
        committed: &CommittedFenceReceipt,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<PreparedFencePublicationAdvance, Error> {
        if *request_digest == [0; 32]
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|v| v.matches_membership(plan.membership()))
            || FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Conflict)?
                != *plan
            || committed.plan_digest() != plan.digest()
            || committed.ledger().ledger().batch_id() != batch.batch_id()
            || committed.ledger().ledger().batch_digest() != batch.digest()
        {
            return Err(Error::Conflict);
        }
        Ok(PreparedFencePublicationAdvance {
            authority_instance: self.instance_id,
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            plan_digest: *plan.digest(),
            request_digest: *request_digest,
            context: context.clone(),
            state: AtomicU8::new(IDLE),
        })
    }

    /// Try bounded, transactionally rolled-back stages while projection catches
    /// up. Only a confirmed rollback permits another readiness attempt. Once a
    /// stage succeeds and rolls back, invoke the existing commit owner once;
    /// its own transaction repeats every check and independently reconciles.
    /// Cancellation or UNKNOWN leaves this handle non-retryable; reconcile the
    /// original operation before any new attempt. No network call occurs while
    /// database locks are held.
    pub async fn advance_fence_publication(
        &self,
        intent: &PreparedFencePublicationAdvance,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
        budget: FenceReadinessBudget,
    ) -> Result<FencePublicationAdvanceOutcome, Error> {
        if budget.timeout > self.limits.timeout
            || intent.authority_instance != self.instance_id
            || intent.batch_id != batch.batch_id()
            || &intent.batch_digest != batch.digest()
            || &intent.plan_digest != plan.digest()
            || &intent.request_digest != request_digest
            || &intent.context != context
            || FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Conflict)?
                != *plan
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let deadline = started.checked_add(budget.timeout).ok_or(Error::Conflict)?;
        if intent
            .state
            .compare_exchange(IDLE, RUNNING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Unknown);
        }
        let result = tokio::time::timeout_at(deadline.into(), async {
            for index in 0..budget.max_checks {
                if Instant::now() >= deadline {
                    return Err(Error::Unknown);
                }
                let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
                connection.close_on_drop();
                sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                    .execute(&mut *connection)
                    .await
                    .map_err(|_| Error::Unknown)?;
                let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
                let staged = self
                    .stage_fence_published(&mut tx, plan, batch, request_digest, context)
                    .await;
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                drop(connection);
                if Instant::now() >= deadline {
                    return Err(Error::Unknown);
                }
                match staged {
                    Ok(_) => {
                        if Instant::now() >= deadline {
                            return Err(Error::Unknown);
                        }
                        intent.state.store(COMMIT_ATTEMPTED, Ordering::Release);
                        let receipt = self
                            .commit_fence_publication(plan, batch, request_digest, context)
                            .await?;
                        if Instant::now() >= deadline {
                            return Err(Error::Unknown);
                        }
                        return Ok(FencePublicationAdvanceOutcome::Published(Box::new(receipt)));
                    }
                    Err(FencePublishedStageError::Conflict) => {
                        intent.state.store(IDLE, Ordering::Release);
                        return Err(Error::Conflict);
                    }
                    Err(FencePublishedStageError::Unknown) => {}
                }
                if index + 1 < budget.max_checks {
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|v| !v.is_zero())
                        .ok_or(Error::Unknown)?;
                    tokio::time::sleep(budget.interval.min(remaining)).await;
                }
            }
            intent.state.store(IDLE, Ordering::Release);
            Ok(FencePublicationAdvanceOutcome::Pending {
                checks: budget.max_checks,
            })
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_fence_publication_advance_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_fence_publication_advance_total", "outcome" => match &result {
            Ok(FencePublicationAdvanceOutcome::Pending { .. }) => "pending",
            Ok(FencePublicationAdvanceOutcome::Published(_)) => "published",
            Err(Error::Conflict) => "conflict", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }
}
