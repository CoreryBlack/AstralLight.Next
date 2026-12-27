//! Begin one authenticated distributed governance operation and dispatch once.
//!
//! PREPARE is durable before transport. The optional bounded advance rechecks
//! node evidence and may commit source data; neither path proves deployment
//! topology, node application, or permission to release a fence.

use std::time::{Duration, Instant};

use astral_db::unified_governance_fence::CommittedFenceReceipt;
use astral_mq::{
    unified_governance_fence::GovernanceFenceTransport, unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::FencePlan;

use super::{
    FenceDeliveryAttempt, FenceDeliveryError, FenceDeliveryLease, FenceDeliveryState,
    FenceNoticeContext, FencePrepareDeliveryObservation, FencePrepareReceipt, FenceReadinessBudget,
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError,
};

/// Original prepare proof plus the result of at most one dispatch attempt.
/// Neither broker confirmation nor this value is authorization to commit.
pub struct StartedGovernancePrepare {
    receipt: FencePrepareReceipt,
    dispatch: GovernancePrepareDispatch,
}
impl StartedGovernancePrepare {
    pub fn receipt(&self) -> &FencePrepareReceipt {
        &self.receipt
    }
    pub fn into_parts(self) -> (FencePrepareReceipt, GovernancePrepareDispatch) {
        (self.receipt, self.dispatch)
    }
}

pub enum GovernancePrepareDispatch {
    /// No broker call was made by this invocation. The durable observation may
    /// already have advanced or the shared time budget may have elapsed.
    Deferred,
    /// Preserve the exact attempt even when its outcome is unknown.
    Attempted {
        attempt: Box<FenceDeliveryAttempt>,
        outcome: Result<FenceDeliveryState, FenceDeliveryError>,
    },
}

/// The durable PREPARE and its original dispatch attempt are retained even
/// when the subsequent readiness check or source commit cannot be proved.
/// Neither variant proves publication, node application, or service readiness.
pub enum StartedGovernanceAdvance {
    Committed {
        prepare: StartedGovernancePrepare,
        receipt: Box<CommittedFenceReceipt>,
    },
    Pending {
        prepare: StartedGovernancePrepare,
        reason: UnifiedGovernanceCommitError,
    },
}

impl UnifiedBootstrapSelfAuthority {
    /// Prepare once, dispatch at most once, then attempt the separately fenced
    /// source commit. PREPARE and advance have separate bounded I/O budgets.
    /// Both consume the original gateway deadline. The caller must retain the original plan, request,
    /// context and lease identity across cancellation or UNKNOWN and reconcile
    /// before retrying. A pending result may include an ambiguous COMMIT: it
    /// must never be interpreted as proof that no source mutation occurred.
    /// This entry point is not a production admission or recovery protocol.
    pub async fn start_and_advance_distributed_governance<T: GovernanceFenceTransport + ?Sized>(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        context: &SessionFenceContext,
        lease: FenceDeliveryLease,
        readiness: FenceReadinessBudget,
        transport: &T,
    ) -> Result<StartedGovernanceAdvance, UnifiedGovernanceCommitError> {
        if readiness.timeout > self.limits.timeout {
            return Err(UnifiedGovernanceCommitError::Conflict);
        }
        governance_phase!("prepare_start");
        let prepare = self
            .start_distributed_governance(
                trusted,
                plan,
                context,
                lease,
                readiness.timeout,
                transport,
            )
            .await?;
        governance_phase!("prepare_dispatched");
        let Some(remaining) = trusted
            .gateway_deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
        else {
            return Ok(StartedGovernanceAdvance::Pending {
                prepare,
                reason: UnifiedGovernanceCommitError::Unknown,
            });
        };
        let readiness = match FenceReadinessBudget::new(
            readiness.max_checks,
            readiness.interval,
            readiness.timeout.min(remaining),
        ) {
            Ok(readiness) => readiness,
            Err(reason) => return Ok(StartedGovernanceAdvance::Pending { prepare, reason }),
        };
        let result = self
            .advance_prepared_fenced_governance(trusted, plan, prepare.receipt(), readiness)
            .await;
        Ok(match result {
            Ok(receipt) => StartedGovernanceAdvance::Committed {
                prepare,
                receipt: Box::new(receipt),
            },
            Err(reason) => StartedGovernanceAdvance::Pending { prepare, reason },
        })
    }

    /// Perform one authorized PREPARE and at most one transport attempt.
    /// The caller must durably retain the exact original plan, request,
    /// context, owner and token before invoking this method. On cancellation or
    /// UNKNOWN, independently reconcile the original operation before retrying;
    /// reconstruct an advanced attempt using its original owner/token. Never
    /// repeat SENDING or IN_DOUBT. No database lock is held during broker I/O.
    pub async fn start_distributed_governance<T: GovernanceFenceTransport + ?Sized>(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        context: &SessionFenceContext,
        lease: FenceDeliveryLease,
        timeout: Duration,
        transport: &T,
    ) -> Result<StartedGovernancePrepare, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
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
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || timeout > self.limits.timeout
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let deadline = started
            .checked_add(timeout)
            .ok_or(Error::Unknown)?
            .min(trusted.gateway_deadline);
        let receipt = tokio::time::timeout_at(
            deadline.into(),
            self.prepare_distributed_governance(trusted, plan, context),
        )
        .await
        .unwrap_or(Err(Error::Unknown))?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero());
        let dispatch = if receipt.delivery() != FencePrepareDeliveryObservation::Pending
            || receipt.delivery_generation() != 0
            || remaining.is_none()
        {
            GovernancePrepareDispatch::Deferred
        } else {
            let attempt = self
                .prepare_notice_delivery(
                    FenceNoticeContext::new(plan, trusted.request().batch(), context),
                    &receipt,
                    0,
                    lease,
                )
                .map_err(|_| Error::Unknown)?;
            match deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
            {
                Some(remaining) => {
                    let outcome = self
                        .dispatch_fence_notice(&attempt, transport, remaining)
                        .await;
                    GovernancePrepareDispatch::Attempted {
                        attempt: Box::new(attempt),
                        outcome,
                    }
                }
                None => GovernancePrepareDispatch::Deferred,
            }
        };
        metrics::histogram!("astral_unified_governance_start_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_start_total", "outcome" => match &dispatch {
            GovernancePrepareDispatch::Deferred => "deferred",
            GovernancePrepareDispatch::Attempted { outcome: Ok(FenceDeliveryState::InDoubt), .. } => "in_doubt",
            GovernancePrepareDispatch::Attempted { outcome: Ok(_), .. } => "observed",
            GovernancePrepareDispatch::Attempted { outcome: Err(_), .. } => "unknown",
        })
        .increment(1);
        Ok(StartedGovernancePrepare { receipt, dispatch })
    }
}
