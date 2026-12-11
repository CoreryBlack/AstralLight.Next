//! One bounded, fenced governance-notice delivery attempt.
//!
//! The database claim and SENDING state commit before contacting a broker.
//! UNKNOWN, cancellation or an expired SENDING attempt must not be replayed.
//! Broker confirmation is never node application or permission to serve.

use std::time::{Duration, Instant};

use astral_mq::{
    unified_governance_fence::{
        GovernanceFenceNoticePhase, GovernanceFencePublishOutcome, GovernanceFenceTransport,
    },
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan, GovernanceBatch};

use super::{
    FencePrepareDeliveryObservation, FencePrepareReceipt, FencePublishedReceipt,
    UnifiedBootstrapSelfAuthority,
};

mod store;

const MAX_ATTEMPTS: u64 = 8;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const PUBLISH_BUDGET: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FenceDeliveryError {
    #[error("invalid delivery attempt or proof")]
    Invalid,
    #[error("delivery is unavailable, stale or conflicts")]
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceDeliveryState {
    Leased,
    Sending,
    BrokerConfirmed,
    RetryScheduled,
    Quarantined,
    InDoubt,
}

/// Original plan, batch and transport context; each is rechecked before use.
#[derive(Clone, Copy)]
pub struct FenceNoticeContext<'a> {
    pub(super) plan: &'a FencePlan,
    pub(super) batch: &'a GovernanceBatch,
    pub(super) context: &'a SessionFenceContext,
}
impl<'a> FenceNoticeContext<'a> {
    pub fn new(
        plan: &'a FencePlan,
        batch: &'a GovernanceBatch,
        context: &'a SessionFenceContext,
    ) -> Self {
        Self {
            plan,
            batch,
            context,
        }
    }
}

/// Stable lease identity, checked when an attempt is assembled.
#[derive(Clone, Copy)]
pub struct FenceDeliveryLease {
    pub(super) owner: AuthorizationId,
    pub(super) token: AuthorizationId,
    pub(super) ttl: Duration,
}
impl FenceDeliveryLease {
    pub fn new(owner: AuthorizationId, token: AuthorizationId, ttl: Duration) -> Self {
        Self { owner, token, ttl }
    }
}

struct NoticeProof {
    phase: GovernanceFenceNoticePhase,
    batch_id: AuthorizationId,
    message_id: AuthorizationId,
    plan_digest: [u8; 32],
    wire_digest: [u8; 32],
    authority_instance: AuthorizationId,
    request_digest: [u8; 32],
}

/// Preserve this exact identity after UNKNOWN. Its token and owner are never
/// logged. A fresh token is required for each later claim generation.
#[derive(Clone)]
pub struct FenceDeliveryAttempt {
    plan: FencePlan,
    batch: GovernanceBatch,
    request_digest: [u8; 32],
    context: SessionFenceContext,
    phase: GovernanceFenceNoticePhase,
    message_id: AuthorizationId,
    wire_digest: [u8; 32],
    authority_instance: AuthorizationId,
    expected_generation: u64,
    owner: AuthorizationId,
    token: AuthorizationId,
    ttl_seconds: u16,
}

impl FenceDeliveryAttempt {
    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }
    pub fn generation(&self) -> u64 {
        self.expected_generation + 1
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// An independently reconciled PREPARE receipt is required; staging alone
    /// does not authorize transport. Pins and original facts are checked again
    /// under the writer transaction before broker contact.
    pub fn prepare_notice_delivery(
        &self,
        notice: FenceNoticeContext<'_>,
        proof: &FencePrepareReceipt,
        expected_generation: u64,
        lease: FenceDeliveryLease,
    ) -> Result<FenceDeliveryAttempt, FenceDeliveryError> {
        if proof.delivery() != FencePrepareDeliveryObservation::Pending
            || proof.delivery_generation() != expected_generation
        {
            return Err(FenceDeliveryError::Invalid);
        }
        self.delivery_attempt(
            notice,
            NoticeProof {
                phase: GovernanceFenceNoticePhase::Prepare,
                batch_id: proof.batch_id(),
                message_id: proof.message_id(),
                plan_digest: *proof.plan_digest(),
                wire_digest: *proof.wire_digest(),
                authority_instance: proof.authority_instance,
                request_digest: proof.request_digest,
            },
            expected_generation,
            lease,
        )
    }

    /// Reconstruct an already-started PREPARE attempt from the original
    /// caller-held lease identity and a fresh writer observation. This only
    /// rebuilds an opaque handle: callers must reconcile it before deciding
    /// whether the exact lease is still usable. A SENDING or IN_DOUBT result
    /// never authorizes another broker call.
    ///
    /// The supplied token is checked against the writer during reconciliation;
    /// terminal rows no longer retain their lease owner. Keep the original
    /// identity privately and never substitute a new token for an old attempt.
    pub fn recover_prepare_notice_attempt(
        &self,
        notice: FenceNoticeContext<'_>,
        proof: &FencePrepareReceipt,
        lease: FenceDeliveryLease,
    ) -> Result<FenceDeliveryAttempt, FenceDeliveryError> {
        let expected_generation = proof
            .delivery_generation()
            .checked_sub(1)
            .ok_or(FenceDeliveryError::Invalid)?;
        self.delivery_attempt(
            notice,
            NoticeProof {
                phase: GovernanceFenceNoticePhase::Prepare,
                batch_id: proof.batch_id(),
                message_id: proof.message_id(),
                plan_digest: *proof.plan_digest(),
                wire_digest: *proof.wire_digest(),
                authority_instance: proof.authority_instance,
                request_digest: proof.request_digest,
            },
            expected_generation,
            lease,
        )
    }

    /// A PUBLISHED receipt is an outbox observation, not node application.
    pub fn published_notice_delivery(
        &self,
        notice: FenceNoticeContext<'_>,
        proof: &FencePublishedReceipt,
        expected_generation: u64,
        lease: FenceDeliveryLease,
    ) -> Result<FenceDeliveryAttempt, FenceDeliveryError> {
        self.delivery_attempt(
            notice,
            NoticeProof {
                phase: GovernanceFenceNoticePhase::Published,
                batch_id: proof.committed().ledger().ledger().batch_id(),
                message_id: proof.message_id(),
                plan_digest: *proof.committed().plan_digest(),
                wire_digest: *proof.wire_digest(),
                authority_instance: proof.authority_instance,
                request_digest: proof.request_digest,
            },
            expected_generation,
            lease,
        )
    }

    fn delivery_attempt(
        &self,
        notice: FenceNoticeContext<'_>,
        proof: NoticeProof,
        expected_generation: u64,
        lease: FenceDeliveryLease,
    ) -> Result<FenceDeliveryAttempt, FenceDeliveryError> {
        use FenceDeliveryError as Error;
        let FenceNoticeContext {
            plan,
            batch,
            context,
        } = notice;
        let NoticeProof {
            phase,
            batch_id,
            message_id,
            plan_digest,
            wire_digest,
            authority_instance,
            request_digest,
        } = proof;
        let FenceDeliveryLease { owner, token, ttl } = lease;
        if authority_instance != self.instance_id
            || batch_id != batch.batch_id()
            || plan_digest != *plan.digest()
            || FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Invalid)?
                != *plan
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|v| v.matches_membership(plan.membership()))
            || [message_id, owner, token]
                .iter()
                .any(|id| id.as_bytes() == &[0; 16])
            || owner == token
            || wire_digest == [0; 32]
            || request_digest == [0; 32]
            || expected_generation >= MAX_ATTEMPTS
            || ttl.subsec_nanos() != 0
            || !(20..=60).contains(&ttl.as_secs())
        {
            return Err(Error::Invalid);
        }
        Ok(FenceDeliveryAttempt {
            plan: plan.clone(),
            batch: batch.clone(),
            request_digest,
            context: context.clone(),
            phase,
            message_id,
            wire_digest,
            authority_instance,
            expected_generation,
            owner,
            token,
            ttl_seconds: ttl.as_secs() as u16,
        })
    }

    /// Claim once, mark SENDING durably, then contact the broker outside all
    /// database transactions. Preserve the attempt after any UNKNOWN.
    pub async fn dispatch_fence_notice<T: GovernanceFenceTransport + ?Sized>(
        &self,
        attempt: &FenceDeliveryAttempt,
        transport: &T,
        timeout: Duration,
    ) -> Result<FenceDeliveryState, FenceDeliveryError> {
        validate_timeout(timeout)?;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            store::claim(self, attempt).await?;
            phase(attempt, started, "claim_committed");
            self.send_claimed_notice(attempt, transport, started).await
        })
        .await
        .unwrap_or(Err(FenceDeliveryError::Unknown));
        report("dispatch", started, &result);
        result
    }

    /// Resume only an independently reconciled LEASED attempt; SENDING is
    /// ambiguous and never resumes broker contact.
    pub async fn resume_fence_notice<T: GovernanceFenceTransport + ?Sized>(
        &self,
        attempt: &FenceDeliveryAttempt,
        transport: &T,
        timeout: Duration,
    ) -> Result<FenceDeliveryState, FenceDeliveryError> {
        validate_timeout(timeout)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            timeout,
            self.send_claimed_notice(attempt, transport, started),
        )
        .await
        .unwrap_or(Err(FenceDeliveryError::Unknown));
        report("resume", started, &result);
        result
    }

    async fn send_claimed_notice<T: GovernanceFenceTransport + ?Sized>(
        &self,
        attempt: &FenceDeliveryAttempt,
        transport: &T,
        started: Instant,
    ) -> Result<FenceDeliveryState, FenceDeliveryError> {
        let (wire, lease_deadline) = store::begin_send(self, attempt).await?;
        phase(attempt, started, "sending_committed");
        let publish_deadline = Instant::now()
            .checked_add(PUBLISH_BUDGET)
            .ok_or(FenceDeliveryError::Unknown)?;
        let deadline = tokio::time::Instant::from_std(lease_deadline.min(publish_deadline));
        let outcome = tokio::time::timeout_at(deadline, transport.publish_canonical(&wire))
            .await
            .unwrap_or(GovernanceFencePublishOutcome::Unknown);
        phase(
            attempt,
            started,
            if outcome == GovernanceFencePublishOutcome::Unknown {
                "broker_unknown_or_disconnected"
            } else {
                "broker_result"
            },
        );
        let result = store::settle(self, attempt, outcome).await;
        phase(attempt, started, "settlement_finished");
        result
    }

    /// Read only the original generation/token; a SENDING observation is not
    /// evidence that delivery happened and must not be resumed.
    pub async fn reconcile_fence_delivery(
        &self,
        attempt: &FenceDeliveryAttempt,
        timeout: Duration,
    ) -> Result<FenceDeliveryState, FenceDeliveryError> {
        validate_timeout(timeout)?;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, store::reconcile(self, attempt))
            .await
            .unwrap_or(Err(FenceDeliveryError::Unknown));
        report("reconcile", started, &result);
        result
    }

    /// Expired unsent LEASED attempts may be retried under a new generation;
    /// expired SENDING attempts become IN_DOUBT and never auto-retry.
    pub async fn expire_fence_delivery(
        &self,
        attempt: &FenceDeliveryAttempt,
        timeout: Duration,
    ) -> Result<FenceDeliveryState, FenceDeliveryError> {
        validate_timeout(timeout)?;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, store::expire(self, attempt))
            .await
            .unwrap_or(Err(FenceDeliveryError::Unknown));
        report("expire", started, &result);
        result
    }

    /// Discover one exact expired attempt after restart. The returned opaque
    /// token is only a recovery hint; use `expire_fence_delivery` to CAS the
    /// old lease before considering any new generation. The original plan,
    /// batch, request digest and context must be available from trusted
    /// durable intent and are revalidated against the writer.
    pub async fn recover_expired_fence_delivery(
        &self,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
        phase: GovernanceFenceNoticePhase,
        timeout: Duration,
    ) -> Result<FenceDeliveryAttempt, FenceDeliveryError> {
        validate_timeout(timeout)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            timeout,
            store::recover_expired(self, plan, batch, request_digest, context, phase),
        )
        .await
        .unwrap_or(Err(FenceDeliveryError::Unknown));
        metrics::histogram!("astral_unified_governance_fence_delivery_recovery_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fence_delivery_recovery_total", "outcome" => if result.is_ok() { "observed" } else { "unknown" }).increment(1);
        result
    }
}

fn validate_timeout(timeout: Duration) -> Result<(), FenceDeliveryError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        Err(FenceDeliveryError::Invalid)
    } else {
        Ok(())
    }
}

fn report(
    operation: &'static str,
    started: Instant,
    result: &Result<FenceDeliveryState, FenceDeliveryError>,
) {
    metrics::histogram!("astral_unified_governance_fence_delivery_seconds", "operation" => operation).record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_fence_delivery_total", "operation" => operation, "outcome" => if result.is_ok() { "observed" } else { "unknown" }).increment(1);
}

fn phase(attempt: &FenceDeliveryAttempt, started: Instant, phase: &'static str) {
    tracing::debug!(phase, message_id = %attempt.message_id, attempt_generation = attempt.generation(),
        elapsed_ms = started.elapsed().as_millis() as u64, "governance fence delivery phase");
}
