//! Local deny-only half of governance fencing. This owner does not establish
//! remote membership, a durable barrier, or a current in-memory projection.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_db::{
    unified_candidate::LockedGovernanceScope,
    unified_session_candidate::lock_access_session_candidate,
};
use astral_types::unified_authorization::{
    fence_plan_admission_message, FencePlan, GovernanceBatch, SignedFencePlanAdmission,
    SignedGovernanceAdmission,
};
use ed25519_dalek::Signer;
use policy_engine::unified_request_fence::{
    LocalFenceBegin, LocalFenceError, LocalFenceLease, LocalFenceOperation,
    LocalGovernanceFencePlan,
};

pub(super) struct OpenedLocalGovernanceFence {
    plan: LocalGovernanceFencePlan,
    lease: Arc<LocalFenceLease>,
}

impl OpenedLocalGovernanceFence {
    pub(super) fn plan(&self) -> &LocalGovernanceFencePlan {
        &self.plan
    }

    pub(super) fn lease(&self) -> &LocalFenceLease {
        &self.lease
    }
}

use super::{
    governance_commit::{preflight_error, session_error},
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError,
    UnifiedGovernancePreflightError, UnifiedGovernanceReconcileError,
};
use sqlx::Connection;

impl UnifiedBootstrapSelfAuthority {
    /// Reinstall every observed active plan as deny-only while isolated. An
    /// advanced barrier is not proof of source or local application and may
    /// not be released based on this operation.
    pub fn restore_local_active_fences(
        &self,
        snapshot: &astral_db::unified_governance_fence::LockedActiveFenceSnapshot<'_, '_>,
    ) -> Result<(), UnifiedGovernanceReconcileError> {
        use UnifiedGovernanceReconcileError as Error;
        if snapshot.membership().database_fingerprint() != &self.database.fingerprint()
            || snapshot.governance_key() != &self.signer.verifying_key().to_bytes()
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|verifier| verifier.matches_membership(snapshot.membership()))
        {
            return Err(Error::Conflict);
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let plans: Vec<LocalGovernanceFencePlan> = snapshot
            .plans()
            .iter()
            .map(|candidate| LocalGovernanceFencePlan::from_fence_plan(candidate.plan()))
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Unknown)?;
        fence
            .restore_plans_while_isolated(&plans)
            .map_err(|_| Error::Unknown)
    }

    /// Install the exact currently locked PREPARING snapshot into this
    /// authority's configured local fence. This never releases isolation and
    /// is not a database/content reconciliation or permission to serve.
    pub fn restore_local_preparing_fences(
        &self,
        snapshot: &astral_db::unified_governance_fence::LockedPreparingFenceSnapshot<'_, '_>,
    ) -> Result<(), UnifiedGovernanceReconcileError> {
        use UnifiedGovernanceReconcileError as Error;
        if snapshot.membership().database_fingerprint() != &self.database.fingerprint()
            || snapshot.governance_key() != &self.signer.verifying_key().to_bytes()
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|verifier| verifier.matches_membership(snapshot.membership()))
        {
            return Err(Error::Conflict);
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let plans: Vec<LocalGovernanceFencePlan> = snapshot
            .plans()
            .iter()
            .map(|candidate| LocalGovernanceFencePlan::from_fence_plan(candidate.plan()))
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Unknown)?;
        fence
            .restore_plans_while_isolated(&plans)
            .map_err(|_| Error::Unknown)
    }

    /// Bind an already-authorized, still-locked batch to one exact candidate
    /// membership and scope plan. No barrier is persisted, and membership
    /// still needs independent deployment proof.
    pub async fn sign_governance_fence_plan(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        admission: &SignedGovernanceAdmission,
    ) -> Result<SignedFencePlanAdmission, UnifiedGovernancePreflightError> {
        use UnifiedGovernancePreflightError as Error;
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|verifier| verifier.matches_membership(plan.membership()))
            || plan.membership().database_fingerprint() != &self.database.fingerprint()
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Changed)?
                != *plan
            || Instant::now() >= trusted.gateway_deadline
        {
            return Err(Error::Changed);
        }
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unavailable)?;
        verifier
            .verify_locked(scope, trusted.request(), admission, self.limits.timeout)
            .await
            .map_err(|_| Error::Unavailable)?;
        let request_digest = trusted.request().gateway().context().body_digest;
        let message = fence_plan_admission_message(plan, admission, &request_digest)
            .map_err(|_| Error::Changed)?;
        if Instant::now() >= trusted.gateway_deadline {
            return Err(Error::Changed);
        }
        Ok(SignedFencePlanAdmission {
            governance_admission: admission.clone(),
            request_digest,
            plan_signature: self.signer.sign(&message).to_bytes(),
        })
    }

    /// Authenticate and evaluate the exact batch under its existing locks,
    /// install only the local fence, and release the transaction before any
    /// wait. The later committing transaction must evaluate the batch again.
    pub(super) async fn prepare_local_governance_fence(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<OpenedLocalGovernanceFence, UnifiedGovernanceCommitError> {
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        let prepared = async {
            let observed_at = trusted.request().gateway().context().issued_at_ms / 1_000;
            let mut session = lock_access_session_candidate(
                &mut tx,
                &self.database,
                trusted.request().gateway(),
                observed_at,
                self.limits.timeout,
            )
            .await
            .map_err(session_error)?;
            let mut actor = session
                .lock_actor_policy_scope(&self.database, self.limits.timeout)
                .await
                .map_err(session_error)?;
            let mut scope = actor
                .lock_governance_scope(&self.database, trusted.request(), self.limits.timeout)
                .await
                .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
            let preflight = self
                .preflight_governance(&mut scope, trusted)
                .await
                .map_err(preflight_error)?;
            let _admission = self
                .sign_governance_admission(&mut scope, trusted, &preflight)
                .await
                .map_err(preflight_error)?;
            drop(preflight);
            if Instant::now() >= trusted.gateway_deadline {
                return Err(UnifiedGovernanceCommitError::Unknown);
            }
            self.open_local_governance_fence(trusted.request().batch())?
                .ok_or(UnifiedGovernanceCommitError::Unknown)
        }
        .await;
        // This transaction does not stage source changes. Even so, the fence
        // is retained if rollback cannot be confirmed or the future is cancelled.
        match (prepared, tx.rollback().await) {
            (Ok(opened), Ok(())) => Ok(opened),
            (Err(error), Ok(())) => Err(error),
            (_, Err(_)) => Err(UnifiedGovernanceCommitError::Unknown),
        }
    }

    /// Poll only process-local request registrations. No transaction or DB
    /// connection is held, and timeout is not a remote membership proof.
    pub(super) async fn wait_for_local_governance_drain(
        &self,
        opened: &OpenedLocalGovernanceFence,
        budget: Duration,
    ) -> Result<(), UnifiedGovernanceCommitError> {
        let fence = self
            .local_request_fence
            .as_ref()
            .ok_or(UnifiedGovernanceCommitError::Unknown)?;
        let plan = opened.plan();
        let started = Instant::now();
        let result = tokio::time::timeout(budget, async {
            loop {
                if fence
                    .operation_drained(plan.operation(), *plan.digest())
                    .map_err(|_| UnifiedGovernanceCommitError::Unknown)?
                {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or(Err(UnifiedGovernanceCommitError::Unknown));
        metrics::histogram!("astral_unified_governance_local_drain_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_local_drain_total", "outcome" => if result.is_ok() { "drained" } else { "unavailable" }).increment(1);
        result
    }

    /// Called only after policy admission is bound to the locked batch. An
    /// already-open operation belongs to an earlier attempt and must be
    /// reconciled; this attempt cannot release or replay it.
    pub(super) fn open_local_governance_fence(
        &self,
        batch: &GovernanceBatch,
    ) -> Result<Option<OpenedLocalGovernanceFence>, UnifiedGovernanceCommitError> {
        let Some(fence) = self.local_request_fence.as_ref() else {
            return Ok(None);
        };
        let plan = LocalGovernanceFencePlan::from_batch(batch)
            .map_err(|_| UnifiedGovernanceCommitError::Conflict)?;
        match fence.begin(plan.operation(), *plan.digest(), plan.scopes()) {
            Ok(LocalFenceBegin::Opened(lease)) => Ok(Some(OpenedLocalGovernanceFence {
                plan,
                lease: Arc::new(lease),
            })),
            Ok(LocalFenceBegin::AlreadyOpen) => Err(UnifiedGovernanceCommitError::Unknown),
            Err(LocalFenceError::Invalid | LocalFenceError::Conflict) => {
                Err(UnifiedGovernanceCommitError::Conflict)
            }
            // No source change was attempted and this new local operation was
            // not opened. Reject the mutation without stopping other scopes.
            Err(LocalFenceError::Capacity) => Err(UnifiedGovernanceCommitError::Unknown),
            Err(_) => {
                // If a required range cannot be protected, do not leave this
                // configured node admitting requests based on local state.
                let _ = fence.isolate();
                Err(UnifiedGovernanceCommitError::Unknown)
            }
        }
    }

    pub(super) fn policy_engine_for_local_attempt(
        &self,
        batch: &GovernanceBatch,
        opened: &OpenedLocalGovernanceFence,
    ) -> Result<policy_engine::PolicyEngine, UnifiedGovernanceCommitError> {
        if opened.plan.operation() != batch.batch_id() || opened.plan.digest() != batch.digest() {
            return Err(UnifiedGovernanceCommitError::Conflict);
        }
        let fence = self
            .local_request_fence
            .as_ref()
            .ok_or(UnifiedGovernanceCommitError::Unknown)?;
        let engine = self
            .policy_engine()
            .map_err(|_| UnifiedGovernanceCommitError::Unknown)?;
        Ok(engine.with_owned_unified_local_fence(Arc::clone(fence), Arc::clone(&opened.lease)))
    }

    /// An exact rollback proves that this attempt did not commit. A caller
    /// must never use this method for an ambiguous COMMIT or a lost connection.
    pub(super) fn close_local_fence_after_rollback(
        &self,
        opened: Option<OpenedLocalGovernanceFence>,
    ) -> Result<(), UnifiedGovernanceCommitError> {
        let (Some(fence), Some(opened)) = (self.local_request_fence.as_ref(), opened) else {
            return Ok(());
        };
        if fence.abort_after_confirmed_rollback(&opened.lease).is_err() {
            let _ = fence.isolate();
            return Err(UnifiedGovernanceCommitError::Unknown);
        }
        Ok(())
    }

    /// The legacy local-only path may release its overlay after publication.
    /// Distributed fences require node application and recovery evidence;
    /// the historical publication receipt alone must leave them installed.
    pub(super) fn close_local_fence_after_publication(
        &self,
        batch: &GovernanceBatch,
    ) -> Result<(), UnifiedGovernanceReconcileError> {
        if self.distributed_governance_required || self.governance_fence_verifier.is_some() {
            return Ok(());
        }
        let Some(fence) = self.local_request_fence.as_ref() else {
            return Ok(());
        };
        let plan = LocalGovernanceFencePlan::from_batch(batch)
            .map_err(|_| UnifiedGovernanceReconcileError::Conflict)?;
        match fence.operation_status(plan.operation(), *plan.digest()) {
            Ok(
                LocalFenceOperation::Missing
                | LocalFenceOperation::RolledBack
                | LocalFenceOperation::Completed,
            ) => Ok(()),
            Ok(LocalFenceOperation::Active) => fence
                .finish_after_external_reconciliation(plan.operation(), *plan.digest())
                .map_err(|_| UnifiedGovernanceReconcileError::Unknown),
            Err(_) => {
                let _ = fence.isolate();
                Err(UnifiedGovernanceReconcileError::Unknown)
            }
        }
    }
}
