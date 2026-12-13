//! Actor-bound reconciliation of one atomically committed governance batch.

use std::{sync::Arc, time::Instant};

use astral_db::{
    unified_governance_reconcile::{
        reconcile_signed_governance_in_transaction, GovernanceReconcileError,
        SignedGovernanceLedgerReceipt,
    },
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
};
use sqlx::Connection;

use super::{TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority};

#[derive(Debug, thiserror::Error)]
pub enum UnifiedGovernanceReconcileError {
    #[error("caller is not the committed batch actor or the session is not current")]
    Conflict,
    #[error("governance reconcile outcome is unknown; do not replay")]
    Unknown,
}

fn session_error(error: SessionCandidateError) -> UnifiedGovernanceReconcileError {
    match error {
        SessionCandidateError::InvalidBudget
        | SessionCandidateError::Missing
        | SessionCandidateError::Invalid
        | SessionCandidateError::Inactive => UnifiedGovernanceReconcileError::Conflict,
        SessionCandidateError::Timeout
        | SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Database(_) => UnifiedGovernanceReconcileError::Unknown,
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Reconcile the original signed batch and its exact current atomic source
    /// version under one consistent read transaction.
    pub async fn reconcile_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<SignedGovernanceLedgerReceipt, UnifiedGovernanceReconcileError> {
        self.reconcile_governance_timed(trusted)
            .await
            .map(|(receipt, _)| receipt)
    }

    async fn reconcile_governance_timed(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<(SignedGovernanceLedgerReceipt, Instant), UnifiedGovernanceReconcileError> {
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
        {
            return Err(UnifiedGovernanceReconcileError::Conflict);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.reconcile_governance_inner(trusted),
        )
        .await
        .unwrap_or(Err(UnifiedGovernanceReconcileError::Unknown));
        let outcome = match &result {
            Ok(_) => "committed",
            Err(UnifiedGovernanceReconcileError::Conflict) => "conflict",
            Err(UnifiedGovernanceReconcileError::Unknown) => "unknown",
        };
        metrics::histogram!("astral_unified_governance_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_reconcile_total", "outcome" => outcome)
            .increment(1);
        result
    }

    /// Keep the actor's request observation through response emission. If its
    /// own completed mutation closed the local overlay, reconcile that exact
    /// operation before registering a fresh observation.
    pub(super) async fn reconcile_governance_for_http(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<
        (
            SignedGovernanceLedgerReceipt,
            Option<super::guarded_response::LocalResponseFence>,
        ),
        UnifiedGovernanceReconcileError,
    > {
        use UnifiedGovernanceReconcileError as Error;
        let mut receipt = None;
        let local = match &self.local_request_fence {
            Some(fence) => {
                let scopes = super::guarded_response::gateway_actor_scopes(
                    trusted.request().gateway().context(),
                );
                let observation = match fence.observe(&scopes) {
                    Ok(observation) => observation,
                    Err(_) => {
                        let (reconciled, deadline) =
                            self.reconcile_governance_timed(trusted).await?;
                        self.close_local_fence_after_publication(trusted.request().batch())?;
                        if Instant::now() >= deadline {
                            return Err(Error::Unknown);
                        }
                        receipt = Some((reconciled, deadline));
                        fence.observe(&scopes).map_err(|_| Error::Unknown)?
                    }
                };
                Some((Arc::clone(fence), observation))
            }
            None => None,
        };
        let (receipt, deadline) = match receipt {
            Some(receipt) => receipt,
            None => self.reconcile_governance_timed(trusted).await?,
        };
        self.close_local_fence_after_publication(trusted.request().batch())?;
        if Instant::now() >= deadline
            || local
                .as_ref()
                .is_some_and(|(fence, observation)| fence.recheck(observation).is_err())
        {
            return Err(Error::Unknown);
        }
        Ok((
            receipt,
            local.map(|(fence, observation)| {
                super::guarded_response::LocalResponseFence::new(fence, observation, deadline)
            }),
        ))
    }

    async fn reconcile_governance_inner(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<(SignedGovernanceLedgerReceipt, Instant), UnifiedGovernanceReconcileError> {
        let observed_at = trusted.request().gateway().context().issued_at_ms / 1_000;
        let gateway_deadline = trusted.gateway_deadline;
        if Instant::now() >= gateway_deadline {
            return Err(UnifiedGovernanceReconcileError::Unknown);
        }
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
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
            .lock_current_actor_identity(&self.database, self.limits.timeout)
            .await
            .map_err(session_error)?;
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
        let receipt = reconcile_signed_governance_in_transaction(
            actor.transaction(),
            &self.database,
            &verifier,
            trusted.request().batch(),
            self.limits.timeout,
        )
        .await
        .map_err(|error| match error {
            GovernanceReconcileError::InvalidRequest | GovernanceReconcileError::Conflict => {
                UnifiedGovernanceReconcileError::Conflict
            }
            GovernanceReconcileError::Unknown => UnifiedGovernanceReconcileError::Unknown,
        })?;
        if receipt.admission().material.actor != actor.actor() {
            return Err(UnifiedGovernanceReconcileError::Conflict);
        }
        self.verify_atomic_governance_commit(
            actor.transaction(),
            trusted.request().batch(),
            &verifier,
        )
        .await
        .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
        let (_, actor_deadline) = actor
            .recheck_time_with_deadline(&self.database, self.limits.timeout)
            .await
            .map_err(session_error)?;
        if Instant::now() >= gateway_deadline || Instant::now() >= actor_deadline {
            return Err(UnifiedGovernanceReconcileError::Unknown);
        }
        tx.rollback()
            .await
            .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
        if Instant::now() >= gateway_deadline || Instant::now() >= actor_deadline {
            return Err(UnifiedGovernanceReconcileError::Unknown);
        }
        Ok((receipt, actor_deadline.min(gateway_deadline)))
    }
}
