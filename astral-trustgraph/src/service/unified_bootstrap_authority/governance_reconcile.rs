//! Owner-only reconciliation of one original signed governance batch.
//!
//! The caller must present the exact signed body and a current session for the
//! same actor recorded by the committed admission. The returned ledger receipt
//! proves the reconciled durable batch; it is not publication or authorization.

use std::{sync::Arc, time::Instant};

use astral_db::{
    unified_governance_reconcile::{
        reconcile_signed_governance_in_transaction, CommittedGovernanceLedgerReceipt,
        GovernanceReconcileError, SignedGovernanceLedgerReceipt,
    },
    unified_publication::{
        reconcile_authorized_publication_event_in_transaction, PublicationReadBudget,
        PublicationWriteBudget,
    },
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
};
use astral_types::unified_authorization::{
    GovernanceEventKind, PublicationScope, PublicationScopeKind,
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

/// A historical observation that every original event has a verified
/// publication chain. It is not a current authorization or topology proof.
pub struct PublishedGovernanceBatchReceipt {
    ledger: SignedGovernanceLedgerReceipt,
}

impl PublishedGovernanceBatchReceipt {
    pub fn ledger(&self) -> &CommittedGovernanceLedgerReceipt {
        self.ledger.ledger()
    }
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
    /// Reconcile the exact original batch. The caller's current session and
    /// every signed admission/ledger fact are rechecked; absence is UNKNOWN.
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
            self.reconcile_governance_inner(trusted, false),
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

    /// Observe publication of every event in the exact original batch. The
    /// receipt is historical; it does not grant access or prove current state.
    pub async fn reconcile_governance_publication(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<PublishedGovernanceBatchReceipt, UnifiedGovernanceReconcileError> {
        self.reconcile_governance_publication_timed(trusted)
            .await
            .map(|(ledger, _)| PublishedGovernanceBatchReceipt { ledger })
    }

    async fn reconcile_governance_publication_timed(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<(SignedGovernanceLedgerReceipt, Instant), UnifiedGovernanceReconcileError> {
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || trusted.request().gateway().context().path_and_query
                != astral_common::unified_gateway::UNIFIED_GOVERNANCE_PUBLICATION_RECONCILE_PATH
        {
            return Err(UnifiedGovernanceReconcileError::Conflict);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.reconcile_governance_inner(trusted, true),
        )
        .await
        .unwrap_or(Err(UnifiedGovernanceReconcileError::Unknown));
        let outcome = if result.is_ok() {
            "published"
        } else {
            "unavailable"
        };
        metrics::histogram!("astral_unified_governance_publication_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_publication_reconcile_total", "outcome" => outcome).increment(1);
        let (ledger, deadline) = result?;
        self.close_local_fence_after_publication(trusted.request().batch())?;
        if Instant::now() >= deadline {
            return Err(UnifiedGovernanceReconcileError::Unknown);
        }
        Ok((ledger, deadline))
    }

    /// Keep the actor's original local observation through response emission.
    /// The observation adds only a refusal condition, never authorization.
    pub(super) async fn reconcile_governance_for_http(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        publication: bool,
    ) -> Result<
        (
            SignedGovernanceLedgerReceipt,
            Option<super::guarded_response::LocalResponseFence>,
        ),
        UnifiedGovernanceReconcileError,
    > {
        use UnifiedGovernanceReconcileError as Error;
        let local = match &self.local_request_fence {
            Some(fence) => {
                let scopes = super::guarded_response::gateway_actor_scopes(
                    trusted.request().gateway().context(),
                );
                let observation = match fence.observe(&scopes) {
                    Ok(observation) => observation,
                    Err(_) if publication => {
                        // A published batch can fence its own actor. Reconcile
                        // and close that exact local operation first, then
                        // register and independently recheck all facts below.
                        // No result from this first observation is returned.
                        self.reconcile_governance_publication_timed(trusted).await?;
                        fence.observe(&scopes).map_err(|_| Error::Unknown)?
                    }
                    Err(_) => return Err(Error::Unknown),
                };
                Some((Arc::clone(fence), observation))
            }
            None => None,
        };
        let (receipt, deadline) = if publication {
            self.reconcile_governance_publication_timed(trusted).await?
        } else {
            self.reconcile_governance_timed(trusted).await?
        };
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
        require_publication: bool,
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
        if require_publication {
            let read = PublicationReadBudget::new(
                self.limits.max_revisions,
                self.limits.max_events,
                self.limits.max_batches,
                self.limits.max_batch_items,
                self.limits.timeout,
            )
            .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
            let budget =
                PublicationWriteBudget::new(read, self.limits.max_bindings, self.limits.timeout)
                    .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
            for change in trusted.request().batch().changes() {
                let event = change.event();
                let kind = match event.kind {
                    GovernanceEventKind::CardBindingChanged => PublicationScopeKind::CardBindings,
                    GovernanceEventKind::RuleSetVersionChanged => {
                        PublicationScopeKind::SharedRuleSet
                    }
                };
                let scope = PublicationScope {
                    tenant_id: event.tenant_id,
                    aggregate_id: event.aggregate_id,
                    kind,
                };
                let anchor = match kind {
                    PublicationScopeKind::CardBindings => self
                        .resolve_card_anchor_in_transaction(actor.transaction(), scope)
                        .await
                        .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?,
                    PublicationScopeKind::SharedRuleSet => self
                        .resolve_rule_set_anchor_in_transaction(actor.transaction(), scope)
                        .await
                        .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?,
                };
                reconcile_authorized_publication_event_in_transaction(
                    actor.transaction(),
                    &self.database,
                    &anchor,
                    event,
                    &verifier,
                    budget,
                )
                .await
                .map_err(|_| UnifiedGovernanceReconcileError::Unknown)?;
            }
        }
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
