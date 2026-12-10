//! Stage one verified governance batch under its existing transaction locks.

use std::time::Duration;

use astral_common::unified_gateway::BoundUnifiedGovernanceRequest;
use astral_types::unified_authorization::{
    AuthorizationId, GovernanceAction, SignedGovernanceAdmission,
};

use super::{AuthorizedGovernanceWrite, GovernanceWriteError, UncommittedGovernanceWrite};
use crate::{
    unified_candidate::{
        lock_governance_binding_candidates, GovernanceBindingLockError, LockedGovernanceScope,
    },
    unified_governance_admission::{GovernanceAdmissionError, UnifiedGovernanceAdmissionVerifier},
    UnifiedDatabaseAuthority,
};

fn lock_error(error: GovernanceBindingLockError) -> GovernanceWriteError {
    match error {
        GovernanceBindingLockError::Unknown => GovernanceWriteError::Unknown,
        GovernanceBindingLockError::InvalidRequest
        | GovernanceBindingLockError::Conflict
        | GovernanceBindingLockError::BudgetExceeded => GovernanceWriteError::Conflict,
    }
}

fn admission_error(error: GovernanceAdmissionError) -> GovernanceWriteError {
    match error {
        GovernanceAdmissionError::Unknown => GovernanceWriteError::Unknown,
        GovernanceAdmissionError::Invalid | GovernanceAdmissionError::Conflict => {
            GovernanceWriteError::Conflict
        }
    }
}

/// Stage source, operation, audit, signed admission and outbox records inside
/// the exact scope transaction. This does not commit, publish, or return a
/// successful mutation. Any failure or cancellation requires rollback and
/// connection disposal; an unknown COMMIT requires reconciliation by batch ID.
pub async fn stage_verified_governance(
    scope: &mut LockedGovernanceScope<'_, '_>,
    authority: &UnifiedDatabaseAuthority,
    verifier: &UnifiedGovernanceAdmissionVerifier,
    request: &BoundUnifiedGovernanceRequest,
    admission: &SignedGovernanceAdmission,
    timeout: Duration,
) -> Result<UncommittedGovernanceWrite, GovernanceWriteError> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(GovernanceWriteError::Conflict);
    }
    tokio::time::timeout(timeout, async {
        let verified = verifier
            .verify_locked(scope, request, admission, timeout)
            .await
            .map_err(admission_error)?;
        let material = &verified.signed().material;
        if material.database_fingerprint != authority.fingerprint() {
            return Err(GovernanceWriteError::Conflict);
        }
        let batch = request.batch();
        let confirmation_ids: Vec<Option<AuthorizationId>> = batch
            .changes()
            .iter()
            .map(|change| match &change.draft().action {
                GovernanceAction::BindRuleSet { confirmation, .. } => {
                    Some(confirmation.confirmation_id)
                }
                GovernanceAction::ReplaceRuleSetVersion { confirmation, .. } => {
                    Some(confirmation.confirmation_id)
                }
                GovernanceAction::UnbindRuleSet { .. } => None,
            })
            .collect();
        let mut cards = lock_governance_binding_candidates(
            scope.transaction(),
            authority,
            batch,
            material.observed_at,
            timeout,
        )
        .await
        .map_err(lock_error)?;
        let mut sets = cards
            .lock_rule_sets(authority, batch, timeout)
            .await
            .map_err(lock_error)?;
        let mut confirmations = sets
            .lock_binding_confirmations(authority, batch, material.observed_at, timeout)
            .await
            .map_err(lock_error)?;
        let mut impacts = confirmations
            .lock_affected_bindings(authority, batch, timeout)
            .await
            .map_err(lock_error)?;
        authority
            .verify_in_tx(impacts.transaction())
            .await
            .map_err(|_| GovernanceWriteError::Unknown)?;
        let recorded_at = crate::unified_authority::database_time(impacts.transaction())
            .await
            .map_err(|_| GovernanceWriteError::Unknown)?;
        if recorded_at < verified.checked_at()
            || recorded_at < material.issued_at
            || recorded_at >= material.valid_until
        {
            return Err(GovernanceWriteError::Conflict);
        }
        let staged = AuthorizedGovernanceWrite {
            guard: impacts,
            batch,
            admission_digest: material.decisions_digest,
            scope_digest: material.scope_digest,
            confirmation_ids: &confirmation_ids,
            observed_at: material.observed_at,
            recorded_at,
            signed_admission: Some(verified.signed()),
        }
        .apply()
        .await?;
        drop(confirmations);
        drop(sets);
        drop(cards);
        let final_at = scope
            .database_time(authority, timeout)
            .await
            .map_err(|_| GovernanceWriteError::Unknown)?;
        if final_at < recorded_at || final_at >= material.valid_until {
            return Err(GovernanceWriteError::Conflict);
        }
        Ok(staged)
    })
    .await
    .map_err(|_| GovernanceWriteError::Unknown)?
}
