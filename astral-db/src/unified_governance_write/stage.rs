//! Stage one verified governance batch under its existing transaction locks.

use std::time::Duration;

use astral_common::unified_gateway::BoundUnifiedGovernanceRequest;
use astral_types::unified_authorization::{AuthorizationId, SignedGovernanceAdmission};

use super::{AuthorizedGovernanceWrite, GovernanceWriteError, UncommittedGovernanceWrite};
use crate::{
    unified_candidate::{lock_batch_rows, GovernanceBindingLockError, LockedGovernanceScope},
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
            .map(|change| change.draft().action.inserted_confirmation_id())
            .collect();
        let (_, _, impacts) =
            lock_batch_rows(scope.transaction(), authority, batch, material.observed_at)
                .await
                .map_err(lock_error)?;
        // lock_batch_rows checks the writer and samples its clock after the
        // final lock. Reuse that observation before the first source write.
        let recorded_at = impacts.checked_at();
        if recorded_at < verified.checked_at()
            || recorded_at < material.issued_at
            || recorded_at >= material.valid_until
        {
            return Err(GovernanceWriteError::Conflict);
        }
        let staged = AuthorizedGovernanceWrite {
            action_at: request.gateway().context().issued_at_ms / 1000,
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
