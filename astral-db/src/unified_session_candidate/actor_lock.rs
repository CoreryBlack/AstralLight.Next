//! Lock governance actor rows after its session, before target source rows.

use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use sqlx::{MySql, Transaction};

use super::{
    identity_lock::{lock_identity_rows, lock_tenant_row, lock_user_card_row},
    SessionCandidateError, MAX_TIMEOUT,
};
use crate::UnifiedDatabaseAuthority;

/// The transaction, not this value, retains locks. This is not authorization,
/// ancestry proof, policy evidence, trusted time or all-writer coverage.
pub(crate) struct LockedGovernanceActorCandidate<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
}

impl<'db> LockedGovernanceActorCandidate<'_, 'db> {
    pub(crate) fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }
}

/// User and identity precede tenants, and both tenant IDs are sorted before
/// locking the actor card and governance targets. Other writers still need
/// an audited compatible order and full source/rule/confirmation coverage.
pub(super) async fn lock<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    actor: CandidateIdentity,
    target_tenant: AuthorizationId,
    observed_at: i64,
    timeout: Duration,
) -> Result<LockedGovernanceActorCandidate<'a, 'db>, SessionCandidateError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(SessionCandidateError::InvalidBudget);
    }
    if observed_at <= 0 || target_tenant.as_bytes() == &[0; 16] {
        return Err(SessionCandidateError::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
        let identity = lock_identity_rows(tx, actor).await?;
        let tenants: BTreeSet<_> = [actor.tenant_id, target_tenant].into_iter().collect();
        for tenant_id in tenants {
            if lock_tenant_row(tx, tenant_id).await?.tenant_id != tenant_id {
                return Err(SessionCandidateError::Invalid);
            }
        }
        lock_user_card_row(tx, actor, &identity.identity_card, observed_at).await?;
        authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
        Ok::<(), SessionCandidateError>(())
    })
    .await
    .map_err(|_| SessionCandidateError::Timeout)
    .and_then(|value| value);
    let outcome = match &result {
        Ok(()) => "ok",
        Err(SessionCandidateError::InvalidBudget) => "invalid_budget",
        Err(SessionCandidateError::Missing) => "missing",
        Err(SessionCandidateError::Invalid) => "invalid",
        Err(SessionCandidateError::Inactive) => "inactive",
        Err(SessionCandidateError::Timeout) => "timeout",
        Err(SessionCandidateError::AuthorityUnavailable | SessionCandidateError::Database(_)) => {
            "unavailable"
        }
    };
    metrics::histogram!("astral_unified_governance_actor_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_governance_actor_lock_total", "outcome" => outcome)
        .increment(1);
    result?;
    Ok(LockedGovernanceActorCandidate { transaction: tx })
}
