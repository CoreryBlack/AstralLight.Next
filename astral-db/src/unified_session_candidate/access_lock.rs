//! Hold access-session facts stable inside a future governed transaction.

use std::time::{Duration, Instant};

use astral_common::unified_gateway::VerifiedUnifiedGatewayContext;
use astral_types::unified_authorization::{
    validate_card_references, AuthorizationId, CandidateIdentity, IdentityCardRecord,
    UserCardRecord,
};
use sqlx::{MySql, Transaction};

use super::{lock_access_rows, SessionCandidateError, SessionDependencyCandidate, MAX_TIMEOUT};
use crate::UnifiedDatabaseAuthority;

/// Transaction-bound candidate only. It proves neither Gateway sender identity,
/// trusted time, all-writer coverage nor PolicyEngine admission.
pub struct LockedAccessSessionCandidate<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    dependency: SessionDependencyCandidate,
    observed_at: i64,
}

/// Current actor identity rows retained with the original session locks.
/// This guard is neither a policy decision nor proof of writer coverage.
pub struct LockedCurrentActorIdentity<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    actor: CandidateIdentity,
    identity_card: IdentityCardRecord,
    user_card: UserCardRecord,
    session_valid_until: i64,
    observed_at: i64,
}

impl<'db> LockedCurrentActorIdentity<'_, 'db> {
    pub fn actor(&self) -> CandidateIdentity {
        self.actor
    }

    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    /// Recheck the original locked records against fresh writer time. The
    /// transaction owner must retain these locks until it releases the result.
    pub async fn recheck_time(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<i64, SessionCandidateError> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(SessionCandidateError::InvalidBudget);
        }
        tokio::time::timeout(timeout, async {
            let now = authority
                .verified_time(self.transaction)
                .await
                .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
            if now < self.observed_at || now >= self.session_valid_until {
                return Err(SessionCandidateError::Inactive);
            }
            validate_card_references(self.actor, &self.identity_card, &self.user_card, now)
                .map_err(|_| SessionCandidateError::Inactive)?;
            self.observed_at = now;
            Ok(now)
        })
        .await
        .map_err(|_| SessionCandidateError::Timeout)?
    }

    /// Return the checked database time and a conservative monotonic deadline
    /// for the held session and card windows. This is not an authorization.
    pub async fn recheck_time_with_deadline(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<(i64, Instant), SessionCandidateError> {
        let started = Instant::now();
        let now = self.recheck_time(authority, timeout).await?;
        let mut valid_until = self.session_valid_until;
        for until in [self.identity_card.validity, self.user_card.validity]
            .into_iter()
            .flatten()
            .filter_map(|window| window.until)
        {
            valid_until = valid_until.min(until);
        }
        // Database seconds are truncated. Exclude the uncertain partial second
        // and count from before the clock query, never after it.
        let seconds: u64 = valid_until
            .checked_sub(now)
            .and_then(|value| value.checked_sub(1))
            .and_then(|value| value.try_into().ok())
            .filter(|value: &u64| *value > 0)
            .ok_or(SessionCandidateError::Inactive)?;
        let deadline = started
            .checked_add(Duration::from_secs(seconds))
            .ok_or(SessionCandidateError::Invalid)?;
        if Instant::now() >= deadline {
            return Err(SessionCandidateError::Inactive);
        }
        Ok((now, deadline))
    }
}

impl<'db> LockedAccessSessionCandidate<'_, 'db> {
    pub fn dependency(&self) -> &SessionDependencyCandidate {
        &self.dependency
    }

    /// The time supplied for this candidate is not a trusted clock.
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    /// The same transaction owns the family, session, credential and access-token locks.
    /// Further changes still need actual policy admission and revalidation.
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    /// Retain current actor identity and tenant locks for owner-only reads.
    /// Call `recheck_time` again after the read and before releasing the locks.
    pub async fn lock_current_actor_identity<'b>(
        &'b mut self,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<LockedCurrentActorIdentity<'b, 'db>, SessionCandidateError> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(SessionCandidateError::InvalidBudget);
        }
        let actor = self.dependency.identity;
        let session_valid_until = self.dependency.dependency.valid_until;
        let (identity_card, user_card, now) = tokio::time::timeout(timeout, async {
            let now = authority
                .verified_time(self.transaction)
                .await
                .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
            if now < self.observed_at || now >= session_valid_until {
                return Err(SessionCandidateError::Inactive);
            }
            let (identity, card) =
                super::identity_lock::lock_access_identity(self.transaction, actor, now).await?;
            Ok::<_, SessionCandidateError>((identity, card, now))
        })
        .await
        .map_err(|_| SessionCandidateError::Timeout)??;
        Ok(LockedCurrentActorIdentity {
            transaction: self.transaction,
            actor,
            identity_card,
            user_card,
            session_valid_until,
            observed_at: now,
        })
    }

    /// Extend the same locked access session through active user, identity,
    /// tenant, card, and bounded policy-source/publication locks. The result
    /// still needs target ownership, full impact and PolicyEngine admission.
    pub async fn lock_actor_policy_scope<'b>(
        &'b mut self,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<
        crate::unified_candidate::LockedAuthenticatedActorPolicyScope<'b, 'db>,
        SessionCandidateError,
    > {
        use crate::unified_candidate::GovernanceBindingLockError;
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(SessionCandidateError::InvalidBudget);
        }
        tokio::time::timeout(timeout, async {
            let now = authority
                .verified_time(self.transaction)
                .await
                .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
            if now < self.observed_at || now >= self.dependency.dependency.valid_until {
                return Err(SessionCandidateError::Inactive);
            }
            let actor = self.dependency.identity;
            let token = self.dependency.dependency.token;
            super::identity_lock::lock_access_identity(self.transaction, actor, now).await?;
            let scope = crate::unified_candidate::lock_actor_policy_scope(
                self.transaction,
                authority,
                actor,
                timeout,
            )
            .await
            .map_err(|error| match error {
                GovernanceBindingLockError::InvalidRequest => SessionCandidateError::InvalidBudget,
                GovernanceBindingLockError::Conflict
                | GovernanceBindingLockError::BudgetExceeded => SessionCandidateError::Invalid,
                GovernanceBindingLockError::Unknown => SessionCandidateError::AuthorityUnavailable,
            })?;
            Ok(crate::unified_candidate::LockedAuthenticatedActorPolicyScope { scope, token })
        })
        .await
        .map_err(|_| SessionCandidateError::Timeout)?
    }

    /// Extend this same transaction with actor and target-tenant row locks.
    /// This remains an incomplete candidate, not governance admission.
    pub(crate) async fn lock_governance_actor<'b>(
        &'b mut self,
        authority: &UnifiedDatabaseAuthority,
        target_tenant: AuthorizationId,
        timeout: Duration,
    ) -> Result<super::actor_lock::LockedGovernanceActorCandidate<'b, 'db>, SessionCandidateError>
    {
        super::actor_lock::lock(
            self.transaction,
            authority,
            self.dependency.identity,
            target_tenant,
            self.observed_at,
            timeout,
        )
        .await
    }
}

/// Lock family, session, credential and access token in that order, then validate the exact
/// signed-context identity, token digest, version, epoch, state and expiry.
/// Every writer must obey compatible ownership/lock rules; the caller bounds
/// the whole transaction and rolls back/discards it on any error or timeout.
pub async fn lock_access_session_candidate<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    gateway: &VerifiedUnifiedGatewayContext,
    observed_at: i64,
    timeout: Duration,
) -> Result<LockedAccessSessionCandidate<'a, 'db>, SessionCandidateError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(SessionCandidateError::InvalidBudget);
    }
    if observed_at <= 0 {
        return Err(SessionCandidateError::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        authority
            .verify_in_tx(transaction)
            .await
            .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
        let (capture, _) = lock_access_rows(
            transaction,
            authority,
            gateway.context().identity,
            gateway.candidate_token_session(),
            false,
        )
        .await?;
        let dependency = capture.dependency_candidate(observed_at)?;
        Ok::<_, SessionCandidateError>(dependency)
    })
    .await
    .map_err(|_| SessionCandidateError::Timeout)
    .and_then(|result| result);
    let outcome = match &result {
        Ok(_) => "ok",
        Err(SessionCandidateError::InvalidBudget) => "invalid_budget",
        Err(SessionCandidateError::Missing) => "missing",
        Err(SessionCandidateError::Invalid) => "invalid",
        Err(SessionCandidateError::Inactive) => "inactive",
        Err(SessionCandidateError::Timeout) => "timeout",
        Err(SessionCandidateError::AuthorityUnavailable | SessionCandidateError::Database(_)) => {
            "unavailable"
        }
    };
    metrics::histogram!("astral_unified_access_session_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_access_session_lock_total", "outcome" => outcome)
        .increment(1);
    Ok(LockedAccessSessionCandidate {
        transaction,
        dependency: result?,
        observed_at,
    })
}

/// Hold session and identity for a signed reconciliation in one lock batch.
/// The actor comes only from the verified gateway. Check the writer both
/// before locking and after all results, then validate time after lock waits.
pub async fn lock_current_access_actor<'a, 'db>(
    transaction: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    gateway: &VerifiedUnifiedGatewayContext,
    observed_at: i64,
    timeout: Duration,
) -> Result<LockedCurrentActorIdentity<'a, 'db>, SessionCandidateError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(SessionCandidateError::InvalidBudget);
    }
    if observed_at <= 0 {
        return Err(SessionCandidateError::Invalid);
    }
    let actor = gateway.context().identity;
    let (identity_card, user_card, session_valid_until, now) =
        tokio::time::timeout(timeout, async {
            authority
                .verify_in_tx(transaction)
                .await
                .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
            let (session, rows) = lock_access_rows(
                transaction,
                authority,
                actor,
                gateway.candidate_token_session(),
                true,
            )
            .await?;
            let until = session
                .dependency_candidate(observed_at)?
                .dependency
                .valid_until;
            let now = authority
                .verified_time(transaction)
                .await
                .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
            if now < observed_at || now >= until {
                return Err(SessionCandidateError::Inactive);
            }
            let (identity, card) = super::identity_lock::decode_access_identity(&rows, actor, now)?;
            Ok((identity, card, until, now))
        })
        .await
        .map_err(|_| SessionCandidateError::Timeout)??;
    Ok(LockedCurrentActorIdentity {
        transaction,
        actor,
        identity_card,
        user_card,
        session_valid_until,
        observed_at: now,
    })
}
