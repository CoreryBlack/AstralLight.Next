//! Keep both sides of a candidate switch tied to one live transaction.

use std::time::Duration;

use astral_common::unified_gateway::VerifiedUnifiedRefresh;
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use sqlx::{MySql, Transaction};
use std::num::NonZeroU64;

use super::{
    refresh::lock_refresh_candidate, target::lock_target_card_candidate, LockedTargetCardCandidate,
    RefreshSessionCandidate, SessionCandidateError, MAX_TIMEOUT,
};
use crate::UnifiedDatabaseAuthority;

/// Current refresh/session facts held by the same database transaction. This
/// is not a policy decision, complete identity eligibility, or a writer fence.
pub struct LockedRefreshSessionCandidate<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    source: RefreshSessionCandidate,
    credential_id: AuthorizationId,
    credential_generation: NonZeroU64,
    observed_at: i64,
    checked_at: i64,
}

impl<'db> LockedRefreshSessionCandidate<'_, 'db> {
    pub fn source(&self) -> &RefreshSessionCandidate {
        &self.source
    }
    pub fn credential_id(&self) -> AuthorizationId {
        self.credential_id
    }
    pub fn credential_generation(&self) -> NonZeroU64 {
        self.credential_generation
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    pub fn checked_at(&self) -> i64 {
        self.checked_at
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }
}

/// Verifies the selected writer and locks the exact verified token, session,
/// credential and family; source identity/policy and all-writer coverage are
/// separate prerequisites. The owner must roll back on error or cancellation.
pub async fn lock_refresh_session_candidate<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    refresh: &VerifiedUnifiedRefresh,
    timeout: Duration,
) -> Result<LockedRefreshSessionCandidate<'a, 'db>, SessionCandidateError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(SessionCandidateError::InvalidBudget);
    }
    let (source, credential_id, credential_generation, observed_at, checked_at) =
        tokio::time::timeout(timeout, async {
            let observed_at = authority
                .verified_time(tx)
                .await
                .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
            let (source, credential_id, credential_generation) =
                lock_refresh_candidate(tx, refresh, observed_at).await?;
            let checked_at = authority
                .verified_time(tx)
                .await
                .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
            if checked_at < observed_at || checked_at >= source.valid_until {
                return Err(SessionCandidateError::Inactive);
            }
            Ok::<_, SessionCandidateError>((
                source,
                credential_id,
                credential_generation,
                observed_at,
                checked_at,
            ))
        })
        .await
        .map_err(|_| SessionCandidateError::Timeout)??;
    Ok(LockedRefreshSessionCandidate {
        transaction: tx,
        source,
        credential_id,
        credential_generation,
        observed_at,
        checked_at,
    })
}

/// Borrows the transaction for the guard's full lifetime. No caller can end
/// that transaction while using these locked facts. This is still only a
/// candidate: source topology, writer lock-order coverage, trusted time and
/// external eligibility are not established by holding database locks.
pub struct LockedSessionSwitchCandidate<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    source: RefreshSessionCandidate,
    credential_id: AuthorizationId,
    target: LockedTargetCardCandidate,
}

impl<'a, 'db> LockedSessionSwitchCandidate<'a, 'db> {
    /// PREPARE receives only a target card and tenant. Keep the user,
    /// identity card and credential from the same locked refresh facts.
    pub async fn lock_for_card(
        tx: &'a mut Transaction<'db, MySql>,
        refresh: &VerifiedUnifiedRefresh,
        user_card_id: AuthorizationId,
        tenant_id: AuthorizationId,
        observed_at: i64,
        timeout: Duration,
    ) -> Result<Self, SessionCandidateError> {
        lock_switch(tx, refresh, observed_at, timeout, |identity| {
            CandidateIdentity {
                user_card_id,
                tenant_id,
                ..identity
            }
        })
        .await
    }

    pub fn credential_id(&self) -> AuthorizationId {
        self.credential_id
    }

    pub fn source(&self) -> &RefreshSessionCandidate {
        &self.source
    }

    pub fn target(&self) -> &LockedTargetCardCandidate {
        &self.target
    }

    /// The locks and any caller mutations share this transaction. Obtaining
    /// this handle does not prove identity eligibility or authorize a switch.
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }
}

/// Lock verified refresh, family, session, user, identity, tenant and target
/// card in one caller-owned transaction. On any error the caller must roll
/// back and discard its connection. The finite lock budget does not bound the
/// rest of the transaction: the caller must use the authoritative DB, bound
/// the whole transaction and establish trusted time and other owner facts.
pub async fn lock_session_switch_candidate<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    refresh: &VerifiedUnifiedRefresh,
    target: CandidateIdentity,
    observed_at: i64,
    timeout: Duration,
) -> Result<LockedSessionSwitchCandidate<'a, 'db>, SessionCandidateError> {
    lock_switch(tx, refresh, observed_at, timeout, |_| target).await
}

async fn lock_switch<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    refresh: &VerifiedUnifiedRefresh,
    observed_at: i64,
    timeout: Duration,
    select_target: impl FnOnce(CandidateIdentity) -> CandidateIdentity,
) -> Result<LockedSessionSwitchCandidate<'a, 'db>, SessionCandidateError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(SessionCandidateError::InvalidBudget);
    }
    let (source, credential_id, target) = tokio::time::timeout(timeout, async {
        let (source, credential_id, _) = lock_refresh_candidate(tx, refresh, observed_at).await?;
        let target = select_target(source.identity);
        let target = lock_target_card_candidate(tx, &source, target, observed_at).await?;
        Ok::<_, SessionCandidateError>((source, credential_id, target))
    })
    .await
    .map_err(|_| SessionCandidateError::Timeout)??;
    Ok(LockedSessionSwitchCandidate {
        transaction: tx,
        source,
        credential_id,
        target,
    })
}
