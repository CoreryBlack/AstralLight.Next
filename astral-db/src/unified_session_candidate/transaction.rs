//! Keep both sides of a candidate switch tied to one live transaction.

use std::time::Duration;

use astral_common::unified_gateway::VerifiedUnifiedRefresh;
use astral_types::unified_authorization::CandidateIdentity;
use sqlx::{MySql, Transaction};

use super::{
    refresh::lock_refresh_candidate, target::lock_target_card_candidate, LockedTargetCardCandidate,
    RefreshSessionCandidate, SessionCandidateError, MAX_TIMEOUT,
};

/// Borrows the transaction for the guard's full lifetime. No caller can end
/// that transaction while using these locked facts. This is still only a
/// candidate: source topology, writer lock-order coverage, trusted time and
/// external eligibility are not established by holding database locks.
pub struct LockedSessionSwitchCandidate<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    source: RefreshSessionCandidate,
    target: LockedTargetCardCandidate,
}

impl<'db> LockedSessionSwitchCandidate<'_, 'db> {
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
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(SessionCandidateError::InvalidBudget);
    }
    let (source, target) = tokio::time::timeout(timeout, async {
        let source = lock_refresh_candidate(tx, refresh, observed_at).await?;
        let target = lock_target_card_candidate(tx, &source, target, observed_at).await?;
        Ok::<_, SessionCandidateError>((source, target))
    })
    .await
    .map_err(|_| SessionCandidateError::Timeout)??;
    Ok(LockedSessionSwitchCandidate {
        transaction: tx,
        source,
        target,
    })
}
