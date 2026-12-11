//! Capture both barrier families under one continuously held membership lock.
//!
//! The result is still not node admission: participant history, all writers,
//! local scope registration and actual local/database content must be checked.
use std::time::Duration;

use astral_types::unified_authorization::FenceMembership;
use sqlx::{MySql, Transaction};

use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{
        lock_active_fence_snapshot, ActiveFenceSnapshotStamp, GovernanceFenceVerifier,
        RecoveredActiveFence, SessionFenceVerifier,
    },
    unified_session_barrier::{
        lock_active_session_barriers, lock_session_barrier_state, LockedActiveSessionBarriers,
    },
    UnifiedDatabaseAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CombinedRecoveryFenceError {
    #[error("combined recovery request is invalid")]
    Invalid,
    #[error("combined recovery fence set is unknown or inconsistent")]
    Unknown,
}

pub struct LockedCombinedRecoveryFences<'a, 'db> {
    governance: Vec<RecoveredActiveFence>,
    governance_stamp: ActiveFenceSnapshotStamp,
    sessions: LockedActiveSessionBarriers<'a, 'db>,
}

impl<'db> LockedCombinedRecoveryFences<'_, 'db> {
    pub fn governance(&self) -> &[RecoveredActiveFence] {
        &self.governance
    }
    pub fn governance_stamp(&self) -> &ActiveFenceSnapshotStamp {
        &self.governance_stamp
    }
    pub fn sessions(&self) -> &LockedActiveSessionBarriers<'_, 'db> {
        &self.sessions
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.sessions.transaction()
    }
}

impl<'a, 'db> LockedCombinedRecoveryFences<'a, 'db> {
    /// Transfer the held locks after the caller has checked the governance
    /// scopes relevant to its request. This is not an authorization decision.
    pub fn into_session_snapshot(self) -> LockedActiveSessionBarriers<'a, 'db> {
        self.sessions
    }
}

/// On error or cancellation the owner must roll back/discard the transaction.
/// The one outer timeout bounds both component captures together.
pub async fn lock_combined_recovery_fences<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    authority: &UnifiedDatabaseAuthority,
    membership: &FenceMembership,
    governance_fence: &GovernanceFenceVerifier,
    governance_admission: &UnifiedGovernanceAdmissionVerifier,
    sessions: &SessionFenceVerifier,
    timeout: Duration,
) -> Result<LockedCombinedRecoveryFences<'a, 'db>, CombinedRecoveryFenceError> {
    use CombinedRecoveryFenceError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || !governance_fence.matches_membership(membership)
        || !sessions.matches_membership(membership)
    {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let governance = lock_active_fence_snapshot(
            tx,
            authority,
            membership,
            governance_fence,
            governance_admission,
            timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let (membership_lock, governance, governance_stamp) =
            governance.into_session_recovery_parts();
        let state = lock_session_barrier_state(membership_lock, authority, timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        let sessions = lock_active_session_barriers(state, authority, sessions, timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(LockedCombinedRecoveryFences {
            governance,
            governance_stamp,
            sessions,
        })
    })
    .await
    .unwrap_or(Err(Error::Unknown))
}
