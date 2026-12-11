//! Session barrier storage prerequisites and transaction lock ordering.
//!
//! This module does not yet provide a durable PREPARE, source-writer fence,
//! node completion, or recovery admission. The counter is not an
//! authorization or health proof.

use std::{num::NonZeroU64, time::Duration};

use sqlx::{MySql, Row, Transaction};

use crate::{unified_governance_fence::LockedFenceMembership, UnifiedDatabaseAuthority};

const MAX_TIMEOUT: Duration = Duration::from_secs(30);

mod active_snapshot;
mod all_fenced;
mod applied_ack;
mod combined_snapshot;
mod fenced_ack;
mod fenced_ack_reconcile;
mod fenced_receipts;
mod writer_guard;
pub use active_snapshot::{
    lock_active_session_barriers, ActiveSessionBarrier, ActiveSessionBarrierPhase,
    ActiveSessionSnapshotError, LockedActiveSessionBarriers,
};
pub use all_fenced::{lock_all_session_fenced, AllSessionFencedError, LockedAllSessionFenced};
pub use applied_ack::{
    reconcile_session_applied_ack, stage_session_applied_ack, SessionAppliedAckError,
    SessionAppliedAckProof, SessionAppliedAckReceipt, UncommittedSessionAppliedAck,
};
pub use combined_snapshot::{
    lock_combined_recovery_fences, CombinedRecoveryFenceError, LockedCombinedRecoveryFences,
};
pub use fenced_ack::{
    stage_session_fenced_ack, SessionFencedAckError, UncommittedSessionFencedAck,
};
pub use fenced_ack_reconcile::{reconcile_session_fenced_ack, SessionFencedAckReceipt};
pub use fenced_receipts::{session_fenced_receipts_from_store, SessionFencedReceiptError};
pub use writer_guard::{
    lock_unaffected_session_writer, LockedUnaffectedSessionWriter, SessionWriterGuardError,
    SessionWriterScopeSet,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionBarrierStateError {
    #[error("session barrier request or deadline is invalid")]
    Invalid,
    #[error("session barrier cluster state is inconsistent")]
    Conflict,
    #[error("session barrier state or writer is unavailable")]
    Unknown,
}

/// Retains both the previously locked governance membership and the session
/// cluster row in that transaction. Dropping this value does not commit.
pub struct LockedSessionBarrierState<'a, 'db> {
    membership: LockedFenceMembership<'a, 'db>,
    active_barriers: u32,
    session_revision: NonZeroU64,
}

impl<'db> LockedSessionBarrierState<'_, 'db> {
    pub fn membership(&self) -> &LockedFenceMembership<'_, 'db> {
        &self.membership
    }

    pub fn active_barriers(&self) -> u32 {
        self.active_barriers
    }

    pub fn session_revision(&self) -> NonZeroU64 {
        self.session_revision
    }

    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.membership.transaction()
    }
}

/// Requires the shared cluster/member locks first, then locks the independent
/// session counter. A correct count is not proof that its rows are complete.
pub async fn lock_session_barrier_state<'a, 'db>(
    mut membership: LockedFenceMembership<'a, 'db>,
    authority: &UnifiedDatabaseAuthority,
    timeout: Duration,
) -> Result<LockedSessionBarrierState<'a, 'db>, SessionBarrierStateError> {
    use SessionBarrierStateError as Error;
    if timeout.is_zero()
        || timeout > MAX_TIMEOUT
        || membership.membership().database_fingerprint() != &authority.fingerprint()
    {
        return Err(Error::Invalid);
    }
    let cluster_id = membership.membership().cluster_id();
    let (active_barriers, session_revision) = tokio::time::timeout(timeout, async {
        let tx = membership.transaction();
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        let row = sqlx::query("SELECT barrier_count,revision FROM unified_auth_sf_cluster_state WHERE cluster_id=? FOR UPDATE")
            .bind(cluster_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
            .ok_or(Error::Conflict)?;
        let count: u32 = row.try_get("barrier_count").map_err(|_| Error::Unknown)?;
        let revision: u64 = row.try_get("revision").map_err(|_| Error::Unknown)?;
        if count > 4096 || revision == u64::MAX {
            return Err(Error::Conflict);
        }
        let revision = NonZeroU64::new(revision).ok_or(Error::Conflict)?;
        authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
        Ok((count, revision))
    }).await.unwrap_or(Err(Error::Unknown))?;
    Ok(LockedSessionBarrierState {
        membership,
        active_barriers,
        session_revision,
    })
}
