//! Session-bound ownership for one node on one independently pinned writer.
//!
//! This is a necessary recovery fence, not proof of cluster topology,
//! complete ingress coverage, drained external effects or content equality.

use super::{GovernanceFenceNode, GovernanceFenceNodeError};
use policy_engine::unified_request_fence::{LocalRequestFence, MAX_LOCAL_SERVICE_LEASE};
use sha2::{Digest, Sha256};
use sqlx::{pool::PoolConnection, Connection, MySql};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

// An old owner's last local deadline must be bounded by this interval from
// an observation made before it loses the session lock. All serving owners
// must use the owned renewal path; the legacy candidate path does not prove it.
const PREVIOUS_LEASE_WINDOW: Duration = MAX_LOCAL_SERVICE_LEASE;
const MAX_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);

struct UnsettledCheck<'a> {
    fence: &'a LocalRequestFence,
    failed: &'a AtomicBool,
    complete: bool,
}
impl Drop for UnsettledCheck<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.failed.store(true, Ordering::Release);
            let _ = self.fence.isolate();
        }
    }
}

/// Holds one MySQL named lock on a dedicated, non-reusable session. Losing or
/// dropping this owner isolates its local fence. Correct cross-process use
/// additionally requires every serving incarnation to use this same protocol,
/// and the deployment to fence old writers on database failover.
pub struct GovernanceFenceNodeOwnership {
    connection: Mutex<PoolConnection<MySql>>,
    node_owner: Arc<()>,
    fence: Arc<LocalRequestFence>,
    lock_name: String,
    failed: AtomicBool,
}

/// A bounded observation made before later recovery locks are acquired. It
/// does not prove that the session remains connected or admit a node; any
/// lease using it must expire within the previous-owner wait window.
pub struct GovernanceFenceOwnershipObservation {
    owner: Arc<GovernanceFenceNodeOwnership>,
    observed_at: Instant,
    completed_at: Instant,
    deadline: Instant,
}

impl GovernanceFenceOwnershipObservation {
    pub(crate) fn observed_at(&self) -> Instant {
        self.observed_at
    }

    pub(crate) fn completed_at(&self) -> Instant {
        self.completed_at
    }

    pub(crate) fn is_current_for(&self, node: &GovernanceFenceNode) -> bool {
        Arc::ptr_eq(&self.owner.node_owner, &node.owner)
            && Arc::ptr_eq(&self.owner.fence, &node.fence)
            && !self.owner.failed.load(Ordering::Acquire)
            && Instant::now() < self.deadline
    }
}

fn lock_name(node: &GovernanceFenceNode) -> String {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance-node-ownership/1\0");
    hash.update(node.database.fingerprint());
    hash.update(node.membership.cluster_id().as_bytes());
    hash.update(node.node.as_bytes());
    // MySQL user-level lock names are limited to 64 characters.
    format!("agf:{}", &hex::encode(hash.finalize())[..60])
}

async fn check_session(
    connection: &mut PoolConnection<MySql>,
    node: &GovernanceFenceNode,
    name: &str,
) -> Result<(), GovernanceFenceNodeError> {
    use GovernanceFenceNodeError as Error;
    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
    node.database
        .verify_in_tx(&mut tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let owns: Option<i64> = sqlx::query_scalar("SELECT IS_USED_LOCK(?) = CONNECTION_ID()")
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?;
    if owns != Some(1) {
        return Err(Error::Unknown);
    }
    tx.rollback().await.map_err(|_| Error::Unknown)
}

impl GovernanceFenceNodeOwnership {
    /// Acquire once with no lock wait, then allow the maximum prior local
    /// service interval to expire before returning. Cancellation, writer
    /// mismatch, lost lock or timeout closes the dedicated session and keeps
    /// the node isolated. This does not mark it READY.
    pub async fn acquire(
        node: &GovernanceFenceNode,
        timeout: Duration,
    ) -> Result<Self, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if timeout <= PREVIOUS_LEASE_WINDOW || timeout > MAX_ACQUIRE_TIMEOUT {
            return Err(Error::Invalid);
        }
        node.fence.isolate().map_err(|_| Error::Unknown)?;
        let failed = AtomicBool::new(false);
        let mut guard = UnsettledCheck {
            fence: &node.fence,
            failed: &failed,
            complete: false,
        };
        let name = lock_name(node);
        let mut connection = tokio::time::timeout(timeout, async {
            let mut connection = node.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let acquired: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?, 0)")
                .bind(&name)
                .fetch_one(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            if acquired != Some(1) {
                return Err(Error::Unknown);
            }
            let acquired_at = Instant::now();
            check_session(&mut connection, node, &name).await?;
            tokio::time::sleep(PREVIOUS_LEASE_WINDOW).await;
            if acquired_at.elapsed() < PREVIOUS_LEASE_WINDOW {
                return Err(Error::Unknown);
            }
            check_session(&mut connection, node, &name).await?;
            Ok::<_, Error>(connection)
        })
        .await
        .unwrap_or(Err(Error::Unknown))?;
        // Keep the physical session out of the pool even on cancellation or
        // a future poisoned query; closing it releases the MySQL lock.
        connection.close_on_drop();
        guard.complete = true;
        drop(guard);
        Ok(Self {
            connection: Mutex::new(connection),
            node_owner: Arc::clone(&node.owner),
            fence: Arc::clone(&node.fence),
            lock_name: name,
            failed,
        })
    }

    pub(super) async fn check(
        &self,
        node: &GovernanceFenceNode,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if !Arc::ptr_eq(&self.node_owner, &node.owner)
            || !Arc::ptr_eq(&self.fence, &node.fence)
            || self.failed.load(Ordering::Acquire)
        {
            return Err(Error::Unknown);
        }
        let mut guard = UnsettledCheck {
            fence: &self.fence,
            failed: &self.failed,
            complete: false,
        };
        let mut connection = self.connection.lock().await;
        if self.failed.load(Ordering::Acquire) {
            return Err(Error::Unknown);
        }
        check_session(&mut connection, node, &self.lock_name).await?;
        guard.complete = true;
        Ok(())
    }

    /// Observe the session before acquiring recovery transaction locks. A
    /// successor waits the full local lease window after it acquires the lock;
    /// callers must anchor their local deadline no later than this observation.
    pub async fn observe(
        self: &Arc<Self>,
        node: &GovernanceFenceNode,
        timeout: Duration,
    ) -> Result<GovernanceFenceOwnershipObservation, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if timeout.is_zero() || timeout > PREVIOUS_LEASE_WINDOW {
            return Err(Error::Invalid);
        }
        let observed_at = Instant::now();
        let deadline = observed_at
            .checked_add(PREVIOUS_LEASE_WINDOW)
            .ok_or(Error::Invalid)?;
        tokio::time::timeout(timeout, self.check(node))
            .await
            .unwrap_or(Err(Error::Unknown))?;
        let observation = GovernanceFenceOwnershipObservation {
            owner: Arc::clone(self),
            observed_at,
            completed_at: Instant::now(),
            deadline,
        };
        if !observation.is_current_for(node) {
            let _ = self.fence.isolate();
            return Err(Error::Unknown);
        }
        Ok(observation)
    }
}

impl Drop for GovernanceFenceNodeOwnership {
    fn drop(&mut self) {
        self.failed.store(true, Ordering::Release);
        let _ = self.fence.isolate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_session_check_poisons_owner_and_isolates() {
        let fence = LocalRequestFence::new(8, 8).unwrap();
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        let failed = AtomicBool::new(false);
        drop(UnsettledCheck {
            fence: &fence,
            failed: &failed,
            complete: false,
        });
        assert!(failed.load(Ordering::Acquire));
        assert_eq!(fence.is_isolated(), Ok(true));
    }
}
