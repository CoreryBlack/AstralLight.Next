//! Isolate this candidate node if a dispatched commit is not reconciled.

use std::sync::Arc;

use policy_engine::unified_request_fence::LocalFenceError;
use policy_engine::unified_request_fence::LocalRequestFence;

/// This protects the local node from serving or acknowledging after a lost
/// commit result. It does not fence a remote database writer or prove that a
/// distributed membership change is safe.
pub(super) struct PendingCommitIsolation {
    fence: Option<Arc<LocalRequestFence>>,
    armed: bool,
}

impl PendingCommitIsolation {
    pub(super) fn new(fence: Option<&Arc<LocalRequestFence>>) -> Self {
        Self {
            fence: fence.cloned(),
            armed: false,
        }
    }

    pub(super) fn arm(&mut self) {
        self.armed = true;
    }

    pub(super) fn resolved(&mut self) {
        self.armed = false;
    }

    /// Isolate before releasing any retained preflight state. If isolation
    /// fails the guard remains armed and its drop path retries fail-closed.
    pub(super) fn isolate_now(&mut self) -> Result<(), LocalFenceError> {
        if self.armed {
            self.fence
                .as_ref()
                .ok_or(LocalFenceError::Unavailable)?
                .isolate()?;
            self.armed = false;
        }
        Ok(())
    }
}

impl Drop for PendingCommitIsolation {
    fn drop(&mut self) {
        if self.armed {
            if let Some(fence) = &self.fence {
                let _ = fence.isolate();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct RetainedPreflightProbe {
        fence: Arc<LocalRequestFence>,
        isolated_on_drop: Arc<AtomicBool>,
    }
    impl Drop for RetainedPreflightProbe {
        fn drop(&mut self) {
            self.isolated_on_drop
                .store(self.fence.is_isolated() == Ok(true), Ordering::Release);
        }
    }

    #[test]
    fn only_unresolved_dispatched_commits_isolate() {
        let fence = Arc::new(LocalRequestFence::new(8, 8).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        drop(PendingCommitIsolation::new(Some(&fence)));
        assert_eq!(fence.is_isolated(), Ok(false));
        let mut resolved = PendingCommitIsolation::new(Some(&fence));
        resolved.arm();
        resolved.resolved();
        drop(resolved);
        assert_eq!(fence.is_isolated(), Ok(false));
        let mut unknown = PendingCommitIsolation::new(Some(&fence));
        unknown.arm();
        drop(unknown);
        assert_eq!(fence.is_isolated(), Ok(true));
    }

    #[test]
    fn explicit_isolation_happens_before_guard_release() {
        let fence = Arc::new(LocalRequestFence::new(8, 8).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        let mut guard = PendingCommitIsolation::new(Some(&fence));
        guard.arm();
        guard.isolate_now().unwrap();
        assert_eq!(fence.is_isolated(), Ok(true));
        drop(guard);
        assert_eq!(fence.is_isolated(), Ok(true));
    }

    #[tokio::test]
    async fn cancelling_dispatched_commit_isolates_before_preflight_drop() {
        let fence = Arc::new(LocalRequestFence::new(8, 8).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        let isolated_on_drop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn({
            let fence = Arc::clone(&fence);
            let observed = Arc::clone(&isolated_on_drop);
            let ready = Arc::clone(&ready);
            async move {
                let _preflight = RetainedPreflightProbe {
                    fence: Arc::clone(&fence),
                    isolated_on_drop: observed,
                };
                let mut guard = PendingCommitIsolation::new(Some(&fence));
                guard.arm();
                ready.notify_one();
                std::future::pending::<()>().await;
            }
        });
        ready.notified().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(isolated_on_drop.load(Ordering::Acquire));
        assert_eq!(fence.is_isolated(), Ok(true));
    }
}
