//! Isolate this candidate node if a dispatched commit is not reconciled.

use std::sync::Arc;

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
}
