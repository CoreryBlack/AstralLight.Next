//! memory—v1: Locate expired and revoked sessions without scanning live records.

use super::{MemoryV1SessionAuthorityError, SessionDigest, SessionState};

pub(super) struct CleanupPlan {
    remove: Vec<SessionDigest>,
}

impl CleanupPlan {
    // memory—v1: The caller holds the session writer from planning through apply.
    // Exact indexes avoid scanning retained live records or accumulating tombstones.
    pub(super) fn prepare(
        state: &SessionState,
        cutoff: i64,
    ) -> Result<Option<Self>, MemoryV1SessionAuthorityError> {
        let expired_count = state
            .expiry_index
            .range(..=cutoff)
            .map(|(_, digests)| digests.len())
            .sum::<usize>();
        if state.revoked_index.is_empty() && expired_count == 0 {
            return Ok(None);
        }

        let capacity = state
            .revoked_index
            .len()
            .checked_add(expired_count)
            .ok_or(MemoryV1SessionAuthorityError::CapacityExhausted)?
            .min(state.records.len());
        let mut remove = Vec::new();
        remove
            .try_reserve(capacity)
            .map_err(|_| MemoryV1SessionAuthorityError::CapacityExhausted)?;
        remove.extend(state.revoked_index.iter().copied());
        for (_, digests) in state.expiry_index.range(..=cutoff) {
            for digest in digests {
                if state
                    .records
                    .get(digest)
                    .is_some_and(|record| !record.is_revoked())
                {
                    remove.push(*digest);
                }
            }
        }
        debug_assert!(!remove.is_empty());
        Ok(Some(Self { remove }))
    }

    pub(super) fn len(&self) -> usize {
        self.remove.len()
    }

    // memory—v1: Remove each selected record from its expiry locator, then clear
    // the revoked vector because the plan always includes every revoked record.
    pub(super) fn apply(self, state: &mut SessionState) {
        for digest in self.remove {
            let removed = state.remove_record_for_cleanup(&digest);
            debug_assert!(
                removed.is_some(),
                "cleanup index referenced a missing record"
            );
        }
        state.revoked_index.clear();
    }
}
