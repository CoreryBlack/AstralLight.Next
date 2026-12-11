//! One shared deny-only comparison for actual policy snapshot readers.
use super::{
    compare_policy_identity, compare_policy_registry, compare_policy_rules, compare_policy_session,
    CandidateContentImage, CoreContentRelationError as Error,
};
use crate::unified_snapshot::UnifiedSnapshotCandidate;
use policy_engine::UnifiedPolicyRequest;
use std::time::Instant;

/// Compares only represented facts; equality is not permission, topology,
/// writer completeness, object-owner proof or a final request-lifetime gate.
pub fn compare_policy_snapshot_content(
    image: &CandidateContentImage,
    snapshot: &UnifiedSnapshotCandidate,
    request: &UnifiedPolicyRequest,
    deadline: Instant,
) -> Result<(), Error> {
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    compare_policy_identity(image, snapshot.source())?;
    if snapshot.session().identity != snapshot.source().requested {
        return Err(Error::Inconsistent);
    }
    compare_policy_session(image, snapshot.session(), snapshot.observed_at())?;
    compare_policy_registry(
        image,
        snapshot.source(),
        request.resource(),
        request.action(),
    )?;
    compare_policy_rules(image, snapshot.source(), deadline)?;
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    Ok(())
}
