//! Capture policy evidence directly from one locked source snapshot.

use super::UnifiedBootstrapSelfAuthority;
use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_db::unified_policy_snapshot::{
    capture_pinned_policy_evidence_in_transaction, UnifiedPolicyScopes, UnifiedPolicySnapshotPins,
};
use policy_engine::{UnifiedPolicyEvidence, UnifiedPolicyRepositoryError, UnifiedPolicyRequest};
use sqlx::{MySql, Transaction};

pub(super) struct LockedCandidateInput<'a> {
    pub(super) bound: &'a BoundUnifiedRequest,
    pub(super) request: &'a UnifiedPolicyRequest,
    pub(super) scopes: UnifiedPolicyScopes<'a>,
    pub(super) authority_digest: [u8; 32],
}

impl UnifiedBootstrapSelfAuthority {
    /// The caller owns its transaction, locks, final request gate and rollback.
    pub(super) async fn capture_locked_source(
        &self,
        transaction: &mut Transaction<'_, MySql>,
        pins: &UnifiedPolicySnapshotPins<'_>,
        input: LockedCandidateInput<'_>,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let LockedCandidateInput {
            bound,
            request,
            scopes: UnifiedPolicyScopes { card, rule_sets },
            authority_digest,
        } = input;
        capture_pinned_policy_evidence_in_transaction(
            transaction,
            pins,
            bound,
            request,
            card,
            rule_sets,
            authority_digest,
        )
        .await
    }
}
