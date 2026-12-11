//! Shared deny-only candidate mirror check for locked policy captures.
use super::UnifiedBootstrapSelfAuthority;
use astral_common::unified_gateway::BoundUnifiedRequest;
use astral_db::{
    unified_content_mirror::ScopedPolicyGuard,
    unified_policy_snapshot::{
        capture_pinned_policy_evidence_in_transaction,
        capture_pinned_policy_evidence_with_scoped_mirror_in_transaction, UnifiedPolicyMirror,
        UnifiedPolicyScopes, UnifiedPolicySnapshotPins,
    },
};
use policy_engine::{
    UnifiedCaptureNonce, UnifiedPolicyEvidence, UnifiedPolicyRepositoryError, UnifiedPolicyRequest,
};
use sqlx::{MySql, Transaction};
use std::{sync::Arc, time::Instant};

pub(super) struct LockedCandidateInput<'a> {
    pub(super) bound: &'a BoundUnifiedRequest,
    pub(super) request: &'a UnifiedPolicyRequest,
    pub(super) scopes: UnifiedPolicyScopes<'a>,
    pub(super) authority_digest: [u8; 32],
    pub(super) nonce: UnifiedCaptureNonce,
}

impl UnifiedBootstrapSelfAuthority {
    /// The caller owns its transaction, locks, final request gate and rollback.
    pub(super) async fn capture_locked_candidate(
        &self,
        transaction: &mut Transaction<'_, MySql>,
        pins: &UnifiedPolicySnapshotPins<'_>,
        input: LockedCandidateInput<'_>,
    ) -> Result<(UnifiedPolicyEvidence, Option<Arc<ScopedPolicyGuard>>), UnifiedPolicyRepositoryError>
    {
        let LockedCandidateInput {
            bound,
            request,
            scopes:
                UnifiedPolicyScopes {
                    card,
                    rule_sets: rules,
                },
            authority_digest,
            nonce,
        } = input;
        match &self.candidate_content_mirror {
            None => Ok((
                capture_pinned_policy_evidence_in_transaction(
                    transaction,
                    pins,
                    bound,
                    request,
                    card,
                    rules,
                    authority_digest,
                )
                .await?,
                None,
            )),
            Some(mirror) => {
                let remaining = request
                    .timeout()
                    .checked_sub(nonce.elapsed())
                    .filter(|v| !v.is_zero())
                    .ok_or(UnifiedPolicyRepositoryError)?;
                let deadline = Instant::now()
                    .checked_add(remaining)
                    .ok_or(UnifiedPolicyRepositoryError)?;
                let (evidence, observation) =
                    capture_pinned_policy_evidence_with_scoped_mirror_in_transaction(
                        transaction,
                        pins,
                        bound,
                        request,
                        UnifiedPolicyScopes {
                            card,
                            rule_sets: rules,
                        },
                        authority_digest,
                        UnifiedPolicyMirror { mirror, deadline },
                    )
                    .await?;
                let guard = ScopedPolicyGuard::new(Arc::clone(mirror), observation)
                    .map_err(|_| UnifiedPolicyRepositoryError)?;
                Ok((evidence, Some(Arc::new(guard))))
            }
        }
    }

    /// A non-mutating intermediate recheck; final commit remains owned by the
    /// transaction and request fences, which must remain held independently.
    pub(super) fn recheck_locked_candidate(
        &self,
        observation: &Option<Arc<ScopedPolicyGuard>>,
    ) -> Result<(), UnifiedPolicyRepositoryError> {
        match (&self.candidate_content_mirror, observation) {
            (None, None) => Ok(()),
            (Some(_), Some(observation)) if observation.is_current() => Ok(()),
            _ => Err(UnifiedPolicyRepositoryError),
        }
    }

    pub(super) fn attach_locked_candidate(
        &self,
        evidence: UnifiedPolicyEvidence,
        observation: &Option<Arc<ScopedPolicyGuard>>,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        match (&self.snapshot_guard_domain, observation) {
            (None, None) => Ok(evidence),
            (Some(domain), Some(guard)) if guard.is_current() => {
                Ok(evidence.with_local_snapshot_guard(domain, guard.clone()))
            }
            _ => Err(UnifiedPolicyRepositoryError),
        }
    }
}
