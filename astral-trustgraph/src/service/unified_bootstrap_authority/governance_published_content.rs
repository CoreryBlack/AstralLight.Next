//! Apply and compare a published batch's local candidate content under its fence.
//!
//! This does not issue APPLIED, release a scope, or prove deployment-wide
//! writer coverage. The mirror is a deny-only candidate, not policy authority.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_db::unified_content_mirror::{
    capture_content_snapshot_with_signed_dynamic_publications, compare_publication_checked_content,
    compare_session_plan_content, ContentMatchObservation, ContentMirror, ContentMirrorLimits,
    ContentPublicationBudget,
};
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::{
    AuthorizationId, FenceMembership, FencePlan, GovernanceBatch, SessionFenceMaterial,
};
use policy_engine::unified_request_fence::{
    LocalDrainEvidence, LocalRequestFence, LocalSessionDrainEvidence, LocalSessionFencePlan,
};

use super::UnifiedBootstrapSelfAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FenceContentApplyError {
    #[error("the local content owner, plan or timeout conflicts")]
    Conflict,
    #[error("published content is unavailable or changed; keep the fence")]
    Unknown,
}

/// Limits for one local content capture and publication comparison.
#[derive(Clone, Copy)]
pub struct FenceContentBounds {
    pub(crate) limits: ContentMirrorLimits,
    pub(crate) publication: ContentPublicationBudget,
}
impl FenceContentBounds {
    pub fn new(limits: ContentMirrorLimits, publication: ContentPublicationBudget) -> Self {
        Self {
            limits,
            publication,
        }
    }
}

/// An equality observation of represented candidate bytes, never an APPLIED
/// acknowledgement, a serving permit or a proof of writer completeness.
pub struct FenceContentAppliedCandidate {
    authority_instance: AuthorizationId,
    plan: FencePlan,
    notice_id: AuthorizationId,
    notice_digest: [u8; 32],
    local: LocalDrainEvidence,
    content: ContentMatchObservation,
    deadline: Instant,
}
impl FenceContentAppliedCandidate {
    pub fn notice_id(&self) -> AuthorizationId {
        self.notice_id
    }
    pub fn notice_digest(&self) -> &[u8; 32] {
        &self.notice_digest
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        self.plan.digest()
    }

    /// Checks local continuity only; it does not reread the writer.
    pub fn is_locally_current(&self, authority: &UnifiedBootstrapSelfAuthority) -> bool {
        authority.instance_id == self.authority_instance
            && Instant::now() < self.deadline
            && authority.local_request_fence.as_ref().is_some_and(|fence| {
                fence
                    .recheck_drain_evidence(&self.local, &self.plan)
                    .is_ok()
            })
            && authority
                .candidate_content_mirror
                .as_ref()
                .is_some_and(|mirror| self.content.is_current(mirror))
    }

    pub(crate) fn content_commitment(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
    ) -> Option<[u8; 32]> {
        if !self.is_locally_current(authority) {
            return None;
        }
        let mirror = authority.candidate_content_mirror.as_ref()?;
        let commitment = self.content.commitment(mirror)?;
        self.is_locally_current(authority).then_some(commitment)
    }
}

// After CAS, cancellation or any later failure must not leave the node serving
// based on a candidate that did not survive the independent comparison.
struct IncompleteMirrorApply {
    fence: Arc<LocalRequestFence>,
    completed: bool,
}
impl Drop for IncompleteMirrorApply {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.fence.isolate();
        }
    }
}

impl UnifiedBootstrapSelfAuthority {
    pub(crate) fn published_content_timeout(&self) -> Duration {
        self.limits.timeout
    }

    pub(crate) fn matches_publication_node(
        &self,
        fence: &Arc<LocalRequestFence>,
        database: &[u8; 32],
        membership: &FenceMembership,
        governance_key: &[u8; 32],
    ) -> bool {
        self.local_request_fence
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, fence))
            && self.database.fingerprint() == *database
            && self.signer.verifying_key().to_bytes() == *governance_key
            && self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|verifier| verifier.matches_membership(membership))
            && self.candidate_content_mirror.is_some()
    }

    /// Reconcile the exact durable PUBLISHED event, capture and CAS-install the
    /// configured candidate mirror, independently capture and compare all
    /// represented content, then recheck publication and local fence. The
    /// fence remains installed throughout and after this operation.
    pub async fn apply_fence_publication_content(
        &self,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<FenceContentAppliedCandidate, FenceContentApplyError> {
        self.apply_fence_publication_content_inner(
            plan,
            Some(batch),
            request_digest,
            context,
            bounds,
            timeout,
        )
        .await
    }

    /// Rebuild and compare the same candidate content from a signed published
    /// ledger and notice, without retaining the original governance batch.
    pub async fn apply_recovered_fence_publication_content(
        &self,
        plan: &FencePlan,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<FenceContentAppliedCandidate, FenceContentApplyError> {
        self.apply_fence_publication_content_inner(
            plan,
            None,
            request_digest,
            context,
            bounds,
            timeout,
        )
        .await
    }

    /// Compare and CAS-install the full candidate image for one exact session
    /// publication, then bind its durable session target rows. The caller must
    /// keep the node fence installed and independently reconcile APPLIED.
    pub(crate) async fn apply_session_published_content(
        &self,
        material: &SessionFenceMaterial,
        local: &LocalSessionDrainEvidence,
        notice_id: AuthorizationId,
        notice_digest: &[u8; 32],
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<ContentMatchObservation, FenceContentApplyError> {
        use FenceContentApplyError as Error;
        let FenceContentBounds {
            limits,
            publication: publication_budget,
        } = bounds;
        let started = Instant::now();
        if timeout.is_zero() || timeout > Duration::from_secs(30) || timeout > self.limits.timeout {
            return Err(Error::Conflict);
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let mirror: &Arc<ContentMirror> = self
            .candidate_content_mirror
            .as_ref()
            .ok_or(Error::Conflict)?;
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| Error::Conflict)?;
        let local_plan =
            LocalSessionFencePlan::from_material(material).map_err(|_| Error::Conflict)?;
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Conflict)?;
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|value| !value.is_zero())
                .ok_or(Error::Unknown)
        };
        let result = tokio::time::timeout(timeout, async {
            fence
                .recheck_session_drain_evidence(local, &local_plan)
                .map_err(|_| Error::Unknown)?;
            let expected = mirror.observe();
            let anchors: Vec<_> = self.anchors.values().cloned().collect();
            let snapshot = capture_content_snapshot_with_signed_dynamic_publications(
                &self.pool,
                &self.database,
                limits,
                remaining()?,
                &anchors,
                &verifier,
                publication_budget,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            fence
                .recheck_session_drain_evidence(local, &local_plan)
                .map_err(|_| Error::Unknown)?;
            if !mirror.is_current(&expected) {
                return Err(Error::Unknown);
            }
            let image = snapshot
                .into_snapshot()
                .into_image()
                .map_err(|_| Error::Unknown)?;
            let applied = mirror
                .publish(&expected, image)
                .map_err(|_| Error::Unknown)?;
            let mut guard = IncompleteMirrorApply {
                fence: Arc::clone(fence),
                completed: false,
            };
            fence
                .recheck_session_drain_evidence(local, &local_plan)
                .map_err(|_| Error::Unknown)?;
            if !mirror.is_current(&applied) {
                return Err(Error::Unknown);
            }
            let snapshot = capture_content_snapshot_with_signed_dynamic_publications(
                &self.pool,
                &self.database,
                limits,
                remaining()?,
                &anchors,
                &verifier,
                publication_budget,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let content = compare_session_plan_content(mirror, &snapshot, material, remaining()?)
                .map_err(|_| Error::Unknown)?;
            fence
                .recheck_session_drain_evidence(local, &local_plan)
                .map_err(|_| Error::Unknown)?;
            let _ = (notice_id, notice_digest);
            if !mirror.is_current(&applied)
                || !content.is_current(mirror)
                || Instant::now() >= deadline
            {
                return Err(Error::Unknown);
            }
            guard.completed = true;
            Ok(content)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_session_published_content_apply_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_session_published_content_apply_total", "outcome" => if result.is_ok() { "compared" } else { "unavailable" }).increment(1);
        result
    }

    async fn publication_identity(
        &self,
        plan: &FencePlan,
        batch: Option<&GovernanceBatch>,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<(AuthorizationId, [u8; 32]), FenceContentApplyError> {
        let identity = match batch {
            Some(batch) => {
                let receipt = self
                    .reconcile_fence_published(plan, batch, request_digest, context)
                    .await
                    .map_err(|_| FenceContentApplyError::Unknown)?;
                (receipt.message_id(), *receipt.wire_digest())
            }
            None => {
                let receipt = self
                    .recover_fence_published(plan, request_digest, context)
                    .await
                    .map_err(|_| FenceContentApplyError::Unknown)?;
                (receipt.message_id(), *receipt.wire_digest())
            }
        };
        Ok(identity)
    }

    async fn apply_fence_publication_content_inner(
        &self,
        plan: &FencePlan,
        batch: Option<&GovernanceBatch>,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<FenceContentAppliedCandidate, FenceContentApplyError> {
        use FenceContentApplyError as Error;
        let FenceContentBounds {
            limits,
            publication: publication_budget,
        } = bounds;
        if timeout.is_zero() || timeout > Duration::from_secs(30) || timeout > self.limits.timeout {
            return Err(Error::Conflict);
        }
        if let Some(batch) = batch {
            if FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Conflict)?
                != *plan
            {
                return Err(Error::Conflict);
            }
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let mirror: &Arc<ContentMirror> = self
            .candidate_content_mirror
            .as_ref()
            .ok_or(Error::Conflict)?;
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| Error::Conflict)?;
        let started = Instant::now();
        let deadline = started.checked_add(timeout).ok_or(Error::Conflict)?;
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|v| !v.is_zero())
                .ok_or(Error::Unknown)
        };
        let result = tokio::time::timeout(timeout, async {
            let local = fence.drain_active_plan(plan).map_err(|_| Error::Unknown)?;
            let first = self
                .publication_identity(plan, batch, request_digest, context)
                .await?;
            fence
                .recheck_drain_evidence(&local, plan)
                .map_err(|_| Error::Unknown)?;
            let expected = mirror.observe();
            let anchors: Vec<_> = self.anchors.values().cloned().collect();
            let snapshot = capture_content_snapshot_with_signed_dynamic_publications(
                &self.pool,
                &self.database,
                limits,
                remaining()?,
                &anchors,
                &verifier,
                publication_budget,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            fence
                .recheck_drain_evidence(&local, plan)
                .map_err(|_| Error::Unknown)?;
            if !mirror.is_current(&expected) {
                return Err(Error::Unknown);
            }
            let image = snapshot
                .into_snapshot()
                .into_image()
                .map_err(|_| Error::Unknown)?;
            let applied = mirror
                .publish(&expected, image)
                .map_err(|_| Error::Unknown)?;
            let mut guard = IncompleteMirrorApply {
                fence: Arc::clone(fence),
                completed: false,
            };
            fence
                .recheck_drain_evidence(&local, plan)
                .map_err(|_| Error::Unknown)?;
            if !mirror.is_current(&applied) {
                return Err(Error::Unknown);
            }
            let snapshot = capture_content_snapshot_with_signed_dynamic_publications(
                &self.pool,
                &self.database,
                limits,
                remaining()?,
                &anchors,
                &verifier,
                publication_budget,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let content = compare_publication_checked_content(mirror, &snapshot, remaining()?)
                .map_err(|_| Error::Unknown)?;
            let last = self
                .publication_identity(plan, batch, request_digest, context)
                .await?;
            if first != last
                || !mirror.is_current(&applied)
                || !content.is_current(mirror)
                || fence.recheck_drain_evidence(&local, plan).is_err()
                || Instant::now() >= deadline
            {
                return Err(Error::Unknown);
            }
            let candidate = FenceContentAppliedCandidate {
                authority_instance: self.instance_id,
                plan: plan.clone(),
                notice_id: last.0,
                notice_digest: last.1,
                local,
                content,
                deadline,
            };
            guard.completed = true;
            Ok(candidate)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_published_content_apply_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_published_content_apply_total", "outcome" => if result.is_ok() { "compared" } else { "unavailable" }).increment(1);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serving_fence() -> Arc<LocalRequestFence> {
        let fence = Arc::new(LocalRequestFence::new(8, 8).unwrap());
        let checkpoint = fence.recovery_checkpoint().unwrap();
        fence.record_externally_reconciled(&checkpoint).unwrap();
        fence
    }

    #[test]
    fn incomplete_mirror_apply_isolates_but_completed_apply_preserves_state() {
        let cancelled = serving_fence();
        drop(IncompleteMirrorApply {
            fence: Arc::clone(&cancelled),
            completed: false,
        });
        assert_eq!(cancelled.is_isolated(), Ok(true));

        let completed = serving_fence();
        drop(IncompleteMirrorApply {
            fence: Arc::clone(&completed),
            completed: true,
        });
        assert_eq!(completed.is_isolated(), Ok(false));
    }
}
