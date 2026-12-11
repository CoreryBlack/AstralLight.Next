//! Observe one exact PUBLISHED notification against the writer and local fence.
//!
//! This is an intermediate read-only observation, not proof that a node has
//! applied source changes, compared all content, or can release a fence.

use super::*;
use crate::service::unified_bootstrap_authority::{
    FenceContentAppliedCandidate, RecoveredFencePublishedReceipt, UnifiedBootstrapSelfAuthority,
};
use astral_db::unified_governance_fence::recover_published_plan_under_membership;
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::{
    CandidateContentMaterial, GovernanceBatch, SignedCandidateContent,
};

/// The exact node notification joined to the same owner's compared candidate
/// content. This is not an APPLIED acknowledgement or a release capability.
pub struct PublishedNodeContent {
    observed: PublishedNodeObservation,
    candidate: FenceContentAppliedCandidate,
}
impl PublishedNodeContent {
    pub fn notice_id(&self) -> AuthorizationId {
        self.observed.notice_id
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        self.observed.plan.digest()
    }
    pub(super) fn plan(&self) -> &FencePlan {
        &self.observed.plan
    }
    pub(super) fn fenced(&self) -> &SignedFenceAck {
        &self.observed.fenced
    }
}

pub struct PublishedNodeObservation {
    owner: Arc<()>,
    plan: FencePlan,
    request_digest: [u8; 32],
    fenced: SignedFenceAck,
    local: LocalDrainEvidence,
    notice_id: AuthorizationId,
    notice_digest: [u8; 32],
    context: SessionFenceContext,
}
impl PublishedNodeObservation {
    pub fn plan(&self) -> &FencePlan {
        &self.plan
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub fn notice_id(&self) -> AuthorizationId {
        self.notice_id
    }
    pub fn notice_digest(&self) -> &[u8; 32] {
        &self.notice_digest
    }
    pub fn context(&self) -> &SessionFenceContext {
        &self.context
    }
}

impl GovernanceFenceNode {
    pub(super) fn matches_content_owner(&self, authority: &UnifiedBootstrapSelfAuthority) -> bool {
        authority.matches_publication_node(
            &self.fence,
            &self.database.fingerprint(),
            &self.membership,
            &self.governance.pinned_key(),
        )
    }

    /// Bind the exact received node notice to the signed recovered ledger and
    /// verified publication events. No original HTTP request is needed and no
    /// node acknowledgement or release is performed.
    pub async fn recover_observed_publication(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        observed: &PublishedNodeObservation,
    ) -> Result<RecoveredFencePublishedReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if !self.matches_content_owner(authority)
            || !self.published_observation_is_current(observed)
        {
            return Err(Error::Invalid);
        }
        let receipt = authority
            .recover_fence_published(&observed.plan, &observed.request_digest, &observed.context)
            .await
            .map_err(|_| Error::Unknown)?;
        if !receipt.matches(authority, &observed.plan, &observed.request_digest)
            || receipt.message_id() != observed.notice_id
            || receipt.wire_digest() != &observed.notice_digest
            || !self.published_observation_is_current(observed)
        {
            return Err(Error::Unknown);
        }
        Ok(receipt)
    }

    /// Join the node's exact, locally drained PUBLISHED observation with an
    /// independently reconciled writer publication and compared local mirror.
    /// A failure never acknowledges the broker or closes the local fence.
    pub async fn apply_observed_published_content(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        observed: PublishedNodeObservation,
        batch: &GovernanceBatch,
        context: &SessionFenceContext,
        bounds: crate::service::unified_bootstrap_authority::FenceContentBounds,
        timeout: Duration,
    ) -> Result<PublishedNodeContent, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        if !self.matches_content_owner(authority)
            || !self.published_observation_is_current(&observed)
            || FencePlan::prepare(batch, self.membership.clone()).map_err(|_| Error::Invalid)?
                != observed.plan
        {
            return Err(Error::Invalid);
        }
        let candidate = authority
            .apply_fence_publication_content(
                &observed.plan,
                batch,
                &observed.request_digest,
                context,
                bounds,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
        self.bind_published_content(authority, observed, candidate)
    }

    /// Apply the received publication using only its authenticated durable
    /// plan, ledger and notice. This remains a deny-only content candidate and
    /// does not acknowledge the broker or release the node fence.
    pub async fn apply_recovered_published_content(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        observed: PublishedNodeObservation,
        bounds: crate::service::unified_bootstrap_authority::FenceContentBounds,
        timeout: Duration,
    ) -> Result<PublishedNodeContent, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        if !self.matches_content_owner(authority)
            || !self.published_observation_is_current(&observed)
        {
            return Err(Error::Invalid);
        }
        let candidate = authority
            .apply_recovered_fence_publication_content(
                &observed.plan,
                &observed.request_digest,
                &observed.context,
                bounds,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
        self.bind_published_content(authority, observed, candidate)
    }

    fn bind_published_content(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        observed: PublishedNodeObservation,
        candidate: FenceContentAppliedCandidate,
    ) -> Result<PublishedNodeContent, GovernanceFenceNodeError> {
        if candidate.notice_id() != observed.notice_id
            || candidate.notice_digest() != &observed.notice_digest
            || candidate.plan_digest() != observed.plan.digest()
            || !self.published_observation_is_current(&observed)
            || !candidate.is_locally_current(authority)
        {
            let _ = self.fence.isolate();
            return Err(GovernanceFenceNodeError::Unknown);
        }
        Ok(PublishedNodeContent {
            observed,
            candidate,
        })
    }

    /// Recheck the same node, fence and mirror locally; this does not reread DB.
    pub fn published_content_is_locally_current(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: &PublishedNodeContent,
    ) -> bool {
        self.matches_content_owner(authority)
            && self.published_observation_is_current(&content.observed)
            && content.candidate.is_locally_current(authority)
    }

    /// Sign the exact current candidate comparison for a future durable owner.
    /// This is deliberately not APPLIED and never releases or acknowledges.
    pub fn attest_candidate_content(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: &PublishedNodeContent,
    ) -> Result<SignedCandidateContent, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        if !self.published_content_is_locally_current(authority, content) {
            return Err(Error::Unknown);
        }
        let commitment = content
            .candidate
            .content_commitment(authority)
            .ok_or(Error::Unknown)?;
        let material = CandidateContentMaterial {
            fenced: content.observed.fenced.material.clone(),
            request_digest: content.observed.request_digest,
            notice_id: content.observed.notice_id,
            notice_digest: content.observed.notice_digest,
            content_commitment: commitment,
        };
        let message = material
            .signature_message(&content.observed.plan)
            .map_err(|_| Error::Unknown)?;
        let signed = SignedCandidateContent {
            material,
            signature: self.signer.sign(&message).to_bytes(),
        };
        self.verifier
            .verify_candidate_content(&content.observed.plan, &signed)
            .map_err(|_| Error::Unknown)?;
        if !self.published_content_is_locally_current(authority, content)
            || content.candidate.content_commitment(authority) != Some(commitment)
        {
            return Err(Error::Unknown);
        }
        Ok(signed)
    }

    /// Re-read the original signed plan, exact outbox bytes and this node's
    /// FENCED acknowledgement while the pinned membership is locked. A restart
    /// or isolation invalidates the local drain observation. The returned value
    /// does not acknowledge the message or prove the committed source/publication.
    pub async fn observe_published_message(
        &self,
        bytes: &[u8],
        broker_message_id: Option<&str>,
        timeout: Duration,
    ) -> Result<PublishedNodeObservation, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            let notice = UnifiedGovernanceFenceNotice::decode(bytes).map_err(|_| Error::Invalid)?;
            let payload = notice.payload();
            let context = notice.context().map_err(|_| Error::Invalid)?;
            let message_id = notice.message_id().to_string();
            if broker_message_id != Some(message_id.as_str())
                || payload.phase != GovernanceFenceNoticePhase::Published
                || payload.transition_generation != 3
                || payload.cluster_id != self.membership.cluster_id()
                || payload.database_fingerprint != *self.membership.database_fingerprint()
                || payload.membership_generation != self.membership.generation().get()
                || payload.membership_digest != *self.membership.digest()
            {
                return Err(Error::Invalid);
            }
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let observed = async {
                let mut membership = lock_fence_membership_in_transaction(
                    &mut tx,
                    &self.database,
                    &self.membership,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let member = membership
                    .nodes()
                    .iter()
                    .find(|member| member.node_id() == self.node)
                    .ok_or(Error::Unknown)?;
                if member.state() != FenceNodeState::Ready
                    || member.incarnation_id() != Some(self.incarnation)
                    || member.generation() != self.runtime_generation().get()
                {
                    return Err(Error::Unknown);
                }
                let recovered = recover_published_plan_under_membership(
                    &mut membership,
                    payload.batch_id,
                    &self.verifier,
                    &self.governance,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let plan = recovered.plan().clone();
                let request_digest = *recovered.request_digest();
                if plan.batch_digest() != &payload.batch_digest
                    || plan.digest() != &payload.plan_digest
                {
                    return Err(Error::Invalid);
                }
                let (signed, local) = self
                    .verify_fenced_notice_in_transaction(
                        membership.transaction(),
                        &plan,
                        &notice,
                        bytes,
                        3,
                        "PUBLISHED",
                    )
                    .await?;
                let actual_digest: [u8; 32] = Sha256::digest(bytes).into();
                Ok::<_, Error>((plan, request_digest, signed, local, actual_digest))
            }
            .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            let (plan, request_digest, fenced, local, notice_digest) = observed?;
            self.fence
                .recheck_drain_evidence(&local, &plan)
                .map_err(|_| Error::Unknown)?;
            Ok(PublishedNodeObservation {
                owner: Arc::clone(&self.owner),
                plan,
                request_digest,
                fenced,
                local,
                notice_id: notice.message_id(),
                notice_digest,
                context,
            })
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        report("published_observe", started, result.is_ok());
        result
    }

    /// Only checks that the same local owner and fence are still current.
    /// The database publication may have advanced independently.
    pub fn published_observation_is_current(&self, observed: &PublishedNodeObservation) -> bool {
        Arc::ptr_eq(&self.owner, &observed.owner)
            && self
                .fence
                .recheck_drain_evidence(&observed.local, &observed.plan)
                .is_ok()
            && observed.fenced.material.evidence_digest == *observed.local.digest()
    }
}
