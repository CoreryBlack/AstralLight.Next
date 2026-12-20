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
use astral_types::unified_authorization::GovernanceBatch;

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
    participant_phase: FenceAckPhase,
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
    /// independently verified current source proof for its signed scopes.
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

    /// Recheck the same node and local fence; this does not reread the writer.
    pub fn published_content_is_locally_current(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: &PublishedNodeContent,
    ) -> bool {
        self.matches_content_owner(authority)
            && self.published_observation_is_current(&content.observed)
            && content.candidate.is_locally_current(authority)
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
                let (signed, local, participant_phase) = self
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
                Ok::<_, Error>((
                    plan,
                    request_digest,
                    signed,
                    local,
                    participant_phase,
                    actual_digest,
                ))
            }
            .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            let (plan, request_digest, fenced, local, participant_phase, notice_digest) = observed?;
            self.fence
                .recheck_drain_evidence(&local, &plan)
                .map_err(|_| Error::Unknown)?;
            Ok(PublishedNodeObservation {
                owner: Arc::clone(&self.owner),
                plan,
                request_digest,
                fenced,
                local,
                participant_phase,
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

struct UnsettledGovernancePublicationGuard<'a> {
    fence: &'a LocalRequestFence,
    acknowledged: bool,
}

impl Drop for UnsettledGovernancePublicationGuard<'_> {
    fn drop(&mut self) {
        if !self.acknowledged {
            let _ = self.fence.isolate();
        }
    }
}

fn governance_applied_evidence(
    fenced: &SignedFenceAck,
    notice_digest: &[u8; 32],
    content_commitment: &[u8; 32],
    plan_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance-published-applied-evidence/1\0");
    hash.update(fenced.material.evidence_digest);
    hash.update(notice_digest);
    hash.update(content_commitment);
    hash.update(plan_digest);
    hash.finalize().into()
}

impl GovernanceFenceNode {
    /// Consume one exact PUBLISHED governance delivery: recover and compare
    /// content, persist/reconcile APPLIED, release this node's scope, then ACK.
    pub async fn consume_published_delivery(
        self: &Arc<Self>,
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        delivery: GovernanceFenceBrokerDelivery,
        bounds: crate::service::unified_bootstrap_authority::FenceContentBounds,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use astral_db::unified_governance_fence::{
            reconcile_applied_ack, stage_applied_ack_in_transaction, AppliedAckError,
            GovernanceFenceVerifiers, SignedFenceAckPair,
        };
        use astral_types::unified_authorization::{FenceAckPhase, SignedFenceAck};
        use sqlx::Connection;

        let started = Instant::now();
        let mut stage = "observe_notice";
        let mut guard = UnsettledGovernancePublicationGuard {
            fence: &self.fence,
            acknowledged: false,
        };
        validate_timeout(timeout)?;
        authority
            .check_rollback_witness()
            .await
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        let result = tokio::time::timeout(timeout, async {
            let observed = self
                .observe_published_message(delivery.bytes(), delivery.message_id(), timeout)
                .await
                .inspect_err(|error| {
                    tracing::error!(?error, "governance publication observation failed")
                })?;
            stage = "apply_content";
            let content = self
                .apply_recovered_published_content(&authority, observed, bounds, timeout)
                .await
                .inspect_err(|error| {
                    tracing::error!(?error, "governance publication content failed")
                })?;
            stage = "sign_applied";
            let commitment = content
                .candidate
                .content_commitment(&authority)
                .ok_or(GovernanceFenceNodeError::Unknown)?;
            let evidence = governance_applied_evidence(
                content.fenced(),
                content.observed.notice_digest(),
                &commitment,
                content.observed.plan().digest(),
            );
            let mut applied_material = content.fenced().material.clone();
            applied_material.phase = FenceAckPhase::Applied;
            applied_material.evidence_digest = evidence;
            let message = applied_material
                .signature_message(content.observed.plan())
                .map_err(|_| GovernanceFenceNodeError::Invalid)?;
            let applied = SignedFenceAck {
                material: applied_material,
                signature: self.signer.sign(&message).to_bytes(),
            };
            self.verifier
                .verify(content.observed.plan(), &applied)
                .map_err(|_| GovernanceFenceNodeError::Unknown)?;
            let pair = SignedFenceAckPair::new(content.fenced(), &applied);
            let checks = GovernanceFenceVerifiers::new(&self.verifier, &self.governance);
            let map_store_error = |error: astral_db::unified_governance_fence::AppliedAckError| {
                tracing::error!(?error, "governance APPLIED persistence failed");
                match error {
                    astral_db::unified_governance_fence::AppliedAckError::Conflict => {
                        GovernanceFenceNodeError::Invalid
                    }
                    _ => GovernanceFenceNodeError::Unknown,
                }
            };
            // The exact notice transaction already observed the participant
            // under the membership lock. This selects an action only. Staging
            // independently checks the signed FENCED predecessor and row CAS.
            if content.observed.participant_phase == FenceAckPhase::Fenced {
                stage = "acquire_applied";
                let mut connection = self
                    .pool
                    .acquire()
                    .await
                    .map_err(|_| GovernanceFenceNodeError::Unknown)?;
                connection.close_on_drop();
                let mut tx = connection
                    .begin()
                    .await
                    .map_err(|_| GovernanceFenceNodeError::Unknown)?;
                stage = "stage_applied";
                let staged = stage_applied_ack_in_transaction(
                    &mut tx,
                    &self.database,
                    content.observed.plan(),
                    content.observed.request_digest(),
                    pair,
                    checks,
                    timeout,
                )
                .await;
                if let Err(error) = staged {
                    tx.rollback()
                        .await
                        .map_err(|_| GovernanceFenceNodeError::Unknown)?;
                    return Err(map_store_error(error));
                }
                stage = "check_staged_drain";
                if !self.published_content_is_locally_current(&authority, &content) {
                    tx.rollback()
                        .await
                        .map_err(|_| GovernanceFenceNodeError::Unknown)?;
                    return Err(GovernanceFenceNodeError::Unknown);
                }
                stage = "commit_applied";
                let committed = tx.commit().await;
                drop(connection);
                if committed.is_err() {
                    metrics::counter!(
                        "astral_unified_governance_applied_commit_ambiguous_total"
                    )
                    .increment(1);
                }
            }
            // After any COMMIT outcome or an observed APPLIED, only reconcile
            // the exact signed pair on a separate connection. A missing row
            // never authorizes a replay or a local release.
            stage = "reconcile_committed";
            let mut retries = 2;
            let receipt = loop {
                match reconcile_applied_ack(
                    &self.pool,
                    &self.database,
                    content.observed.plan(),
                    content.observed.request_digest(),
                    pair,
                    checks,
                    timeout,
                )
                .await
                {
                    Ok(receipt) => break receipt,
                    Err(AppliedAckError::Unknown)
                        if retries > 0
                            && self.published_content_is_locally_current(
                                &authority, &content,
                            ) =>
                    {
                        retries -= 1;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(error) => return Err(map_store_error(error)),
                }
            };
            // The enclosing timeout isolates this node on missing or invalid proofs.
            // Never sleep while retaining a transaction or connection.
            stage = "wait_peer";
            let mut pause = Duration::from_millis(10);
            while !authority
                .peers_covered(content.observed.plan(), content.observed.request_digest())
                .await
            {
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_millis(100));
            }
            authority
                .check_rollback_witness()
                .await
                .map_err(|_| GovernanceFenceNodeError::Unknown)?;
            // The peer wait can outlive the original drain observation even
            // while this node continuously renews its service lease. Obtain
            // new evidence once under the original delivery deadline. Never
            // extend the old observation or re-stage a durable APPLIED.
            stage = "reobserve_after_peer";
            if !self.published_content_is_locally_current(&authority, &content) {
                let observed = self
                    .observe_published_message(delivery.bytes(), delivery.message_id(), timeout)
                    .await?;
                if observed.participant_phase != FenceAckPhase::Applied
                    || observed.plan() != content.observed.plan()
                    || observed.request_digest() != content.observed.request_digest()
                    || observed.notice_digest() != content.observed.notice_digest()
                    || observed.fenced != content.observed.fenced
                {
                    return Err(GovernanceFenceNodeError::Unknown);
                }
                stage = "recheck_installed_scopes";
                content.candidate
                    .recheck_installed_scopes(&authority, &observed.local, &commitment)
                    .await
                    .map_err(|_| GovernanceFenceNodeError::Unknown)?;
                stage = "confirm_peers";
                if !authority.peers_covered(observed.plan(), observed.request_digest()).await {
                    return Err(GovernanceFenceNodeError::Unknown);
                }
                authority
                    .check_rollback_witness()
                    .await
                    .map_err(|_| GovernanceFenceNodeError::Unknown)?;
                metrics::counter!("astral_unified_governance_drain_reobserved_total").increment(1);
                tracing::info!(batch_id=%observed.plan().batch_id(), "reverified publication after peer wait");
            }

            // Capture only after the last remote await. Requiring the signed
            // FENCED digest prevents crossing attempts, restarts or plans.
            stage = "release_drain";
            let observed = &content.observed;
            let drain = self.fence.drain_active_plan(observed.plan())
                .map_err(|_| GovernanceFenceNodeError::Unknown)?;
            if receipt.batch_id() != observed.plan().batch_id()
                || receipt.node_id() != self.node
                || receipt.incarnation_id() != self.incarnation
                || receipt.node_generation() != self.runtime_generation()
                || receipt.evidence_digest() != &evidence
                || !Arc::ptr_eq(&self.owner, &observed.owner)
                || !self.matches_content_owner(&authority)
                || observed.local.digest() != drain.digest()
                || observed.fenced.material.evidence_digest != *drain.digest()
                || !content.candidate.is_current_with_drain(&authority, &drain)
            {
                return Err(GovernanceFenceNodeError::Unknown);
            }
            stage = "release_fence";
            self.fence
                .finish_drained_plan_after_external_reconciliation(observed.plan(), &drain)
                .map_err(|_| GovernanceFenceNodeError::Unknown)?;
            Ok(())
        })
        .await
        .unwrap_or(Err(GovernanceFenceNodeError::Unknown));
        if let Err(error) = result {
            tracing::error!(
                stage,
                ?error,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "governance publication delivery failed"
            );
            metrics::counter!("astral_unified_governance_publication_failed_total","stage"=>stage)
                .increment(1);
            return Err(error);
        }
        authority
            .check_rollback_witness()
            .await
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        tokio::time::timeout(timeout, delivery.ack())
            .await
            .map_err(|_| GovernanceFenceNodeError::Unknown)?
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        guard.acknowledged = true;
        Ok(())
    }
}
