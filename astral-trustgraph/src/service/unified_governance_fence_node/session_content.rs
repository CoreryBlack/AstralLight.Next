//! Compare and persist a session publication's content acknowledgement.
//!
//! APPLIED records this node's exact current comparison. It is not cluster
//! completion and cannot release any other node; local release follows only
//! this node's independently reconciled receipt.
use ed25519_dalek::Signer;
use std::{sync::Arc, time::Duration};

use astral_db::{
    unified_content_mirror::SessionPlanContentObservation,
    unified_governance_fence::SessionFenceVerifier,
    unified_session_barrier::{
        reconcile_session_applied_ack, stage_session_applied_ack, SessionAppliedAckError,
        SessionAppliedAckProof, SessionAppliedAckReceipt,
    },
};
use astral_mq::unified_governance_fence::GovernanceFenceBrokerDelivery;
use astral_types::unified_authorization::{
    SessionFenceAckMaterial, SessionFenceAckPhase, SignedSessionFenceAck,
};
use sha2::{Digest, Sha256};

use crate::service::unified_bootstrap_authority::{
    FenceContentApplyError, FenceContentBounds, UnifiedBootstrapSelfAuthority,
};

use super::{
    validate_timeout, GovernanceFenceNode, GovernanceFenceNodeError,
    SessionPublishedNodeObservation,
};

pub struct SessionPublishedNodeContent {
    observed: SessionPublishedNodeObservation,
    content: SessionPlanContentObservation,
}

impl SessionPublishedNodeContent {
    pub fn observed(&self) -> &SessionPublishedNodeObservation {
        &self.observed
    }
    pub fn is_locally_current(&self) -> bool {
        self.content.is_current(&self.observed.plan().material)
    }
    pub(crate) fn content_commitment(&self) -> Option<[u8; 32]> {
        self.content.commitment(&self.observed.plan().material)
    }
}

fn applied_evidence(
    fenced: &SignedSessionFenceAck,
    notice_digest: &[u8; 32],
    content_commitment: &[u8; 32],
    plan_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-session-published-applied-evidence/1\0");
    hash.update(fenced.material.evidence_digest);
    hash.update(notice_digest);
    hash.update(content_commitment);
    hash.update(plan_digest);
    hash.finalize().into()
}

impl GovernanceFenceNode {
    pub async fn apply_session_published_content(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        observed: SessionPublishedNodeObservation,
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<SessionPublishedNodeContent, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        if !self.matches_content_owner(authority)
            || !self.session_published_observation_is_current(&observed)
        {
            return Err(Error::Invalid);
        }
        let content = authority
            .apply_session_published_content(
                &observed.plan().material,
                observed.drain(),
                observed.notice_id(),
                observed.notice_digest(),
                bounds,
                timeout,
            )
            .await
            .map_err(|error| match error {
                FenceContentApplyError::Conflict => Error::Invalid,
                FenceContentApplyError::Unknown => Error::Unknown,
            })?;
        if !self.session_published_observation_is_current(&observed)
            || !content.is_current(&observed.plan().material)
        {
            return Err(Error::Unknown);
        }
        Ok(SessionPublishedNodeContent { observed, content })
    }

    pub async fn persist_session_published_content(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        verifier: &SessionFenceVerifier,
        content: &SessionPublishedNodeContent,
        timeout: Duration,
    ) -> Result<SessionAppliedAckReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        let observed = content.observed();
        if !self.matches_content_owner(authority)
            || !self.session_published_observation_is_current(observed)
            || !content.is_locally_current()
        {
            return Err(Error::Invalid);
        }
        let commitment = content.content_commitment().ok_or(Error::Unknown)?;
        let plan_digest = observed
            .plan()
            .material
            .digest()
            .map_err(|_| Error::Unknown)?;
        let evidence = applied_evidence(
            observed.fenced(),
            observed.notice_digest(),
            &commitment,
            &plan_digest,
        );
        let material = SessionFenceAckMaterial {
            cluster_id: self.membership.cluster_id(),
            membership_generation: self.membership.generation(),
            membership_digest: *self.membership.digest(),
            cluster_revision: observed.cluster_revision(),
            node_id: self.node,
            incarnation_id: self.incarnation,
            node_generation: self.runtime_generation(),
            operation_id: observed.plan().material.operation_id(),
            plan_digest,
            phase: SessionFenceAckPhase::Applied,
            evidence_digest: evidence,
        };
        let message = material
            .signature_message(
                &observed.plan().material,
                self.membership.cluster_id(),
                self.membership.generation(),
                self.membership.digest(),
                observed.cluster_revision(),
                self.node,
            )
            .map_err(|_| Error::Unknown)?;
        let applied = SignedSessionFenceAck {
            material,
            signature: self.signer.sign(&message).to_bytes(),
        };
        verifier
            .verify_ack(
                observed.plan(),
                &applied,
                &astral_db::unified_governance_fence::ExpectedSessionFenceAck {
                    cluster_revision: observed.cluster_revision(),
                    node_id: self.node,
                    incarnation_id: self.incarnation,
                    node_generation: self.runtime_generation(),
                    phase: SessionFenceAckPhase::Applied,
                },
            )
            .map_err(|_| Error::Unknown)?;
        let proof = SessionAppliedAckProof {
            membership: &self.membership,
            plan: observed.plan(),
            request_digest: observed.request_digest(),
            notice_id: observed.notice_id(),
            notice_digest: observed.notice_digest(),
            fenced: observed.fenced(),
            applied: &applied,
        };
        let receipt = match reconcile_session_applied_ack(
            &self.pool,
            &self.database,
            verifier,
            proof,
            timeout,
        )
        .await
        {
            Ok(receipt) => receipt,
            Err(SessionAppliedAckError::Unknown) => {
                stage_session_applied_ack(&self.pool, &self.database, verifier, proof, timeout)
                    .await
                    .map_err(session_ack_error)?;
                reconcile_session_applied_ack(&self.pool, &self.database, verifier, proof, timeout)
                    .await
                    .map_err(session_ack_error)?
            }
            Err(error) => return Err(session_ack_error(error)),
        };
        if receipt.operation_id() != observed.plan().material.operation_id()
            || receipt.node_id() != self.node
            || receipt.incarnation_id() != self.incarnation
            || receipt.node_generation() != self.runtime_generation()
            || receipt.applied_revision() != observed.cluster_revision()
            || receipt.evidence_digest() != &evidence
            || !self.session_published_observation_is_current(observed)
            || !content.is_locally_current()
        {
            return Err(Error::Unknown);
        }
        Ok(receipt)
    }

    /// Close this node's exact local scope after durable APPLIED was reread.
    /// A missing receipt, stale content or local discontinuity keeps it closed.
    pub fn release_session_published_content(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: SessionPublishedNodeContent,
        receipt: &SessionAppliedAckReceipt,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        let observed = content.observed();
        if !self.matches_content_owner(authority)
            || receipt.operation_id() != observed.plan().material.operation_id()
            || receipt.node_id() != self.node
            || !content.is_locally_current()
            || !self.session_published_observation_is_current(observed)
        {
            return Err(Error::Unknown);
        }
        self.fence
            .finish_after_external_reconciliation(
                observed.plan().material.operation_id(),
                *observed.local().digest(),
            )
            .map_err(|_| Error::Unknown)
    }
}

struct UnsettledSessionPublicationGuard<'a> {
    fence: &'a policy_engine::unified_request_fence::LocalRequestFence,
    acknowledged: bool,
}

impl Drop for UnsettledSessionPublicationGuard<'_> {
    fn drop(&mut self) {
        if !self.acknowledged {
            let _ = self.fence.isolate();
        }
    }
}

impl GovernanceFenceNode {
    /// Consume one exact PUBLISHED session delivery: compare source content,
    /// persist and reconcile APPLIED, release this node's scope, then ACK.
    pub async fn consume_session_published_delivery(
        self: &Arc<Self>,
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        verifier: &SessionFenceVerifier,
        delivery: GovernanceFenceBrokerDelivery,
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<(), GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        let mut guard = UnsettledSessionPublicationGuard {
            fence: &self.fence,
            acknowledged: false,
        };
        validate_timeout(timeout)?;
        authority
            .check_rollback_witness()
            .await
            .map_err(|_| Error::Unknown)?;
        let result = tokio::time::timeout(timeout, async {
            let observed = self
                .observe_session_published_message(
                    verifier,
                    delivery.bytes(),
                    delivery.message_id(),
                    timeout,
                )
                .await?;
            let content = self
                .apply_session_published_content(&authority, observed, bounds, timeout)
                .await?;
            let receipt = self
                .persist_session_published_content(&authority, verifier, &content, timeout)
                .await?;
            authority
                .check_rollback_witness()
                .await
                .map_err(|_| Error::Unknown)?;
            self.release_session_published_content(&authority, content, &receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        result?;
        authority
            .check_rollback_witness()
            .await
            .map_err(|_| Error::Unknown)?;
        tokio::time::timeout(timeout, delivery.ack())
            .await
            .map_err(|_| Error::Unknown)?
            .map_err(|_| Error::Unknown)?;
        guard.acknowledged = true;
        Ok(())
    }
}

fn session_ack_error(error: SessionAppliedAckError) -> GovernanceFenceNodeError {
    match error {
        SessionAppliedAckError::Conflict => GovernanceFenceNodeError::Invalid,
        SessionAppliedAckError::Unknown => GovernanceFenceNodeError::Unknown,
    }
}
