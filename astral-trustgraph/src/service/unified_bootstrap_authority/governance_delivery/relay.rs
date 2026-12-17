//! Relay existing notices only. The scan is a hint. Claim, send and expiry
//! independently revalidate the pinned writer, plan, ledger and exact bytes.
use super::*;
use astral_db::unified_governance_fence::{
    lock_fence_membership_in_transaction, recover_preparing_plan_under_membership,
    recover_published_plan_under_membership,
};
use astral_mq::unified_governance_fence::{
    LapinGovernanceFencePublisher, UnifiedGovernanceFenceNotice,
};
use astral_types::unified_authorization::FenceMembership;
use sqlx::Row;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct GovernanceDelivery {
    pub(crate) committed: Arc<tokio::sync::Notify>,
    pub(crate) membership: FenceMembership,
    pub(crate) region: String,
    pub(crate) owner: AuthorizationId,
    pub(crate) publisher: Arc<LapinGovernanceFencePublisher>,
    /// Present in the distributed runtime: gates PUBLISHED relaying on the
    /// witnessed operation's completion. Absent keeps the original behavior.
    pub(crate) rollback: Option<Arc<astral_db::unified_rollback_request_guard::GovernanceRollback>>,
}

impl GovernanceDelivery {
    pub(crate) fn lease(&self) -> FenceDeliveryLease {
        FenceDeliveryLease::new(
            self.owner,
            AuthorizationId::from_bytes(*uuid::Uuid::new_v4().as_bytes()),
            Duration::from_secs(30),
        )
    }

    pub(crate) async fn run(&self, authority: &UnifiedBootstrapSelfAuthority) {
        loop {
            if !matches!(
                tokio::time::timeout(MAX_TIMEOUT, self.tick(authority)).await,
                Ok(Ok(()))
            ) {
                metrics::counter!("astral_governance_relay_unavailable_total").increment(1);
            }
            // The hint only wakes the durable scan. A missed or coalesced
            // signal cannot replace lease acquisition or witness validation.
            tokio::select! {
                _ = self.committed.notified() => {},
                _ = tokio::time::sleep(Duration::from_millis(250)) => {},
            }
        }
    }

    async fn tick(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
    ) -> Result<(), FenceDeliveryError> {
        let rows=sqlx::query("SELECT o.wire_bytes,o.lease_generation,o.lease_owner,o.lease_token, o.delivery_state='PENDING' AS pending
            FROM unified_auth_gf_outbox o JOIN unified_auth_gf_barrier b ON b.batch_id=o.batch_id
            WHERE b.cluster_id=? AND ((o.notice_kind='PUBLISHED' AND b.barrier_state='PUBLISHED')
            OR (o.notice_kind='PREPARE' AND b.barrier_state='PREPARING' AND o.available_at+2<=UNIX_TIMESTAMP()))
            AND ((o.delivery_state='PENDING' AND o.available_at<=UNIX_TIMESTAMP())
              OR (o.delivery_state IN ('LEASED','SENDING') AND o.lease_until<=UNIX_TIMESTAMP()))
            ORDER BY o.available_at,o.message_id LIMIT 16")
            .bind(self.membership.cluster_id().as_bytes().as_slice()).fetch_all(&authority.pool).await.map_err(|_|FenceDeliveryError::Unknown)?;
        for row in rows {
            if self.deliver(authority, row).await.is_err() {
                metrics::counter!("astral_governance_relay_unresolved_total").increment(1);
            }
        }
        Ok(())
    }

    async fn deliver(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        row: sqlx::mysql::MySqlRow,
    ) -> Result<(), FenceDeliveryError> {
        use FenceDeliveryError as Error;
        let bytes: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
        let notice = UnifiedGovernanceFenceNotice::decode(&bytes).map_err(|_| Error::Invalid)?;
        let phase = notice.payload().phase;
        let batch = notice.payload().batch_id;
        let pending = row
            .try_get::<i64, _>("pending")
            .map_err(|_| Error::Unknown)?
            == 1;
        let generation: u64 = row
            .try_get("lease_generation")
            .map_err(|_| Error::Unknown)?;
        // A PUBLISHED notice leaves the writer only after its witnessed
        // rollback reservation was finalized; never relay an unresolved one.
        if phase == GovernanceFenceNoticePhase::Published {
            if let Some(rollback) = self.rollback.as_ref() {
                if rollback.require_relayable(batch).await.is_err() {
                    metrics::counter!("astral_governance_relay_witness_pending_total").increment(1);
                    return Ok(());
                }
            }
        }
        let (plan, request_digest) = self.recover(authority, batch, phase).await?;
        let id = |name: &str| -> Result<AuthorizationId, Error> {
            Ok(AuthorizationId::from_bytes(
                row.try_get::<Vec<u8>, _>(name)
                    .map_err(|_| Error::Unknown)?
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            ))
        };
        let lease = if pending {
            self.lease()
        } else {
            FenceDeliveryLease::new(
                id("lease_owner")?,
                id("lease_token")?,
                Duration::from_secs(30),
            )
        };
        let expected_generation = if pending {
            generation
        } else {
            generation.checked_sub(1).ok_or(Error::Invalid)?
        };
        if expected_generation >= MAX_ATTEMPTS
            || lease.owner == lease.token
            || [lease.owner, lease.token]
                .iter()
                .any(|id| id.as_bytes() == &[0; 16])
        {
            return Err(Error::Invalid);
        }
        use sha2::{Digest, Sha256};
        let attempt = FenceDeliveryAttempt {
            plan,
            request_digest,
            context: notice.context().map_err(|_| Error::Invalid)?,
            phase,
            message_id: notice.message_id(),
            wire_digest: Sha256::digest(&bytes).into(),
            authority_instance: authority.instance_id,
            expected_generation,
            owner: lease.owner,
            token: lease.token,
            ttl_seconds: 30,
        };
        if pending {
            authority
                .dispatch_fence_notice(&attempt, self.publisher.as_ref(), MAX_TIMEOUT)
                .await?;
        } else {
            authority
                .expire_fence_delivery(&attempt, MAX_TIMEOUT)
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn recover(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        batch: AuthorizationId,
        phase: GovernanceFenceNoticePhase,
    ) -> Result<(FencePlan, [u8; 32]), FenceDeliveryError> {
        use FenceDeliveryError as Error;
        let verifier = authority
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Invalid)?;
        let governance = authority
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let mut tx = authority.pool.begin().await.map_err(|_| Error::Unknown)?;
        let result = {
            let timeout = authority.limits.timeout.min(MAX_TIMEOUT);
            let mut locked = lock_fence_membership_in_transaction(
                &mut tx,
                &authority.database,
                &self.membership,
                timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            match phase {
                GovernanceFenceNoticePhase::Prepare => {
                    let proof = recover_preparing_plan_under_membership(
                        &mut locked,
                        batch,
                        verifier,
                        &governance,
                        timeout,
                    )
                    .await
                    .map_err(|_| Error::Unknown)?;
                    (proof.plan().clone(), *proof.request_digest())
                }
                GovernanceFenceNoticePhase::Published => {
                    let proof = recover_published_plan_under_membership(
                        &mut locked,
                        batch,
                        verifier,
                        &governance,
                        timeout,
                    )
                    .await
                    .map_err(|_| Error::Unknown)?;
                    (proof.plan().clone(), *proof.request_digest())
                }
                GovernanceFenceNoticePhase::Cancelled => return Err(Error::Invalid),
            }
        };
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(result)
    }
}
