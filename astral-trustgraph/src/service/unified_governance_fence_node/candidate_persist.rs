//! Persist a node's exact candidate observation without acknowledging delivery.
//!
//! The result is historical candidate evidence, never APPLIED or a release.

use super::*;
use crate::service::unified_bootstrap_authority::UnifiedBootstrapSelfAuthority;
use astral_db::unified_governance_fence::{
    reconcile_candidate_observation, stage_candidate_observation_in_transaction,
    CandidateObservationReceipt,
};
use astral_types::unified_authorization::SignedCandidateContent;
use sqlx::Connection;

/// Retain this exact signed identity after an ambiguous commit. Reconcile it
/// before considering another write; dropping it never releases the fence.
pub struct PreparedCandidateObservation {
    owner: Arc<()>,
    plan: FencePlan,
    fenced: SignedFenceAck,
    signed: SignedCandidateContent,
    write_started: AtomicBool,
}
impl PreparedCandidateObservation {
    pub fn signed(&self) -> &SignedCandidateContent {
        &self.signed
    }
}

impl GovernanceFenceNode {
    pub fn prepare_candidate_observation(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: &PublishedNodeContent,
    ) -> Result<PreparedCandidateObservation, GovernanceFenceNodeError> {
        let signed = self.attest_candidate_content(authority, content)?;
        Ok(PreparedCandidateObservation {
            owner: Arc::clone(&self.owner),
            plan: content.plan().clone(),
            fenced: content.fenced().clone(),
            signed,
            write_started: AtomicBool::new(false),
        })
    }

    fn check_candidate_observation(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: &PublishedNodeContent,
        prepared: &PreparedCandidateObservation,
    ) -> Result<(), GovernanceFenceNodeError> {
        if !Arc::ptr_eq(&self.owner, &prepared.owner)
            || content.plan() != &prepared.plan
            || content.fenced() != &prepared.fenced
            || self.attest_candidate_content(authority, content)? != prepared.signed
        {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        Ok(())
    }

    /// Stage once while retaining the same local content/fence evidence, then
    /// independently reread the exact signed row after COMMIT. The caller must
    /// retain `prepared` across UNKNOWN and use the read-only reconciliation
    /// method before any retry. This method never ACKs the broker.
    pub async fn persist_candidate_observation(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: &PublishedNodeContent,
        prepared: &PreparedCandidateObservation,
        timeout: Duration,
    ) -> Result<CandidateObservationReceipt, GovernanceFenceNodeError> {
        use GovernanceFenceNodeError as Error;
        validate_timeout(timeout)?;
        self.check_candidate_observation(authority, content, prepared)?;
        if prepared
            .write_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Unknown);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            if stage_candidate_observation_in_transaction(
                &mut tx,
                &self.database,
                &prepared.plan,
                &prepared.fenced,
                &prepared.signed,
                astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                    &self.verifier,
                    &self.governance,
                ),
                timeout,
            )
            .await
            .is_err()
            {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            if self
                .check_candidate_observation(authority, content, prepared)
                .is_err()
            {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            let committed = tx.commit().await;
            drop(connection);
            let receipt = self
                .reconcile_candidate_observation_inner(authority, content, prepared, timeout)
                .await?;
            if committed.is_err() {
                metrics::counter!(
                    "astral_unified_candidate_observation_commit_ambiguous_reconciled_total"
                )
                .increment(1);
            }
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        report("candidate_persist", started, result.is_ok());
        result
    }

    /// Read only the same signed observation and recheck local content. This
    /// result is not a broker ACK, current writer snapshot, APPLIED or release.
    pub async fn reconcile_candidate_observation(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: &PublishedNodeContent,
        prepared: &PreparedCandidateObservation,
        timeout: Duration,
    ) -> Result<CandidateObservationReceipt, GovernanceFenceNodeError> {
        validate_timeout(timeout)?;
        self.check_candidate_observation(authority, content, prepared)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            timeout,
            self.reconcile_candidate_observation_inner(authority, content, prepared, timeout),
        )
        .await
        .unwrap_or(Err(GovernanceFenceNodeError::Unknown));
        report("candidate_reconcile", started, result.is_ok());
        result
    }

    async fn reconcile_candidate_observation_inner(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        content: &PublishedNodeContent,
        prepared: &PreparedCandidateObservation,
        timeout: Duration,
    ) -> Result<CandidateObservationReceipt, GovernanceFenceNodeError> {
        self.check_candidate_observation(authority, content, prepared)?;
        let receipt = reconcile_candidate_observation(
            &self.pool,
            &self.database,
            &prepared.plan,
            &prepared.fenced,
            &prepared.signed,
            astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                &self.verifier,
                &self.governance,
            ),
            timeout,
        )
        .await
        .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        self.check_candidate_observation(authority, content, prepared)?;
        Ok(receipt)
    }
}
