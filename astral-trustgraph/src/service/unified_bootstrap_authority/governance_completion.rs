//! Verify the published ledger, notices and node claims in one locked snapshot.
//!
//! This observation cannot prove actual node application, complete ingress or
//! writer coverage, and cannot by itself release a fence or admit a node.

use std::time::{Duration, Instant};

use astral_db::unified_governance_fence::{
    lock_all_applied_with_ledger, LockedAllAppliedWithLedger,
};
use astral_mq::unified_governance_fence::GovernanceFenceNoticePhase;
use astral_types::unified_authorization::{AuthorizationId, FencePlan};
use sqlx::{MySql, Transaction};

use super::{
    governance_published::{recover_prepare_context_in_transaction, verify_notice_in_transaction},
    UnifiedBootstrapSelfAuthority,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FenceCompletionObservationError {
    #[error("invalid completion observation request")]
    Conflict,
    #[error("completion evidence is incomplete, changed or unavailable")]
    Unknown,
}

/// The caller retains the cluster, member, barrier, participant and notice
/// locks. Other evidence is read in its transaction and requires independently
/// enforced writer/DDL exclusion. This is not a node application or release
/// permit.
pub struct LockedPublishedAllApplied<'a, 'db> {
    applied: LockedAllAppliedWithLedger<'a, 'db>,
    authority_instance: AuthorizationId,
    request_digest: [u8; 32],
    message_id: AuthorizationId,
}

impl<'db> LockedPublishedAllApplied<'_, 'db> {
    pub fn node_count(&self) -> usize {
        self.applied.node_count()
    }

    pub fn plan_digest(&self) -> &[u8; 32] {
        self.applied.plan_digest()
    }

    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }

    pub fn matches(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        plan: &FencePlan,
        request_digest: &[u8; 32],
    ) -> bool {
        self.authority_instance == authority.instance_id
            && self.applied.plan_digest() == plan.digest()
            && &self.request_digest == request_digest
    }

    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.applied.transaction()
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Retain one repeatable-read writer transaction while checking the signed ledger, every
    /// member's APPLIED history, both exact outbox notices and every signed
    /// governance event's publication. The caller must roll back and discard
    /// its connection on failure or cancellation. The caller must establish
    /// the transaction isolation before calling; this method cannot verify
    /// deployment-wide writer or DDL exclusion. No remote wait or broker
    /// operation occurs under these locks.
    pub async fn lock_published_all_applied<'a, 'db>(
        &self,
        tx: &'a mut Transaction<'db, MySql>,
        plan: &FencePlan,
        request_digest: &[u8; 32],
        timeout: Duration,
    ) -> Result<LockedPublishedAllApplied<'a, 'db>, FenceCompletionObservationError> {
        use FenceCompletionObservationError as Error;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if timeout.is_zero()
            || timeout > self.limits.timeout
            || timeout > Duration::from_secs(30)
            || *request_digest == [0; 32]
            || !verifier.matches_membership(plan.membership())
        {
            return Err(Error::Conflict);
        }
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let started = Instant::now();
        let deadline = started.checked_add(timeout).ok_or(Error::Conflict)?;
        let mut applied = lock_all_applied_with_ledger(
            tx,
            &self.database,
            plan,
            request_digest,
            verifier,
            &governance,
            timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let created_at = applied.ledger().created_at();
        let published_at = applied.ledger().published_at();
        let result = tokio::time::timeout_at(deadline.into(), async {
            let tx = applied.transaction();
            let context = recover_prepare_context_in_transaction(tx, plan, created_at)
                .await
                .map_err(|_| Error::Unknown)?;
            let (notice, _) = verify_notice_in_transaction(
                tx,
                plan,
                GovernanceFenceNoticePhase::Published,
                3,
                &context,
                published_at,
                Some(governance.pinned_key()),
            )
            .await
            .map_err(|_| Error::Unknown)?;
            self.verify_atomic_governance_plan(tx, plan, &governance)
                .await
                .map_err(|_| Error::Unknown)?;
            self.database
                .verify_in_tx(tx)
                .await
                .map_err(|_| Error::Unknown)?;
            if Instant::now() >= deadline {
                return Err(Error::Unknown);
            }
            Ok(notice.message_id())
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_published_all_applied_observe_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_published_all_applied_observe_total", "outcome" => if result.is_ok() { "observed" } else { "unknown" }).increment(1);
        Ok(LockedPublishedAllApplied {
            applied,
            authority_instance: self.instance_id,
            request_digest: *request_digest,
            message_id: result?,
        })
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// The live publication worker never arbitrates across SQL participants.
    /// Exact local persistence and the staged root are necessary, but the
    /// distributed hold stays installed until all members confirm the result.
    pub(in crate::service) fn finish_local_publication(
        &self,
        plan: &FencePlan,
        drain: &policy_engine::unified_request_fence::LocalDrainEvidence,
    ) -> Result<(), FenceCompletionObservationError> {
        use policy_engine::unified_request_fence::LocalGovernanceFencePlan;
        use FenceCompletionObservationError as Error;
        let stage = self.replica_stage.get().ok_or(Error::Unknown)?;
        let control = &stage.control;
        let book = control.admitted().map_err(|_| Error::Unknown)?;
        let op = plan.batch_id();
        let receipt = book.receipt(op).ok_or(Error::Unknown)?;
        let entry = book.plan(op).ok_or(Error::Unknown)?;
        let local = LocalGovernanceFencePlan::from_fence_plan(plan).map_err(|_| Error::Conflict)?;
        if entry.kind != astral_generation::Change::Governance
            || entry.digest != *plan.batch_digest()
            || entry.scopes != local.scopes()
            || receipt.digest != entry.digest
            || receipt.divergence.is_some()
            || receipt.barrier_position().is_none()
            || !receipt.status.decided()
            || !book.drained_by(op, control.cluster().instance())
            || !book.turn(op)
            || self
                .local_request_fence
                .as_ref()
                .is_none_or(|f| !std::sync::Arc::ptr_eq(f, control.owner().fence()))
        {
            return Err(Error::Conflict);
        }
        control
            .owner()
            .finish_published_governance(plan, drain, receipt.proposal)
            .map_err(|_| Error::Unknown)
    }
}
