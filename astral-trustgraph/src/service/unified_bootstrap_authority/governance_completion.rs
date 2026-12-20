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
    pub(crate) async fn peers_covered(&self, plan: &FencePlan, request_digest: &[u8; 32]) -> bool {
        let Ok(mut tx) = self.pool.begin().await else {
            return false;
        };
        let observed = self
            .lock_published_all_applied(
                &mut tx,
                plan,
                request_digest,
                self.limits.timeout.min(Duration::from_secs(30)),
            )
            .await
            .is_ok();
        if tx.rollback().await.is_err() {
            return false;
        }
        if observed {
            return true;
        }
        // Separate eligibility proof for peer drain release. It cannot be
        // returned to callers asking for historical all-APPLIED completion.
        let Some(pin) = self.governance_fence_verifier.as_ref() else {
            return false;
        };
        let Ok(governance) = self.governance_admission_verifier() else {
            return false;
        };
        let Ok(mut tx) = self.pool.begin().await else {
            return false;
        };
        let timeout = self.limits.timeout.min(Duration::from_secs(30));
        let ok = tokio::time::timeout(timeout, async {
            let ledger = astral_db::unified_governance_fence::lock_replacement_coverage(
                &mut tx,
                &self.database,
                plan,
                request_digest,
                pin,
                &governance,
                timeout,
            )
            .await
            .ok()?;
            super::governance_recovery::verify_notice_history(
                &mut tx,
                plan,
                ledger.created_at(),
                ledger.published_at(),
                governance.pinned_key(),
            )
            .await
            .ok()?;
            self.verify_atomic_governance_plan(&mut tx, plan, &governance)
                .await
                .ok()?;
            Some(())
        })
        .await;
        tx.rollback().await.is_ok() && matches!(ok, Ok(Some(())))
    }
}
