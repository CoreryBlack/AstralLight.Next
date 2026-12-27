//! Advance one already prepared governance batch after bounded fence checks.
//!
//! This candidate does not publish, release fences, or establish deployment
//! and ingress coverage. It never retries source COMMIT.

use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use astral_db::unified_governance_fence::{lock_all_fenced_from_store, CommittedFenceReceipt};
use astral_db::UnifiedConnection;
use astral_types::unified_authorization::FencePlan;
use policy_engine::unified_request_fence::LocalFenceError;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use super::{
    FencePrepareReceipt, TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority,
    UnifiedGovernanceCommitError, WitnessedFencedCommitOptions,
};

#[derive(Clone, Copy)]
pub struct FenceReadinessBudget {
    pub(super) max_checks: u8,
    pub(super) interval: Duration,
    pub(super) timeout: Duration,
}
impl FenceReadinessBudget {
    pub fn new(
        max_checks: u8,
        interval: Duration,
        timeout: Duration,
    ) -> Result<Self, UnifiedGovernanceCommitError> {
        if max_checks == 0
            || max_checks > 64
            || interval < Duration::from_millis(25)
            || interval > Duration::from_secs(1)
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
        {
            return Err(UnifiedGovernanceCommitError::Conflict);
        }
        Ok(Self {
            max_checks,
            interval,
            timeout,
        })
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Resume the exact reconciled PREPARE while the original authenticated
    /// request is still current. Each readiness check is read-only and its DB
    /// transaction ends before sleeping; after readiness, COMMIT is issued at
    /// most once and performs its own full locked recheck. If this call is
    /// cancelled or UNKNOWN, retain the original operation and reconcile it
    /// before any further dispatch. No permission or service release follows.
    pub async fn advance_prepared_fenced_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        prepare: &FencePrepareReceipt,
        budget: FenceReadinessBudget,
    ) -> Result<CommittedFenceReceipt, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        if budget.timeout > self.limits.timeout
            || trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || prepare.authority_instance != self.instance_id
            || prepare.request_digest != trusted.request().gateway().context().body_digest
            || prepare.batch_id() != plan.batch_id()
            || prepare.plan_digest() != plan.digest()
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
        {
            return Err(Error::Conflict);
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if !verifier.matches_membership(plan.membership()) {
            return Err(Error::Conflict);
        }
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let started = Instant::now();
        let deadline = started
            .checked_add(budget.timeout)
            .ok_or(Error::Conflict)?
            .min(trusted.gateway_deadline);
        let result = tokio::time::timeout_at(deadline.into(), async {
            if let Some(stage)=self.replica_stage.get(){
                stage.control.cluster().wait(budget.timeout,|b|b.receipt(plan.batch_id()).is_some_and(|r|r.barrier_position().is_some()))
                    .await.map_err(|_|Error::Unknown)?;
            }
            for check in 0..budget.max_checks {
                if Instant::now() >= deadline {
                    return Err(Error::Unknown);
                }
                let permit = match fence.evaluation_permit_for_plan(plan) {
                    Ok(permit) => Some(permit),
                    Err(
                        LocalFenceError::Blocked
                        | LocalFenceError::Changed
                        | LocalFenceError::Conflict,
                    ) => None,
                    Err(_) => return Err(Error::Unknown),
                };
                // Only schedule the locked verification once both consumers
                // have persisted their rows. This hint cannot prove a drain.
                let ready = if self.replica_stage.get().is_some(){permit.is_some()}else if permit.is_some() {
                    let count: i64 = sqlx::query_scalar(
                        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_gf_participant WHERE batch_id=? AND participant_state='FENCED'"
                    ).bind(plan.batch_id().as_bytes().as_slice()).fetch_one(&self.pool)
                    .await.map_err(|_|Error::Unknown)?;
                    count == plan.membership().members().len() as i64
                } else { false };
                if let Some(permit) = permit.filter(|_|ready) {
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|v| !v.is_zero())
                        .ok_or(Error::Unknown)?;
                    let mut connection = UnifiedConnection::acquire(&self.pool)
                        .await
                        .map_err(|_| Error::Unknown)?;
                    let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
                    let locked = lock_all_fenced_from_store(
                        &mut tx,
                        &self.database,
                        plan,
                        &prepare.request_digest,
                        verifier,
                        &governance,
                        remaining,
                    )
                    .await;
                    let all_fenced = locked.is_ok();
                    drop(locked);
                    tx.rollback().await.map_err(|_| Error::Unknown)?;
                    connection.release();

                    if all_fenced {
                        let intent = self.prepare_fenced_commit(trusted, plan)?;
                        if let Some(stage) = self.replica_stage.get() {
                            stage.control.check_write(plan.batch_id()).map_err(|_|Error::Unknown)?;
                        }
                        // The distributed writer first reserves the exact
                        // rollback transition on the independent witness. The
                        // reservation blocks further witness progress even when
                        // this process dies before or after its source COMMIT.
                        let rollback = self.governance_rollback().map_err(|_| Error::Unknown)?;
                        let reservation = Arc::new(
                            tokio::time::timeout_at(
                                deadline.into(),
                                rollback.reserve(trusted.request().batch()),
                            )
                            .await
                            .map_err(|_| Error::Unknown)?
                            .map_err(|_| Error::Unknown)?,
                        );
                        let remaining = deadline
                            .checked_duration_since(Instant::now())
                            .filter(|v| !v.is_zero())
                            .ok_or(Error::Unknown)?;
                        let witness = rollback.witness();
                        let source = rollback.source();
                        let receipt = match self
                            .commit_reconciled_witnessed_prepared_fenced_governance(
                                &intent,
                                trusted,
                                plan,
                                &permit,
                                WitnessedFencedCommitOptions {
                                    source,
                                    witness,
                                    reservation: &reservation,
                                    timeout: remaining,
                                },
                                rollback,
                            )
                            .await
                        {
                            Ok(receipt) => receipt,
                            Err(error) => {
                                // The reservation is durable and cannot be
                                // cancelled. Attempt one exact completion from
                                // the committed source before reporting the
                                // failure; its outcome is separately checked.
                                let _ = tokio::time::timeout_at(
                                    deadline.into(),
                                    rollback.complete(&reservation),
                                )
                                .await;
                                return Err(error);
                            }
                        };
                        // The commit verified this exact signed transition.
                        // Never substitute a later observation of the SQL head.
                        if let Some(stage)=self.replica_stage.get(){
                            let proof=reservation.signed().transition.next().source_commitment;
                            stage.control.confirm_persistence(plan.batch_id(),*trusted.request().batch().digest(),proof).await.map_err(|_|Error::Unknown)?;
                        }
                        return Ok(receipt.take_fence());
                    }
                }
                if check + 1 < budget.max_checks {
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|v| !v.is_zero())
                        .ok_or(Error::Unknown)?;
                    tokio::time::sleep(budget.interval.min(remaining)).await;
                }
            }
            Err(Error::Unknown)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_advance_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_advance_total", "outcome" => match &result {
            Ok(_) => "committed", Err(Error::Conflict) => "conflict", Err(Error::Denied(_)) => "denied", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }
}
