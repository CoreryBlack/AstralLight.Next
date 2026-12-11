//! Stage an authorized source write and its fenced barrier transition together.
//!
//! This is not a live commit or a service-admission protocol. The owner must
//! preserve local and remote fences through COMMIT and reconcile unknown
//! outcomes before publication or release; no network waits occur here.

use std::{sync::Arc, time::Instant};

use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use astral_db::{
    unified_candidate::LockedGovernanceScope, unified_governance_fence::lock_all_fenced_from_store,
    unified_governance_write::stage_verified_governance,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan};
use policy_engine::unified_request_fence::{
    LocalDrainEvidence, LocalFenceEvaluationPermit, LocalFenceLease, LocalRequestFence,
};

use super::{
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority, UnifiedGovernancePreflight,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencedCommitStageError {
    #[error("fenced governance request or current authorization conflicts")]
    Conflict,
    #[error("fenced governance staging is unavailable; roll back and reconcile")]
    Unknown,
}

/// These fields identify uncommitted rows, not a committed receipt or permit.
pub struct UncommittedFencedGovernance {
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    plan_digest: [u8; 32],
    recorded_at: i64,
    scope_id: AuthorizationId,
    scope_digest: [u8; 32],
    request_digest: [u8; 32],
    authority_instance: AuthorizationId,
    valid_until: i64,
    preflight: UnifiedGovernancePreflight,
    local_fence: Arc<LocalRequestFence>,
    drain: LocalDrainEvidence,
    permit: LocalFenceEvaluationPermit,
}
impl UncommittedFencedGovernance {
    pub fn batch_id(&self) -> AuthorizationId {
        self.batch_id
    }
    pub fn batch_digest(&self) -> &[u8; 32] {
        &self.batch_digest
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }

    /// Local continuity only; this is not a new durable node acknowledgement.
    pub(super) fn is_locally_current(&self, plan: &FencePlan) -> bool {
        recheck_owned_commit(
            &self.local_fence,
            &self.drain,
            plan,
            &self.permit,
            &self.preflight,
        )
        .is_ok()
    }
}

fn recheck_owned_commit(
    fence: &LocalRequestFence,
    drain: &LocalDrainEvidence,
    plan: &FencePlan,
    permit: &LocalFenceEvaluationPermit,
    preflight: &UnifiedGovernancePreflight,
) -> Result<(), FencedCommitStageError> {
    let observations = preflight
        .local_observations()
        .ok_or(FencedCommitStageError::Unknown)?;
    fence
        .recheck_drain_for_owned_commit(drain, plan, permit, &observations)
        .map_err(|_| FencedCommitStageError::Unknown)
}

impl UnifiedBootstrapSelfAuthority {
    /// Recheck the retained policy observations, exact local drain and the
    /// same transaction-owned scope immediately before the caller's COMMIT.
    /// The caller must retain `staged` until COMMIT completes and must not
    /// interpret this local check as proof of remote service fencing.
    pub async fn recheck_fenced_governance_before_commit(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        staged: &UncommittedFencedGovernance,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<(), FencedCommitStageError> {
        use FencedCommitStageError as Error;
        if self.instance_id != staged.authority_instance
            || trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || trusted.request().gateway().context().body_digest != staged.request_digest
            || trusted.request().batch().batch_id() != staged.batch_id
            || trusted.request().batch().digest() != &staged.batch_digest
            || plan.digest() != &staged.plan_digest
            || scope.scope_id() != staged.scope_id
            || scope.scope_digest() != staged.scope_digest
            || !self
                .local_request_fence
                .as_ref()
                .is_some_and(|fence| Arc::ptr_eq(fence, &staged.local_fence))
        {
            return Err(Error::Conflict);
        }
        if Instant::now() >= trusted.gateway_deadline || !staged.is_locally_current(plan) {
            return Err(Error::Unknown);
        }
        let now = scope
            .database_time(&self.database, self.limits.timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        if now < staged.recorded_at
            || now >= staged.valid_until
            || Instant::now() >= trusted.gateway_deadline
            || !staged.preflight.is_current_at(now)
            || !staged.is_locally_current(plan)
        {
            return Err(Error::Unknown);
        }
        Ok(())
    }

    /// The caller already holds the exact actor, session and governance source
    /// locks, in that order. This method re-evaluates the request, then locks
    /// the cluster and all signed node acknowledgements, stages the existing
    /// source/audit/outbox transaction and advances that exact barrier. Every
    /// error or cancellation requires rollback and disposal of the connection.
    /// All-fenced rows cannot by themselves prove that a disconnected node is
    /// unable to serve; the production owner must enforce that independently.
    pub async fn stage_fenced_governance(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        local_lease: &Arc<LocalFenceLease>,
    ) -> Result<UncommittedFencedGovernance, FencedCommitStageError> {
        let local = self
            .local_request_fence
            .as_ref()
            .ok_or(FencedCommitStageError::Conflict)?;
        let original = local
            .drain_evidence(local_lease, plan)
            .map_err(|_| FencedCommitStageError::Unknown)?;
        let permit = local
            .evaluation_permit_for_plan(plan)
            .map_err(|_| FencedCommitStageError::Unknown)?;
        local
            .recheck_drain_evidence(&original, plan)
            .map_err(|_| FencedCommitStageError::Unknown)?;
        self.stage_fenced_governance_with_permit(scope, trusted, plan, &permit)
            .await
    }

    /// Same transaction stage using the node's non-closing evaluation permit.
    /// The caller must retain the authoritative fence until commit and apply.
    pub async fn stage_fenced_governance_with_permit(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
    ) -> Result<UncommittedFencedGovernance, FencedCommitStageError> {
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.stage_fenced_governance_inner(scope, trusted, plan, permit),
        )
        .await
        .unwrap_or(Err(FencedCommitStageError::Unknown));
        metrics::histogram!("astral_unified_governance_fenced_commit_stage_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fenced_commit_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
        result
    }

    async fn stage_fenced_governance_inner(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
    ) -> Result<UncommittedFencedGovernance, FencedCommitStageError> {
        use FencedCommitStageError as Error;
        if trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || Instant::now() >= trusted.gateway_deadline
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
        {
            return Err(Error::Conflict);
        }
        let local = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let distributed = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if !distributed.matches_membership(plan.membership()) {
            return Err(Error::Conflict);
        }
        let drain = local
            .drain_evidence_for_permit(permit, plan)
            .map_err(|_| Error::Unknown)?;
        let mut request_digests = Vec::new();
        for requirement in trusted.request().requirements().requirements() {
            if scope
                .requirement_applies(trusted.request(), requirement)
                .map_err(|_| Error::Unknown)?
            {
                let action = scope
                    .action(trusted.request(), requirement)
                    .map_err(|_| Error::Unknown)?;
                request_digests.push(*action.binding_digest());
            }
        }
        let engine = self
            .policy_engine()
            .map_err(|_| Error::Unknown)?
            .with_unified_local_fence_permit(Arc::clone(local), permit, &request_digests)
            .map_err(|_| Error::Unknown)?;
        let preflight = self
            .preflight_governance_with_engine(scope, trusted, &engine)
            .await
            .map_err(|_| Error::Unknown)?;
        let admission = self
            .sign_governance_admission_with_engine(scope, trusted, &preflight, &engine)
            .await
            .map_err(|_| Error::Unknown)?;
        recheck_owned_commit(local, &drain, plan, permit, &preflight)?;
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let request_digest = trusted.request().gateway().context().body_digest;
        let all_fenced = lock_all_fenced_from_store(
            scope.transaction(),
            &self.database,
            plan,
            &request_digest,
            distributed,
            &governance,
            self.limits.timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let revision = all_fenced.cluster_revision().get();
        if revision >= u64::MAX - 1 || all_fenced.plan_digest() != plan.digest() {
            return Err(Error::Conflict);
        }
        // Row locks belong to the transaction and remain held after the guard
        // is dropped; source locks were taken before the cluster locks.
        drop(all_fenced);
        recheck_owned_commit(local, &drain, plan, permit, &preflight)?;
        let staged = stage_verified_governance(
            scope,
            &self.database,
            &governance,
            trusted.request(),
            &admission,
            self.limits.timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        if staged.batch_id() != plan.batch_id() || staged.batch_digest() != plan.batch_digest() {
            return Err(Error::Conflict);
        }
        let now = scope
            .database_time(&self.database, self.limits.timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        if now < staged.recorded_at()
            || now >= admission.material.valid_until
            || Instant::now() >= trusted.gateway_deadline
        {
            return Err(Error::Conflict);
        }
        recheck_owned_commit(local, &drain, plan, permit, &preflight)?;
        let tx = scope.transaction();
        let barrier = sqlx::query("UPDATE unified_auth_gf_barrier SET barrier_state='COMMITTED',transition_generation=2,updated_at=? WHERE batch_id=? AND cluster_id=? AND batch_digest=? AND plan_digest=? AND barrier_state='PREPARING' AND transition_generation=1")
            .bind(now).bind(plan.batch_id().as_bytes().as_slice()).bind(plan.membership().cluster_id().as_bytes().as_slice())
            .bind(plan.batch_digest().as_slice()).bind(plan.digest().as_slice()).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if barrier.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let cluster = sqlx::query("UPDATE unified_auth_gf_cluster SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count>0")
            .bind(plan.membership().cluster_id().as_bytes().as_slice()).bind(revision)
            .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
        if cluster.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let later = scope
            .database_time(&self.database, self.limits.timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        if later < now
            || later >= admission.material.valid_until
            || Instant::now() >= trusted.gateway_deadline
            || !preflight.is_current_at(later)
        {
            return Err(Error::Conflict);
        }
        recheck_owned_commit(local, &drain, plan, permit, &preflight)?;
        Ok(UncommittedFencedGovernance {
            batch_id: staged.batch_id(),
            batch_digest: *staged.batch_digest(),
            plan_digest: *plan.digest(),
            recorded_at: staged.recorded_at(),
            scope_id: scope.scope_id(),
            scope_digest: scope.scope_digest(),
            request_digest,
            authority_instance: self.instance_id,
            valid_until: admission.material.valid_until,
            preflight,
            local_fence: Arc::clone(local),
            drain,
            permit: permit.clone(),
        })
    }
}
