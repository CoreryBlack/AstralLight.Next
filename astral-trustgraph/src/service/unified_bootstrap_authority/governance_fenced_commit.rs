//! Stage an authorized source write and its fenced barrier transition together.
//!
//! This is not a live commit or a service-admission protocol. The owner must
//! preserve local and remote fences through COMMIT and reconcile unknown
//! outcomes before publication or release; no network waits occur here.

use std::{sync::Arc, time::Instant};

use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use astral_db::{
    unified_atomic_commit::{
        stage_atomic_governance, stage_witnessed_atomic_governance, AtomicGovernanceWriteOptions,
        UncommittedAtomicGovernance, WitnessedAtomicWriteOptions,
    },
    unified_candidate::LockedGovernanceScope,
    unified_governance_fence::lock_all_fenced_from_store,
    unified_rollback_source::RollbackSourceWriter,
    unified_rollback_witness::ReservedWitnessIntent,
};
use astral_types::unified_authorization::{AtomicCommitPlan, AuthorizationId, FencePlan};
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
    atomic: UncommittedAtomicGovernance,
    plan_digest: [u8; 32],
    scope_id: AuthorizationId,
    scope_digest: [u8; 32],
    request_digest: [u8; 32],
    authority_instance: AuthorizationId,
    valid_until: i64,
    preflight: UnifiedGovernancePreflight,
    local_fence: Arc<LocalRequestFence>,
    drain: LocalDrainEvidence,
    permit: LocalFenceEvaluationPermit,
    witness_reservation: Option<Arc<ReservedWitnessIntent>>,
}

#[derive(Clone, Copy)]
enum SourceStage<'a> {
    Atomic,
    Witnessed {
        source: &'a RollbackSourceWriter,
        reservation: &'a Arc<ReservedWitnessIntent>,
    },
}
impl UncommittedFencedGovernance {
    pub fn batch_id(&self) -> AuthorizationId {
        self.atomic.plan().batch_id()
    }
    pub fn batch_digest(&self) -> &[u8; 32] {
        self.atomic.plan().batch_digest()
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn recorded_at(&self) -> i64 {
        self.atomic.recorded_at()
    }

    /// Every fenced write stages its version in the source transaction.
    pub fn atomic_plan(&self) -> &AtomicCommitPlan {
        self.atomic.plan()
    }

    /// Local continuity only; this is not a new durable node acknowledgement.
    pub(super) fn is_locally_current(&self, plan: &FencePlan) -> bool {
        self.witness_reservation
            .as_ref()
            .is_none_or(|reservation| reservation.is_live())
            && recheck_owned_commit(
                &self.local_fence,
                &self.drain,
                plan,
                &self.permit,
                &self.preflight,
                None,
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
    observed_at: Option<i64>,
) -> Result<(), FencedCommitStageError> {
    policy_engine::UnifiedMutationCandidate::frozen_write_current(
        preflight.retained_actions(),
        fence,
        drain,
        plan,
        permit,
        observed_at,
    )
    .then_some(())
    .ok_or(FencedCommitStageError::Unknown)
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
            || trusted.request().batch().batch_id() != staged.batch_id()
            || trusted.request().batch().digest() != staged.batch_digest()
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
        if Instant::now() >= trusted.gateway_deadline
            || !staged.is_locally_current(plan)
            || staged
                .witness_reservation
                .as_ref()
                .is_some_and(|reservation| !reservation.is_live())
        {
            return Err(Error::Unknown);
        }
        let now = scope
            .database_time(&self.database, self.limits.timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        if now < staged.recorded_at()
            || now >= staged.valid_until
            || Instant::now() >= trusted.gateway_deadline
            || recheck_owned_commit(
                &staged.local_fence,
                &staged.drain,
                plan,
                &staged.permit,
                &staged.preflight,
                Some(now),
            )
            .is_err()
            || !staged.is_locally_current(plan)
            || staged
                .witness_reservation
                .as_ref()
                .is_some_and(|reservation| !reservation.is_live())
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
            self.stage_fenced_governance_inner(scope, trusted, plan, permit, SourceStage::Atomic),
        )
        .await
        .unwrap_or(Err(FencedCommitStageError::Unknown));
        metrics::histogram!("astral_unified_governance_fenced_commit_stage_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fenced_commit_stage_total", "outcome" => if result.is_ok() { "staged" } else { "unavailable" }).increment(1);
        result
    }

    /// Stage the already reserved witness intent under the same policy,
    /// all-FENCED and local-drain checks as the existing source transaction.
    /// This neither commits nor finalizes the witness or releases any fence.
    pub async fn stage_witnessed_fenced_governance_with_permit(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        source: &RollbackSourceWriter,
        reservation: &Arc<ReservedWitnessIntent>,
    ) -> Result<UncommittedFencedGovernance, FencedCommitStageError> {
        if !reservation.is_live()
            || self.rollback_witness_pin
                != Some((*reservation.witness_fingerprint(), *reservation.root_key()))
            || !source.matches_witness(
                reservation.signed().transition.source_authority(),
                reservation.root_key(),
            )
            || reservation.signed().transition.operation_id() != plan.batch_id()
        {
            return Err(FencedCommitStageError::Unknown);
        }
        tokio::time::timeout(
            self.limits.timeout,
            self.stage_fenced_governance_inner(
                scope,
                trusted,
                plan,
                permit,
                SourceStage::Witnessed {
                    source,
                    reservation,
                },
            ),
        )
        .await
        .unwrap_or(Err(FencedCommitStageError::Unknown))
    }

    pub(super) fn governance_engine_for_permit(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        permit: &LocalFenceEvaluationPermit,
    ) -> Result<policy_engine::PolicyEngine, FencedCommitStageError> {
        use FencedCommitStageError as Error;
        let local = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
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
        Ok(engine)
    }

    async fn stage_fenced_governance_inner(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        source_stage: SourceStage<'_>,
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
        let engine = self.governance_engine_for_permit(scope, trusted, permit)?;
        // Keep the source locks across policy and the final all-FENCED gate.
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let request_digest = trusted.request().gateway().context().body_digest;
        governance_phase!("preflight");
        let preflight = self
            .preflight_governance_with_engine(scope, trusted, &engine)
            .await
            .map_err(|_| Error::Unknown)?;
        governance_phase!("admission");
        let admission = self
            .sign_governance_admission_with_engine(scope, trusted, &preflight, &engine)
            .await
            .map_err(|_| Error::Unknown)?;
        recheck_owned_commit(local, &drain, plan, permit, &preflight, None)?;
        let options = AtomicGovernanceWriteOptions::new(
            &self.signer,
            self.limits.max_bindings,
            self.limits.timeout,
        );
        governance_phase!("atomic_write");
        let mut atomic = match source_stage {
            SourceStage::Atomic => {
                stage_atomic_governance(
                    scope,
                    &self.database,
                    &governance,
                    trusted.request(),
                    &admission,
                    &options,
                )
                .await
            }
            SourceStage::Witnessed {
                source,
                reservation,
            } => {
                if !reservation.is_live() {
                    return Err(Error::Unknown);
                }
                stage_witnessed_atomic_governance(
                    scope,
                    &self.database,
                    &governance,
                    trusted.request(),
                    &admission,
                    &WitnessedAtomicWriteOptions {
                        atomic: options,
                        source,
                        transition: reservation.signed(),
                        keyset: reservation.keys(),
                    },
                )
                .await
            }
        }
        .map_err(|error| {tracing::warn!(target:"astral::governance_progress",?error,"governance staged write failed");Error::Unknown})?;
        let recorded_at = atomic.recorded_at();
        if atomic.plan().batch_id() != plan.batch_id()
            || atomic.plan().batch_digest() != plan.batch_digest()
        {
            return Err(Error::Conflict);
        }
        governance_phase!("clock_check");
        // The independently rebuilt ledger includes an endpoint-checked
        // writer clock sample. Use it for this pre-publication check.
        let now = self
            .verify_atomic_governance_commit(
                scope.transaction(),
                trusted.request().batch(),
                &governance,
            )
            .await
            .map_err(|_| Error::Unknown)?;
        if now < recorded_at
            || now >= admission.material.valid_until
            || Instant::now() >= trusted.gateway_deadline
        {
            return Err(Error::Conflict);
        }
        recheck_owned_commit(local, &drain, plan, permit, &preflight, Some(now))?;
        let tx = scope.transaction();
        // Check the exact signed versions, then advance the barrier once.
        // No staged source row is visible outside this transaction. Pin the
        // exact signed membership and histories before advancing PUBLISHED,
        // retaining those locks until commit. On any mismatch roll back all.
        governance_phase!("lock_fenced");
        let all_fenced = lock_all_fenced_from_store(
            tx,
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
        governance_phase!("stage_published");
        self.stage_published_notice(
            tx,
            plan,
            revision,
            recorded_at,
            now,
            atomic.take_rule_deltas(),
        )
        .await
        .map_err(|_| Error::Unknown)?;
        governance_phase!("clock_recheck");
        let later = scope
            .database_time(&self.database, self.limits.timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        if later < now
            || later >= admission.material.valid_until
            || Instant::now() >= trusted.gateway_deadline
        {
            return Err(Error::Conflict);
        }
        recheck_owned_commit(local, &drain, plan, permit, &preflight, Some(later))?;
        Ok(UncommittedFencedGovernance {
            atomic,
            plan_digest: *plan.digest(),
            scope_id: scope.scope_id(),
            scope_digest: scope.scope_digest(),
            request_digest,
            authority_instance: self.instance_id,
            valid_until: admission.material.valid_until,
            preflight,
            local_fence: Arc::clone(local),
            drain,
            permit: permit.clone(),
            witness_reservation: match source_stage {
                SourceStage::Witnessed { reservation, .. } => Some(Arc::clone(reservation)),
                _ => None,
            },
        })
    }
}
