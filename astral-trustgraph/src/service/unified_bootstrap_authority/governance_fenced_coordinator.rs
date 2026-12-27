//! Execute one fenced source transaction and reconcile its exact outcome.
//!
//! This does not establish deployment-wide writer or ingress fencing, publish
//! a batch, acknowledge broker delivery, or release any node or scope fence.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    sync::Arc,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::UNIFIED_GOVERNANCE_BATCH_PATH;
use astral_db::UnifiedConnection;
use astral_db::{
    unified_atomic_commit::AtomicGovernanceObservation,
    unified_governance_fence::CommittedFenceReceipt,
    unified_rollback_source::RollbackSourceWriter,
    unified_rollback_witness::{IndependentRollbackWitness, ReservedWitnessIntent},
    unified_session_candidate::lock_access_session_candidate,
};
use astral_types::unified_authorization::{AuthorizationId, FencePlan};
use policy_engine::unified_request_fence::LocalFenceEvaluationPermit;

use super::{
    governance_commit::session_error, AtomicFencedCommitReceipt, FencedCommitStageError,
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority, UnifiedGovernanceCommitError,
};

/// One in-process dispatch for the original stable operation. Retain the
/// original request and plan across cancellation or UNKNOWN; after restart use
/// the actor-bound read-only reconcile endpoint, never blindly repeat COMMIT.
pub struct PreparedFencedCommit {
    authority_instance: AuthorizationId,
    authority_digest: [u8; 32],
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    plan_digest: [u8; 32],
    request_digest: [u8; 32],
    started: AtomicBool,
}

#[derive(Clone, Copy)]
enum SourceMode<'a> {
    Atomic,
    Witnessed {
        source: &'a RollbackSourceWriter,
        witness: &'a IndependentRollbackWitness,
        reservation: &'a Arc<ReservedWitnessIntent>,
        governance: Option<&'a astral_db::unified_rollback_request_guard::GovernanceRollback>,
    },
}

/// Pending independent witness completion; never a node or service permit.
#[must_use]
pub struct WitnessedFencedSourceReceipt {
    receipt: AtomicFencedCommitReceipt,
}
impl WitnessedFencedSourceReceipt {
    pub fn fence(&self) -> &CommittedFenceReceipt {
        self.receipt.fence()
    }
    pub fn atomic(&self) -> &AtomicGovernanceObservation {
        self.receipt.atomic()
    }
    /// The source receipt still holds the observed fence; consume it only
    /// after the pending witness has been finalized.
    pub(crate) fn take_fence(self) -> CommittedFenceReceipt {
        self.receipt.take_fence()
    }
}

pub struct WitnessedFencedCommitOptions<'a> {
    pub source: &'a RollbackSourceWriter,
    pub witness: &'a IndependentRollbackWitness,
    pub reservation: &'a Arc<ReservedWitnessIntent>,
    pub timeout: Duration,
}

impl UnifiedBootstrapSelfAuthority {
    /// Prepare only a process-local dispatch identity; no source or barrier
    /// row is written and this value grants no authorization to commit.
    pub fn prepare_fenced_commit(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<PreparedFencedCommit, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        if trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || Instant::now() >= trusted.gateway_deadline
            || self.local_request_fence.is_none()
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|v| v.matches_membership(plan.membership()))
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
            || trusted.request().gateway().context().body_digest == [0; 32]
        {
            #[cfg(feature = "test-support")]
            if Instant::now() >= trusted.gateway_deadline {
                governance_phase!("deadline_elapsed_on_conflict");
            }
            return Err(Error::Conflict);
        }
        Ok(PreparedFencedCommit {
            authority_instance: self.instance_id,
            authority_digest: self.authority_digest,
            batch_id: plan.batch_id(),
            batch_digest: *plan.batch_digest(),
            plan_digest: *plan.digest(),
            request_digest: trusted.request().gateway().context().body_digest,
            started: AtomicBool::new(false),
        })
    }

    /// Commit at most once using the exact active local permit and the full
    /// signed durable acknowledgement set. An error after dispatch is UNKNOWN;
    /// the caller must retain this intent and reconcile rather than retry it.
    /// The receipt binds the fenced ledger to the observed atomic plan.
    pub async fn commit_atomic_prepared_fenced_governance(
        &self,
        intent: &PreparedFencedCommit,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        timeout: Duration,
    ) -> Result<AtomicFencedCommitReceipt, UnifiedGovernanceCommitError> {
        self.commit_fenced_inner(intent, trusted, plan, permit, timeout, SourceMode::Atomic)
            .await
    }

    /// Commit the exact already-reserved source transaction at most once.
    /// A success is only a source receipt: the witness is still pending and
    /// this method isolates the local node before returning. The caller must
    /// reconcile/finalize the witness and separately recover all node fences.
    pub async fn commit_witnessed_prepared_fenced_governance(
        &self,
        intent: &PreparedFencedCommit,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        options: WitnessedFencedCommitOptions<'_>,
    ) -> Result<WitnessedFencedSourceReceipt, UnifiedGovernanceCommitError> {
        let receipt = self
            .commit_fenced_inner(
                intent,
                trusted,
                plan,
                permit,
                options.timeout,
                SourceMode::Witnessed {
                    source: options.source,
                    witness: options.witness,
                    reservation: options.reservation,
                    governance: None,
                },
            )
            .await?;
        Ok(WitnessedFencedSourceReceipt { receipt })
    }

    /// Same witnessed commit with this deployment's governance writer. After
    /// the exact committed source receipt is verified, the writer signs and
    /// finalizes the pending witness inside this call; only a failure or an
    /// unknown outcome then isolates this node. The public witnessed options
    /// above stay unchanged for fixture and recovery callers.
    pub async fn commit_reconciled_witnessed_prepared_fenced_governance(
        &self,
        intent: &PreparedFencedCommit,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        options: WitnessedFencedCommitOptions<'_>,
        governance: &astral_db::unified_rollback_request_guard::GovernanceRollback,
    ) -> Result<WitnessedFencedSourceReceipt, UnifiedGovernanceCommitError> {
        let receipt = self
            .commit_fenced_inner(
                intent,
                trusted,
                plan,
                permit,
                options.timeout,
                SourceMode::Witnessed {
                    source: options.source,
                    witness: options.witness,
                    reservation: options.reservation,
                    governance: Some(governance),
                },
            )
            .await?;
        Ok(WitnessedFencedSourceReceipt { receipt })
    }

    async fn commit_fenced_inner(
        &self,
        intent: &PreparedFencedCommit,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        permit: &LocalFenceEvaluationPermit,
        timeout: Duration,
        mode: SourceMode<'_>,
    ) -> Result<AtomicFencedCommitReceipt, UnifiedGovernanceCommitError> {
        use UnifiedGovernanceCommitError as Error;
        let witnessed = matches!(mode, SourceMode::Witnessed { .. });
        let mut witness_pending = super::commit_uncertainty::PendingCommitIsolation::new(
            self.local_request_fence.as_ref(),
        );
        if let SourceMode::Witnessed {
            source,
            reservation,
            ..
        } = mode
        {
            if self.rollback_witness_pin
                != Some((*reservation.witness_fingerprint(), *reservation.root_key()))
                || !source.matches_witness(&self.database.fingerprint(), reservation.root_key())
            {
                return Err(Error::Conflict);
            }
            // A pinned reservation may already be durable. Every subsequent
            // error, including invalid/expired input, must isolate this node.
            witness_pending.arm();
        }
        if timeout.is_zero()
            || timeout > self.limits.timeout
            || timeout > Duration::from_secs(30)
            || intent.authority_instance != self.instance_id
            || intent.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || trusted.request().gateway().context().body_digest != intent.request_digest
            || plan.batch_id() != intent.batch_id
            || plan.batch_digest() != &intent.batch_digest
            || plan.digest() != &intent.plan_digest
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let deadline = started
            .checked_add(timeout)
            .ok_or(Error::Conflict)?
            .min(trusted.gateway_deadline);
        if started >= deadline {
            return Err(Error::Unknown);
        }
        if intent
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Unknown);
        }
        // A still-live local observation can nevertheless already be
        // finalized remotely. Re-read the exact pending intent before opening
        // the source transaction; never renew its original deadline.
        let refreshed = if let SourceMode::Witnessed {
            witness,
            reservation,
            ..
        } = mode
        {
            Some(Arc::new(
                tokio::time::timeout_at(deadline.into(), witness.reobserve_reserved(reservation))
                    .await
                    .map_err(|_| Error::Unknown)?
                    .map_err(|_| Error::Unknown)?,
            ))
        } else {
            None
        };
        let mode = match (mode, &refreshed) {
            (
                SourceMode::Witnessed {
                    source,
                    witness,
                    governance,
                    ..
                },
                Some(reservation),
            ) => SourceMode::Witnessed {
                source,
                witness,
                governance,
                reservation,
            },
            (other, _) => other,
        };
        tracing::debug!(target:"astral::governance_progress", remaining_ms=deadline.saturating_duration_since(Instant::now()).as_millis(), "governance source budget");
        let result = tokio::time::timeout_at(deadline.into(), async {
            governance_phase!("pool_acquire");
            let mut connection = UnifiedConnection::acquire(&self.pool)
                .await
                .map_err(|_| Error::Unknown)?;
            governance_phase!("begin");
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let staged = async {
                governance_phase!("session");
                let mut session = lock_access_session_candidate(
                    &mut tx,
                    &self.database,
                    trusted.request().gateway(),
                    trusted.request().gateway().context().issued_at_ms / 1_000,
                    self.limits.timeout,
                )
                .await
                .map_err(session_error)?;
                governance_phase!("actor");
                let mut actor = session
                    .lock_actor_policy_scope(&self.database, self.limits.timeout)
                    .await
                    .map_err(session_error)?;
                governance_phase!("scope");
                let mut scope = actor
                    .lock_governance_scope(&self.database, trusted.request(), self.limits.timeout)
                    .await
                    .map_err(|_| Error::Unknown)?;
                governance_phase!("stage_guard");
                let stage = match mode {
                    SourceMode::Atomic => {
                        self.stage_fenced_governance_with_permit(&mut scope, trusted, plan, permit)
                            .await
                    }
                    SourceMode::Witnessed {
                        source,
                        reservation,
                        ..
                    } => {
                        self.stage_witnessed_fenced_governance_with_permit(
                            &mut scope,
                            trusted,
                            plan,
                            permit,
                            source,
                            reservation,
                        )
                        .await
                    }
                };
                let staged = stage.map_err(|error| match error {
                    FencedCommitStageError::Conflict => Error::Conflict,
                    FencedCommitStageError::Unknown => Error::Unknown,
                })?;
                governance_phase!("recheck");
                self.recheck_fenced_governance_before_commit(&mut scope, &staged, trusted, plan)
                    .await
                    .map_err(|_| Error::Unknown)?;
                if Instant::now() >= deadline {
                    return Err(Error::Unknown);
                }
                Ok::<_, Error>(staged)
            }
            .await;
            let staged = match staged {
                Ok(staged) => staged,
                Err(error) => {
                    tx.rollback().await.map_err(|_| Error::Unknown)?;
                    connection.release();
                    return Err(error);
                }
            };
            if Instant::now() >= deadline {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                connection.release();
                return Err(Error::Unknown);
            }
            // The commit guard is declared after `staged`: on cancellation it
            // isolates before the retained preflight and permit are dropped.
            let mut commit_guard = super::commit_uncertainty::PendingCommitIsolation::new(
                self.local_request_fence.as_ref(),
            );
            commit_guard.arm();
            governance_phase!("db_commit");
            if self
                .replica_stage
                .get()
                .is_some_and(|stage| stage.control.check_write(plan.batch_id()).is_err())
            {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(Error::Unknown);
            }
            let sync = astral_generation::Phase::start("db_commit", plan.batch_id());
            let committed = tx.commit().await;
            if committed.is_ok() {
                sync.finish()
            } else {
                drop(sync)
            }
            if committed.is_ok() {
                connection.release();
            } else {
                drop(connection);
            }
            governance_phase!("reconcile_source");
            let receipt = if let SourceMode::Witnessed {
                source,
                reservation,
                governance,
                ..
            } = mode
            {
                let verify = async {
                    let receipt = self
                        .reconcile_pending_witnessed_fenced_submission(
                            trusted,
                            plan,
                            source,
                            reservation,
                        )
                        .await
                        .map_err(|_| Error::Unknown)?;
                    if staged.atomic_plan() != receipt.atomic.plan() {
                        return Err(Error::Unknown);
                    }
                    Ok::<_, Error>(receipt)
                };
                if let Some(writer) = governance {
                    let witness =
                        astral_generation::Phase::start("witness_and_receipt", plan.batch_id());
                    let reconciled = writer
                        .complete_with_receipt(reservation, async {
                            verify.await.map_err(|_| {
                                astral_db::unified_rollback_witness::WitnessError::Unknown
                            })
                        })
                        .await
                        .map_err(|_| Error::Unknown)?;
                    witness.finish();
                    reconciled
                } else {
                    verify.await?
                }
            } else {
                let receipt = self
                    .reconcile_atomic_fenced_submission(trusted, plan)
                    .await
                    .map_err(|_| Error::Unknown)?;
                if staged.atomic_plan() != receipt.atomic.plan() {
                    return Err(Error::Unknown);
                }
                receipt
            };
            governance_phase!("return_receipt");
            if committed.is_err() {
                metrics::counter!("astral_unified_fenced_commit_ambiguous_reconciled_total")
                    .increment(1);
            }
            if let SourceMode::Witnessed {
                governance: Some(_),
                ..
            } = mode
            {
                // The exact committed source receipt is verified above. Only a
                // timely in-budget completion that also proves the retained
                // local fence is still current releases both uncertainty
                // guards; every other path keeps this node isolated.
                if Instant::now() < deadline && staged.is_locally_current(plan) {
                    commit_guard.resolved();
                    witness_pending.resolved();
                } else {
                    commit_guard.isolate_now().map_err(|_| Error::Unknown)?;
                    witness_pending.resolved();
                    return Err(Error::Unknown);
                }
            } else if Instant::now() >= deadline || !staged.is_locally_current(plan) {
                // The pinned witnessed reservation may now be durable while
                // the exact outcome is unknown; the atomic path has no
                // external writer. Either way, isolate before preflight drops.
                commit_guard.isolate_now().map_err(|_| Error::Unknown)?;
                if witnessed {
                    witness_pending.resolved();
                }
                return Err(Error::Unknown);
            } else if witnessed {
                // The witness remains pending with an external completion
                // signer; isolate before preflight drops.
                commit_guard.isolate_now().map_err(|_| Error::Unknown)?;
                witness_pending.resolved();
            } else {
                commit_guard.resolved();
            }
            drop(staged);
            Ok(receipt)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        if result.is_err() {
            tracing::warn!(target:"astral::governance_progress", elapsed_ms=started.elapsed().as_millis(),expired=Instant::now()>=deadline, "governance coordinator failed");
        }
        metrics::histogram!("astral_unified_fenced_commit_coordinator_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_fenced_commit_coordinator_total", "outcome" => match &result {
            Ok(_) => "committed", Err(Error::Conflict) => "conflict", Err(Error::Denied(_)) => "denied", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }
}
