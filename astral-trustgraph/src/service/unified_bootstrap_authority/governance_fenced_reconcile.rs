//! Actor-bound, read-only recovery of a committed distributed governance batch.

use std::time::Instant;

use astral_common::unified_gateway::{
    UNIFIED_GOVERNANCE_BATCH_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_db::{
    unified_atomic_commit::{
        observe_atomic_governance_in_transaction,
        observe_pending_witnessed_atomic_governance_in_transaction,
        observe_witnessed_atomic_governance_in_transaction, AtomicGovernanceObservation,
    },
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{reconcile_published_fence_in_transaction, CommittedFenceReceipt},
    unified_rollback_source::RollbackSourceWriter,
    unified_rollback_witness::{
        RecoveredWitnessOperation, ReservedWitnessIntent, WitnessKeySetObservation,
    },
    unified_session_candidate::lock_access_session_candidate,
};
use astral_types::unified_authorization::FencePlan;
use sqlx::Connection;

use super::{TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FencedCommitReconcileError {
    #[error("the reconciliation request or configured fence does not match")]
    Conflict,
    #[error("the committed result remains unknown; do not replay")]
    Unknown,
}

/// Exact signed fenced ledger and matching current atomic source observation.
/// This is not APPLIED, global completion or a service permit.
pub struct AtomicFencedCommitReceipt {
    pub(super) fence: CommittedFenceReceipt,
    pub(super) atomic: AtomicGovernanceObservation,
}

#[derive(Clone, Copy)]
enum AtomicReconcile<'a> {
    Historical,
    Current,
    Pending(&'a RollbackSourceWriter, &'a ReservedWitnessIntent),
    Witnessed(&'a RecoveredWitnessOperation, &'a WitnessKeySetObservation),
}

impl AtomicFencedCommitReceipt {
    pub fn fence(&self) -> &CommittedFenceReceipt {
        &self.fence
    }
    pub fn atomic(&self) -> &AtomicGovernanceObservation {
        &self.atomic
    }
    pub(crate) fn take_fence(self) -> CommittedFenceReceipt {
        self.fence
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Actor-bound reconciliation of the original atomic batch after an
    /// ambiguous result. This is read-only and does not release a fence.
    pub async fn reconcile_atomic_fenced_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<AtomicFencedCommitReceipt, FencedCommitReconcileError> {
        let (fence, atomic) = self
            .reconcile_fenced_inner(
                trusted,
                plan,
                UNIFIED_GOVERNANCE_RECONCILE_PATH,
                AtomicReconcile::Current,
            )
            .await?;
        Ok(AtomicFencedCommitReceipt {
            fence,
            atomic: atomic.ok_or(FencedCommitReconcileError::Unknown)?,
        })
    }

    /// Reconcile an exact committed batch using its witnessed historical key.
    /// This observation does not release fencing or establish service readiness.
    pub async fn reconcile_witnessed_fenced_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        recovered: &RecoveredWitnessOperation,
        keyset: &WitnessKeySetObservation,
    ) -> Result<AtomicFencedCommitReceipt, FencedCommitReconcileError> {
        if self.rollback_witness_pin
            != Some((*recovered.witness_fingerprint(), *recovered.root_key()))
            || recovered.signed().transition.operation_id() != plan.batch_id()
        {
            return Err(FencedCommitReconcileError::Conflict);
        }
        let (fence, atomic) = self
            .reconcile_fenced_inner(
                trusted,
                plan,
                UNIFIED_GOVERNANCE_RECONCILE_PATH,
                AtomicReconcile::Witnessed(recovered, keyset),
            )
            .await?;
        Ok(AtomicFencedCommitReceipt {
            fence,
            atomic: atomic.ok_or(FencedCommitReconcileError::Unknown)?,
        })
    }

    /// Recheck the current actor session, the original signed plan and exact
    /// historical ACKs, both notices and the anchored history through the
    /// current source in one transaction. Completion is historical only.
    /// This does not release a fence or grant service admission.
    pub async fn reconcile_fenced_governance(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<CommittedFenceReceipt, FencedCommitReconcileError> {
        self.reconcile_fenced_governance_for_path(trusted, plan, UNIFIED_GOVERNANCE_RECONCILE_PATH)
            .await
    }

    /// Observe the original signed fenced submission and its atomic version
    /// together under one writer transaction. No fence is released.
    pub(super) async fn reconcile_atomic_fenced_submission(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
    ) -> Result<AtomicFencedCommitReceipt, FencedCommitReconcileError> {
        let (fence, atomic) = self
            .reconcile_fenced_inner(
                trusted,
                plan,
                UNIFIED_GOVERNANCE_BATCH_PATH,
                AtomicReconcile::Current,
            )
            .await?;
        Ok(AtomicFencedCommitReceipt {
            fence,
            atomic: atomic.ok_or(FencedCommitReconcileError::Unknown)?,
        })
    }

    async fn reconcile_fenced_governance_for_path(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        expected_path: &str,
    ) -> Result<CommittedFenceReceipt, FencedCommitReconcileError> {
        self.reconcile_fenced_inner(trusted, plan, expected_path, AtomicReconcile::Historical)
            .await
            .map(|(fence, _)| fence)
    }

    /// Same signed fenced ledger and source transaction, including the exact
    /// pending witness marker and epoch-bound governance signature. The caller
    /// must keep isolation and finish independent witness reconciliation.
    pub(super) async fn reconcile_pending_witnessed_fenced_submission(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        source: &RollbackSourceWriter,
        reservation: &ReservedWitnessIntent,
    ) -> Result<AtomicFencedCommitReceipt, FencedCommitReconcileError> {
        if self.rollback_witness_pin
            != Some((*reservation.witness_fingerprint(), *reservation.root_key()))
            || reservation.signed().transition.operation_id() != plan.batch_id()
        {
            return Err(FencedCommitReconcileError::Conflict);
        }
        let (fence, atomic) = self
            .reconcile_fenced_inner(
                trusted,
                plan,
                UNIFIED_GOVERNANCE_BATCH_PATH,
                AtomicReconcile::Pending(source, reservation),
            )
            .await?;
        Ok(AtomicFencedCommitReceipt {
            fence,
            atomic: atomic.ok_or(FencedCommitReconcileError::Unknown)?,
        })
    }

    async fn reconcile_fenced_inner(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
        plan: &FencePlan,
        expected_path: &str,
        mode: AtomicReconcile<'_>,
    ) -> Result<
        (CommittedFenceReceipt, Option<AtomicGovernanceObservation>),
        FencedCommitReconcileError,
    > {
        use FencedCommitReconcileError as Error;
        if trusted.instance_id != self.instance_id
            || trusted.authority_digest != self.authority_digest
            || trusted.request().gateway().context().path_and_query != expected_path
            || Instant::now() >= trusted.gateway_deadline
            || FencePlan::prepare(trusted.request().batch(), plan.membership().clone())
                .map_err(|_| Error::Conflict)?
                != *plan
            || !self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|v| v.matches_membership(plan.membership()))
        {
            return Err(Error::Conflict);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.limits.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let result =
                async {
                    let mut session = lock_access_session_candidate(
                        &mut tx,
                        &self.database,
                        trusted.request().gateway(),
                        trusted.request().gateway().context().issued_at_ms / 1_000,
                        self.limits.timeout,
                    )
                    .await
                    .map_err(|_| Error::Unknown)?;
                    let mut actor = session
                        .lock_current_actor_identity(&self.database, self.limits.timeout)
                        .await
                        .map_err(|_| Error::Unknown)?;
                    let mut witnessed_atomic = None;
                    let governance =
                        if let AtomicReconcile::Witnessed(recovered, keyset) = mode {
                            witnessed_atomic = Some(
                                observe_witnessed_atomic_governance_in_transaction(
                                    actor.transaction(),
                                    &self.database,
                                    recovered,
                                    keyset,
                                    self.limits.max_bindings,
                                    self.limits.timeout,
                                )
                                .await
                                .map_err(|_| Error::Unknown)?,
                            );
                            let key: Vec<u8> = sqlx::query_scalar(
                        "SELECT key_id FROM unified_auth_witnessed_governance WHERE batch_id=?",
                    ).bind(plan.batch_id().as_bytes().as_slice())
                        .fetch_one(&mut **actor.transaction()).await.map_err(|_| Error::Unknown)?;
                            let key_id: [u8; 32] = key.try_into().map_err(|_| Error::Unknown)?;
                            let key = keyset.keys().record(&key_id).ok_or(Error::Unknown)?;
                            UnifiedGovernanceAdmissionVerifier::new(
                                self.database.clone(),
                                *key.public_key(),
                            )
                            .map_err(|_| Error::Unknown)?
                        } else {
                            self.governance_admission_verifier()
                                .map_err(|_| Error::Unknown)?
                        };
                    let verifier = self
                        .governance_fence_verifier
                        .as_ref()
                        .ok_or(Error::Conflict)?;
                    let receipt = reconcile_published_fence_in_transaction(
                        actor.transaction(),
                        &self.database,
                        plan,
                        &trusted.request().gateway().context().body_digest,
                        trusted.request().batch(),
                        astral_db::unified_governance_fence::GovernanceFenceVerifiers::new(
                            verifier,
                            &governance,
                        ),
                        self.limits.timeout,
                    )
                    .await
                    .map_err(|_| Error::Unknown)?;
                    if receipt.ledger().admission().material.actor != actor.actor()
                        || Instant::now() >= trusted.gateway_deadline
                    {
                        return Err(Error::Unknown);
                    }
                    if matches!(mode, AtomicReconcile::Historical) {
                        let (created_at, published_at) =
                            receipt.publication_times().ok_or(Error::Unknown)?;
                        super::governance_recovery::verify_notice_history(
                            actor.transaction(),
                            plan,
                            created_at,
                            published_at,
                            governance.pinned_key(),
                        )
                        .await
                        .map_err(|_| Error::Unknown)?;
                        let scopes = receipt
                            .signed_scopes_in_transaction(
                                actor.transaction(),
                                &self.database,
                                &governance,
                                self.limits.timeout,
                            )
                            .await
                            .map_err(|_| Error::Unknown)?;
                        super::governance_recovery::verify_anchored_current(
                            self,
                            actor.transaction(),
                            &governance,
                            scopes,
                            false,
                            // A gateway validity window can exceed the DB read budget.
                            trusted.gateway_deadline.min(started + self.limits.timeout),
                        )
                        .await
                        .map_err(|_| Error::Unknown)?;
                    }
                    let atomic = if let AtomicReconcile::Pending(source, reservation) = mode {
                        Some(
                            observe_pending_witnessed_atomic_governance_in_transaction(
                                actor.transaction(),
                                &self.database,
                                source,
                                reservation,
                                self.limits.max_bindings,
                                self.limits.timeout,
                            )
                            .await
                            .map_err(|_| Error::Unknown)?,
                        )
                    } else if matches!(mode, AtomicReconcile::Current) {
                        Some(
                            observe_atomic_governance_in_transaction(
                                actor.transaction(),
                                &self.database,
                                &governance,
                                plan.batch_id(),
                                plan.batch_digest(),
                                self.limits.max_bindings,
                                self.limits.timeout,
                            )
                            .await
                            .map_err(|_| Error::Unknown)?,
                        )
                    } else {
                        witnessed_atomic
                    };
                    if Instant::now() >= trusted.gateway_deadline {
                        return Err(Error::Unknown);
                    }
                    Ok((receipt, atomic))
                }
                .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            result
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_governance_fenced_commit_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_fenced_commit_reconcile_total", "outcome" => if result.is_ok() { "verified" } else { "unknown" }).increment(1);
        if Instant::now() >= trusted.gateway_deadline {
            return Err(Error::Unknown);
        }
        result
    }
}
