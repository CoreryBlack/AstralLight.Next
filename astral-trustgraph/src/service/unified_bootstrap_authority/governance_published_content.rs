//! Verify the exact current signed source scopes under the local publication fence.
//!
//! This does not issue APPLIED, release a scope, or prove deployment-wide
//! writer coverage. The stable commitment binds only the signed affected scopes.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_db::unified_atomic_commit::AtomicScopeCurrentObservation;
use astral_db::unified_content_mirror::{
    capture_session_plan_content, ContentMirrorLimits, SessionPlanContentObservation,
};
use astral_db::unified_governance_admission::UnifiedGovernanceAdmissionVerifier;
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::{
    AuthorizationId, FenceMembership, FencePlan, FenceScope, FenceScopes, GovernanceBatch,
    PublicationScope, PublicationScopeKind, SessionFenceMaterial,
};
use policy_engine::unified_request_fence::{
    LocalDrainEvidence, LocalRequestFence, LocalSessionDrainEvidence, LocalSessionFencePlan,
};
use sha2::{Digest, Sha256};
use sqlx::Connection;

use super::UnifiedBootstrapSelfAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FenceContentApplyError {
    #[error("the local content owner, plan or timeout conflicts")]
    Conflict,
    #[error("published content is unavailable or changed; keep the fence")]
    Unknown,
}

/// Limits for one local content capture and publication comparison.
#[derive(Clone, Copy)]
pub struct FenceContentBounds {
    pub(crate) limits: ContentMirrorLimits,
}
impl FenceContentBounds {
    pub fn new(limits: ContentMirrorLimits) -> Self {
        Self { limits }
    }
}

/// An equality observation of represented candidate bytes, never an APPLIED
/// acknowledgement, a serving permit or a proof of writer completeness.
pub struct FenceContentAppliedCandidate {
    installed: Vec<super::shared_rules::Installed>,
    signed_scopes: Vec<PublicationScope>,
    authority_instance: AuthorizationId,
    plan: FencePlan,
    notice_id: AuthorizationId,
    notice_digest: [u8; 32],
    local: LocalDrainEvidence,
    content_commitment: [u8; 32],
    deadline: Instant,
}
impl FenceContentAppliedCandidate {
    pub fn notice_id(&self) -> AuthorizationId {
        self.notice_id
    }
    pub fn notice_digest(&self) -> &[u8; 32] {
        &self.notice_digest
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        self.plan.digest()
    }

    /// Checks local fence continuity only; it does not reread the writer.
    pub fn is_locally_current(&self, authority: &UnifiedBootstrapSelfAuthority) -> bool {
        self.is_current_with_drain(authority, &self.local)
    }

    /// The final release may use a new local drain for the identical boot,
    /// plan, attempt and node generation. It cannot renew the content proof.
    pub(in crate::service) fn is_current_with_drain(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        drain: &LocalDrainEvidence,
    ) -> bool {
        authority.instance_id == self.authority_instance
            && drain.digest() == self.local.digest()
            && self.installed.iter().all(|entry| entry.current())
            && Instant::now() < self.deadline
            && authority
                .local_request_fence
                .as_ref()
                .is_some_and(|fence| fence.recheck_drain_evidence(drain, &self.plan).is_ok())
    }

    /// Re-read the exact signed set after waiting for peers. The caller
    /// brackets this with witnesses and authenticated notice / APPLIED checks.
    /// Do not apply the same delta twice or issue a fresh content deadline.
    pub(in crate::service) async fn recheck_installed_scopes(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
        drain: &LocalDrainEvidence,
        expected: &[u8; 32],
    ) -> Result<(), FenceContentApplyError> {
        use FenceContentApplyError as Error;
        if &self.content_commitment != expected || !self.is_current_with_drain(authority, drain) {
            return Err(Error::Unknown);
        }
        let verifier = authority
            .governance_admission_verifier()
            .map_err(|_| Error::Conflict)?;
        let mut connection = authority.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| Error::Unknown)?;
        let current = authority
            .read_current_publication_scopes(
                &mut connection,
                &verifier,
                &self.signed_scopes,
                self.deadline,
            )
            .await?;
        drop(connection);
        if current_scope_commitment(&self.plan, &current, Some(self.plan.batch_id()))? != *expected
            || Instant::now() >= self.deadline
            || !self.installed.iter().all(|entry| entry.current())
        {
            return Err(Error::Unknown);
        }
        Ok(())
    }

    pub(crate) fn content_commitment(
        &self,
        authority: &UnifiedBootstrapSelfAuthority,
    ) -> Option<[u8; 32]> {
        if !self.is_locally_current(authority) {
            return None;
        }
        self.is_locally_current(authority)
            .then_some(self.content_commitment)
    }
}

impl UnifiedBootstrapSelfAuthority {
    pub(crate) fn matches_publication_node(
        &self,
        fence: &Arc<LocalRequestFence>,
        database: &[u8; 32],
        membership: &FenceMembership,
        governance_key: &[u8; 32],
    ) -> bool {
        self.local_request_fence
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, fence))
            && self.database.fingerprint() == *database
            && self.signer.verifying_key().to_bytes() == *governance_key
            && self
                .governance_fence_verifier
                .as_ref()
                .is_some_and(|verifier| verifier.matches_membership(membership))
    }

    /// Reconcile PUBLISHED and CAS-install its verified scope delta over a
    /// live, checked base. Recheck the batch's signed scope chains
    /// against its installed heads, then recheck publication and the local
    /// fence. The fence remains installed throughout and after this operation.
    pub async fn apply_fence_publication_content(
        &self,
        plan: &FencePlan,
        batch: &GovernanceBatch,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<FenceContentAppliedCandidate, FenceContentApplyError> {
        self.apply_fence_publication_content_inner(
            plan,
            Some(batch),
            request_digest,
            context,
            bounds,
            timeout,
        )
        .await
    }

    /// Apply the same scope delta from a signed published
    /// ledger and notice, without retaining the original governance batch.
    pub async fn apply_recovered_fence_publication_content(
        &self,
        plan: &FencePlan,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<FenceContentAppliedCandidate, FenceContentApplyError> {
        self.apply_fence_publication_content_inner(
            plan,
            None,
            request_digest,
            context,
            bounds,
            timeout,
        )
        .await
    }

    /// Compare and CAS-install the full candidate image for one exact session
    /// publication, then bind its durable session target rows. The caller must
    /// keep the node fence installed and independently reconcile APPLIED.
    pub(crate) async fn apply_session_published_content(
        &self,
        material: &SessionFenceMaterial,
        local: &LocalSessionDrainEvidence,
        _notice_id: AuthorizationId,
        _notice_digest: &[u8; 32],
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<SessionPlanContentObservation, FenceContentApplyError> {
        use FenceContentApplyError as Error;
        let FenceContentBounds { limits } = bounds;
        let started = Instant::now();
        if timeout.is_zero() || timeout > Duration::from_secs(30) || timeout > self.limits.timeout {
            return Err(Error::Conflict);
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let local_plan =
            LocalSessionFencePlan::from_material(material).map_err(|_| Error::Conflict)?;
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Conflict)?;
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|value| !value.is_zero())
                .ok_or(Error::Unknown)
        };
        let result = tokio::time::timeout(timeout, async {
            fence
                .recheck_session_drain_evidence(local, &local_plan)
                .map_err(|_| Error::Unknown)?;
            let content = capture_session_plan_content(
                &self.pool,
                &self.database,
                material,
                limits,
                remaining()?,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            fence
                .recheck_session_drain_evidence(local, &local_plan)
                .map_err(|_| Error::Unknown)?;
            if !content.is_current(material) || Instant::now() >= deadline {
                return Err(Error::Unknown);
            }
            Ok(content)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_session_published_content_apply_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_session_published_content_apply_total", "outcome" => if result.is_ok() { "compared" } else { "unavailable" }).increment(1);
        result
    }

    async fn publication_identity(
        &self,
        plan: &FencePlan,
        batch: Option<&GovernanceBatch>,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
    ) -> Result<
        (
            AuthorizationId,
            [u8; 32],
            Vec<astral_types::unified_authorization::SignedRuleDelta>,
        ),
        FenceContentApplyError,
    > {
        let identity = match batch {
            Some(batch) => {
                let receipt = self
                    .reconcile_fence_published(plan, batch, request_digest, context)
                    .await
                    .map_err(|_| FenceContentApplyError::Unknown)?;
                (receipt.message_id(), *receipt.wire_digest(), receipt.deltas)
            }
            None => {
                let receipt = self
                    .recover_fence_published(plan, request_digest, context)
                    .await
                    .map_err(|_| FenceContentApplyError::Unknown)?;
                (receipt.message_id(), *receipt.wire_digest(), receipt.deltas)
            }
        };
        Ok(identity)
    }

    // Both initial application and post-peer comparison read only the signed
    // affected scopes. Use a stable snapshot and the existing metadata path
    // for verified resident rules. Do not retain a connection across peer I/O.
    async fn read_current_publication_scopes(
        &self,
        connection: &mut sqlx::MySqlConnection,
        verifier: &UnifiedGovernanceAdmissionVerifier,
        scopes: &[PublicationScope],
        deadline: Instant,
    ) -> Result<Vec<AtomicScopeCurrentObservation>, FenceContentApplyError> {
        use FenceContentApplyError as Error;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| Error::Unknown)?;
        let checked = super::governance_recovery::verify_anchored_current(
            self,
            &mut tx,
            verifier,
            scopes.iter().copied(),
            true,
            deadline,
        )
        .await;
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        checked.map_err(|error| {
            tracing::error!(?error, "governance current scope proof failed");
            Error::Unknown
        })
    }

    async fn apply_fence_publication_content_inner(
        &self,
        plan: &FencePlan,
        batch: Option<&GovernanceBatch>,
        request_digest: &[u8; 32],
        context: &SessionFenceContext,
        bounds: FenceContentBounds,
        timeout: Duration,
    ) -> Result<FenceContentAppliedCandidate, FenceContentApplyError> {
        use FenceContentApplyError as Error;
        let _ = bounds;
        if timeout.is_zero() || timeout > Duration::from_secs(30) || timeout > self.limits.timeout {
            return Err(Error::Conflict);
        }
        if let Some(batch) = batch {
            if FencePlan::prepare(batch, plan.membership().clone()).map_err(|_| Error::Conflict)?
                != *plan
            {
                return Err(Error::Conflict);
            }
        }
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let verifier = self
            .governance_admission_verifier()
            .map_err(|_| Error::Conflict)?;
        let started = Instant::now();
        let deadline = started.checked_add(timeout).ok_or(Error::Conflict)?;
        self.check_rollback_witness()
            .await
            .map_err(|_| Error::Unknown)?;
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|v| !v.is_zero())
                .ok_or(Error::Unknown)
        };
        let result = tokio::time::timeout(timeout, async {
            let local = fence.drain_active_plan(plan).map_err(|_| Error::Unknown)?;
            let (first_id, first_digest, _) = self
                .publication_identity(plan, batch, request_digest, context)
                .await
                .inspect_err(|error| {
                    tracing::error!(?error, "governance publication identity failed")
                })?;
            fence
                .recheck_drain_evidence(&local, plan)
                .map_err(|_| Error::Unknown)?;
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            // The ledger verifier takes row locks with SELECT ... FOR UPDATE.
            // Keep this transaction mutation-free and roll it back below, but
            // MySQL cannot run those locking reads in a READ ONLY transaction.
            let mut tx = connection
                .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT")
                .await
                .map_err(|_| Error::Unknown)?;
            let fence_verifier = self
                .governance_fence_verifier
                .as_ref()
                .ok_or(Error::Conflict)?;
            let recovered =
                astral_db::unified_governance_fence::recover_published_fence_ledger_in_transaction(
                    &mut tx,
                    &self.database,
                    plan,
                    request_digest,
                    fence_verifier,
                    &verifier,
                    remaining()?,
                )
                .await
                .map_err(|_| Error::Unknown)?;
            let scopes = recovered
                .signed_scopes_in_transaction(&mut tx, &verifier)
                .await
                .map_err(|_| Error::Unknown)?;
            let signed_fence_scopes =
                FenceScopes::recover(scopes.iter().copied().map(|scope| match scope.kind {
                    PublicationScopeKind::CardBindings => FenceScope::Card {
                        tenant: scope.tenant_id,
                        card: scope.aggregate_id,
                    },
                    PublicationScopeKind::SharedRuleSet => FenceScope::SharedRuleSet {
                        rule_set: scope.aggregate_id,
                    },
                }))
                .map_err(|_| Error::Unknown)?;
            if signed_fence_scopes != *plan.scopes() {
                return Err(Error::Unknown);
            }
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            let checked = self
                .read_current_publication_scopes(&mut connection, &verifier, &scopes, deadline)
                .await?;
            drop(connection);
            let content_commitment =
                current_scope_commitment(plan, &checked, Some(plan.batch_id()))?;
            let last = self
                .publication_identity(plan, batch, request_digest, context)
                .await
                .inspect_err(|error| {
                    tracing::error!(?error, "governance publication identity failed")
                })?;
            if (first_id, first_digest) != (last.0, last.1)
                || fence.recheck_drain_evidence(&local, plan).is_err()
                || Instant::now() >= deadline
            {
                return Err(Error::Unknown);
            }
            // All database reads have finished. Keep the exact local drain
            // through lock acquisition and the in-place install. A failed
            // post-check leaves the fence held and replay is idempotent.
            self.check_rollback_witness()
                .await
                .map_err(|_| Error::Unknown)?;
            let installed = self
                .shared_rules
                .install(
                    checked,
                    last.2,
                    super::shared_rules::InstallMode::Publish,
                    deadline,
                    || fence.recheck_drain_evidence(&local, plan).is_ok(),
                )
                .await?;
            let candidate = FenceContentAppliedCandidate {
                installed,
                signed_scopes: scopes,
                authority_instance: self.instance_id,
                plan: plan.clone(),
                notice_id: last.0,
                notice_digest: last.1,
                local,
                content_commitment,
                deadline,
            };
            Ok(candidate)
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        if result.is_ok() && self.check_rollback_witness().await.is_err() {
            return Err(Error::Unknown);
        }
        if result
            .as_ref()
            .is_ok_and(|candidate| !candidate.is_locally_current(self))
        {
            return Err(Error::Unknown);
        }
        metrics::histogram!("astral_unified_governance_published_content_apply_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_governance_published_content_apply_total", "outcome" => if result.is_ok() { "compared" } else { "unavailable" }).increment(1);
        result
    }
}

/// Bind a plan's exact scopes to their current signed source heads.
/// `expected_current_batch` is required for a fresh APPLIED comparison. During
/// recovery, a later active batch may already own the current head for a scope;
/// the recovery caller verifies every active batch and this commitment includes
/// the observed current batch identity.
pub(super) fn current_scope_commitment(
    plan: &FencePlan,
    checked: &[astral_db::unified_atomic_commit::AtomicScopeCurrentObservation],
    expected_current_batch: Option<AuthorizationId>,
) -> Result<[u8; 32], FenceContentApplyError> {
    use FenceContentApplyError as Error;
    if checked.len() != plan.scopes().items().len() || checked.is_empty() {
        return Err(Error::Unknown);
    }
    let checked_scopes = FenceScopes::recover(checked.iter().map(|item| {
        let scope = item.scope();
        match scope.kind {
            PublicationScopeKind::CardBindings => FenceScope::Card {
                tenant: scope.tenant_id,
                card: scope.aggregate_id,
            },
            PublicationScopeKind::SharedRuleSet => FenceScope::SharedRuleSet {
                rule_set: scope.aggregate_id,
            },
        }
    }))
    .map_err(|_| Error::Unknown)?;
    if checked_scopes != *plan.scopes() {
        return Err(Error::Unknown);
    }
    let mut ordered = checked.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|item| {
        let scope = item.scope();
        let kind = match scope.kind {
            PublicationScopeKind::CardBindings => 1_u8,
            PublicationScopeKind::SharedRuleSet => 2_u8,
        };
        (kind, scope.tenant_id, scope.aggregate_id)
    });
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance-current-source-proof/1\0");
    hash.update(plan.membership().database_fingerprint());
    hash.update(plan.batch_id().as_bytes());
    hash.update(plan.batch_digest());
    hash.update(plan.digest());
    hash.update((ordered.len() as u32).to_be_bytes());
    for item in ordered {
        let scope: PublicationScope = item.scope();
        let kind = match scope.kind {
            PublicationScopeKind::CardBindings => 1_u8,
            PublicationScopeKind::SharedRuleSet => 2_u8,
        };
        if expected_current_batch.is_some_and(|expected| item.batch_id() != Some(expected)) {
            tracing::error!(
                batch_id = %plan.batch_id(),
                expected_current_batch = ?expected_current_batch,
                current_batch_id = ?item.batch_id(),
                "current-scope head does not match the expected governance batch"
            );
            return Err(Error::Unknown);
        }
        if expected_current_batch.is_none() && item.batch_id() != Some(plan.batch_id()) {
            tracing::info!(
                plan_batch_id = %plan.batch_id(),
                current_batch_id = ?item.batch_id(),
                "recovery scope is currently anchored by another verified batch"
            );
        }
        hash.update([kind]);
        hash.update(scope.tenant_id.as_bytes());
        hash.update(scope.aggregate_id.as_bytes());
        match item.batch_id() {
            Some(batch_id) => {
                hash.update([1]);
                hash.update(batch_id.as_bytes());
            }
            None => hash.update([0]),
        }
        hash.update(item.publication_revision().to_be_bytes());
        hash.update(item.generation().to_be_bytes());
        hash.update(item.artifact_hash());
        hash.update(item.commitment_hash());
    }
    Ok(hash.finalize().into())
}
