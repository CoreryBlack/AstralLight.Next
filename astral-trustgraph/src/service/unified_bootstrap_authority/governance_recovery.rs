//! Bind a node's isolated content observation to two locked barrier snapshots.
//!
//! This remains an observation: it never changes durable membership or clears
//! isolation, and it cannot prove complete writer or deployment coverage.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use astral_db::unified_governance_fence::{
    lock_active_fence_snapshot, recover_committed_fence_ledger_in_transaction,
    recover_published_fence_ledger_in_transaction, relock_unchanged_active_fence_snapshot,
    relock_unchanged_preparing_fence_snapshot, ActiveFencePhase, ActiveFenceSnapshotStamp,
    FenceNodeState, LockedActiveFenceSnapshot, LockedPreparingFenceSnapshot,
    PreparingFenceSnapshotStamp,
};
use astral_types::unified_authorization::{AuthorizationId, FenceMembership, FencePlan};
use policy_engine::unified_request_fence::{LocalRecoveryCheckpoint, LocalRequestFence};
use sqlx::{MySql, Transaction};

use super::governance_published::{
    recover_prepare_context_in_transaction, verify_notice_in_transaction,
};
use super::{UnifiedBootstrapSelfAuthority, UnifiedGovernanceReconcileError as Error};
use crate::service::unified_governance_fence_node::{
    GovernanceFenceNode, GovernanceFenceNodeOwnership, GovernanceFenceNodeWorker,
    GovernanceFenceOwnershipObservation, NodeSubscriptionObservation, RecoveredNodeFenceSet,
};
use astral_db::unified_governance_fence::{RecoveredPreparingAcksReceipt, RecoveryFenceSetReceipt};
use astral_mq::unified_governance_fence::GovernanceFenceNoticePhase;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Captured while the first verified barrier transaction remains locked.
pub struct FencedRecoveryBoundary {
    stamp: RecoveryStamp,
    checkpoint: LocalRecoveryCheckpoint,
    authority_instance: AuthorizationId,
    node_id: AuthorizationId,
    incarnation_id: AuthorizationId,
    node_generation: u64,
    deadline: Instant,
    membership: Option<FenceMembership>,
}

enum RecoveryStamp {
    Preparing(PreparingFenceSnapshotStamp),
    Active(ActiveFenceSnapshotStamp),
}

/// A bounded proof over signed active scopes captured after a boundary exists.
pub struct FencedRecoveryComparison {
    installed: Vec<super::shared_rules::Installed>,
    boundary: FencedRecoveryBoundary,
    content_commitment: [u8; 32],
    capture_started_at: Instant,
}

/// Holds the second set of database locks and borrows the exact local owners.
/// It is not a node-admission proof; the database can still be modified by
/// writers that do not participate in the cluster revision protocol.
pub struct LockedRecoveryComparison<'a, 'db> {
    snapshot: RecoverySnapshot<'a, 'db>,
    comparison: &'a FencedRecoveryComparison,
    fence: &'a LocalRequestFence,
    authority: &'a UnifiedBootstrapSelfAuthority,
}

/// Both observations held under the same writer locks. This is still only a
/// candidate: omitted content families and writer/ingress coverage are not
/// proved, and dropping this value never changes membership or isolation.
pub struct LockedCandidateNodeRecovery<'c, 'a, 'db> {
    comparison: &'c LockedRecoveryComparison<'a, 'db>,
    node: &'c GovernanceFenceNode,
    observed: &'c RecoveredNodeFenceSet,
    receipt: RecoveryFenceSetReceipt,
    preparing_receipt: Option<RecoveredPreparingAcksReceipt>,
    content_commitment: [u8; 32],
    advanced_count: usize,
    completed: Vec<(AuthorizationId, [u8; 32])>,
    replacements: Vec<(AuthorizationId, [u8; 32])>,
}

impl LockedCandidateNodeRecovery<'_, '_, '_> {
    pub fn operation_id(&self) -> AuthorizationId {
        self.receipt.operation_id()
    }
    pub fn content_commitment(&self) -> &[u8; 32] {
        &self.content_commitment
    }
    pub fn preparing_ack_count(&self) -> usize {
        self.preparing_receipt
            .as_ref()
            .map_or(0, |receipt| receipt.count())
    }
    pub fn advanced_count(&self) -> usize {
        self.advanced_count
    }

    pub fn is_current(&self) -> bool {
        self.comparison.is_current()
            && self.comparison.content_commitment() == Some(self.content_commitment)
            && self.comparison.active_snapshot().is_some_and(|snapshot| {
                let expected = snapshot
                    .plans()
                    .iter()
                    .filter(|item| {
                        item.phase()
                            == astral_db::unified_governance_fence::ActiveFencePhase::Preparing
                    })
                    .count();
                self.preparing_ack_count() == expected
                    && self.advanced_count
                        == snapshot
                            .plans()
                            .iter()
                            .filter(|item| item.phase() != ActiveFencePhase::Preparing)
                            .count()
                    && self.preparing_receipt.as_ref().is_none_or(|receipt| {
                        receipt.operation_id() == self.receipt.operation_id()
                            && receipt.node_id() == self.observed.signed_set().material.node_id
                    })
                    && self
                        .node
                        .recovered_fences_are_current(self.observed, snapshot)
            })
    }

    /// Test-only unowned candidate lease while both locked observations remain
    /// current. It does not set READY or clear isolation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_candidate_service_lease(&self, valid_for: Duration) -> Result<(), Error> {
        if !self.is_current() {
            return Err(Error::Unknown);
        }
        self.comparison.install_candidate_service_lease_inner(
            self.comparison.comparison.capture_started_at,
            valid_for,
        )?;
        if !self.is_current() {
            let _ = self.comparison.fence.isolate();
            return Err(Error::Unknown);
        }
        Ok(())
    }

    /// Bind the candidate deadline to a fresh session-ownership observation
    /// after content and barrier verification. The capture started before the
    /// observation, so a successor's full previous-owner wait also covers this
    /// deadline. This does not mark READY or prove complete writer, ingress,
    /// in-flight-effect or failover coverage.
    pub fn install_owned_candidate_service_lease(
        &self,
        ownership: &GovernanceFenceOwnershipObservation,
        valid_for: Duration,
    ) -> Result<(), Error> {
        let capture_precedes_ownership =
            self.comparison.comparison.capture_started_at <= ownership.observed_at();
        let ownership_is_current = ownership.is_current_for(self.node);
        let recovery_is_current = self.is_current();
        if !capture_precedes_ownership || !ownership_is_current || !recovery_is_current {
            tracing::error!(
                capture_precedes_ownership,
                ownership_is_current,
                recovery_is_current,
                "candidate recovery rejected before service lease installation"
            );
            return Err(Error::Unknown);
        }
        self.comparison
            .install_candidate_service_lease_inner(ownership.observed_at(), valid_for)?;
        let ownership_is_current = ownership.is_current_for(self.node);
        let recovery_is_current = self.is_current();
        if !ownership_is_current || !recovery_is_current {
            tracing::error!(
                ownership_is_current,
                recovery_is_current,
                "candidate recovery lost its verified owner after service lease installation"
            );
            let _ = self.comparison.fence.isolate();
            return Err(Error::Unknown);
        }
        Ok(())
    }

    /// Prepare the durable completion transition while the same exact recovery
    /// locks and content commitment remain current. It is not service.
    pub fn prepare_recovery_completion(
        &mut self,
        observed: &RecoveredNodeFenceSet,
    ) -> Result<crate::service::unified_governance_fence_node::PreparedNodeMemberTransition, Error>
    {
        if !self.is_current()
            || !self.node.recovered_fences_are_current(
                observed,
                self.comparison.active_snapshot().ok_or(Error::Conflict)?,
            )
        {
            return Err(Error::Unknown);
        }
        let checkpoint = self
            .comparison
            .fence
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        let content_commitment = *self.content_commitment();
        match &self.comparison.snapshot {
            RecoverySnapshot::Active(snapshot) => self.node.prepare_recovery_completion(
                snapshot,
                observed,
                &checkpoint,
                &content_commitment,
            ),
            RecoverySnapshot::Preparing(_) => Err(
                crate::service::unified_governance_fence_node::GovernanceFenceNodeError::Unknown,
            ),
        }
        .map_err(|_| Error::Unknown)
    }
}

enum RecoverySnapshot<'a, 'db> {
    Preparing(LockedPreparingFenceSnapshot<'a, 'db>),
    Active(LockedActiveFenceSnapshot<'a, 'db>),
}
impl RecoverySnapshot<'_, '_> {
    fn matches(&self, expected: &RecoveryStamp) -> bool {
        match (self, expected) {
            (Self::Preparing(snapshot), RecoveryStamp::Preparing(stamp)) => {
                snapshot.stamp() == *stamp
            }
            (Self::Active(snapshot), RecoveryStamp::Active(stamp)) => snapshot.stamp() == *stamp,
            _ => false,
        }
    }
}

#[derive(Default)]
struct RecoveryRules {
    items: BTreeMap<
        (AuthorizationId, AuthorizationId),
        astral_db::unified_atomic_commit::AtomicScopeCurrentObservation,
    >,
    rows: usize,
}

impl RecoveryRules {
    fn add(
        &mut self,
        checked: Vec<astral_db::unified_atomic_commit::AtomicScopeCurrentObservation>,
    ) -> Result<(), Error> {
        for item in checked {
            let scope = item.scope();
            if scope.kind
                != astral_types::unified_authorization::PublicationScopeKind::SharedRuleSet
            {
                continue;
            }
            let key = (scope.tenant_id, scope.aggregate_id);
            if let Some(previous) = self.items.get(&key) {
                if item.commitment_hash() != previous.commitment_hash()
                    || item.publication_revision() != previous.publication_revision()
                {
                    return Err(Error::Unknown);
                }
                continue;
            }
            self.rows += item.rule_count();
            if self.rows > 65_536 || self.items.len() >= super::shared_rules::MAX_SETS {
                return Err(Error::Unknown);
            }
            self.items.insert(key, item);
        }
        Ok(())
    }
}

struct AdvancedRecovery {
    count: usize,
    completed: Vec<(AuthorizationId, [u8; 32])>,
    replacements: Vec<(AuthorizationId, [u8; 32])>,
    content_commitment: [u8; 32],
}

pub(super) async fn verify_notice_history(
    tx: &mut Transaction<'_, MySql>,
    plan: &astral_types::unified_authorization::FencePlan,
    created_at: i64,
    published_at: i64,
    key: [u8; 32],
) -> Result<(), Error> {
    let context = recover_prepare_context_in_transaction(tx, plan, created_at)
        .await
        .map_err(|_| Error::Unknown)?;
    verify_notice_in_transaction(
        tx,
        plan,
        GovernanceFenceNoticePhase::Published,
        3,
        &context,
        published_at,
        Some(key),
    )
    .await
    .map_err(|_| Error::Unknown)?;

    Ok(())
}

pub(super) async fn verify_anchored_current(
    authority: &UnifiedBootstrapSelfAuthority,
    tx: &mut Transaction<'_, MySql>,
    governance: &astral_db::unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    scopes: impl IntoIterator<Item = astral_types::unified_authorization::PublicationScope>,
    incremental: bool,
    deadline: Instant,
) -> Result<Vec<astral_db::unified_atomic_commit::AtomicScopeCurrentObservation>, Error> {
    // Verify the current signed batch and source once per affected scope. The
    // high-level caller must hold distributed fences and bracket this read
    // with the independent rollback-witness check.
    let mut verified = Vec::new();
    for scope in scopes {
        use astral_types::unified_authorization::PublicationScopeKind;
        let key = super::scope_key(scope);
        let anchor = match authority.anchors.get(&key) {
            Some(pin) => pin.clone(),
            None if scope.kind == PublicationScopeKind::CardBindings => {
                astral_db::unified_publication::resolve_dynamic_card_bootstrap_in_transaction(
                    tx,
                    &authority.database,
                    scope,
                    governance.pinned_key(),
                )
                .await
                .map_err(|_| Error::Unknown)?
            }
            None => authority
                .resolve_rule_set_anchor_in_transaction(tx, scope)
                .await
                .map_err(|_| Error::Unknown)?,
        };
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Unknown)?;
        let observation = if incremental
            && (scope.kind == PublicationScopeKind::CardBindings
                || authority
                    .shared_rules
                    .has_base(scope)
                    .map_err(|_| Error::Unknown)?)
        {
            astral_db::unified_atomic_commit::verify_atomic_scope_metadata_in_transaction(
                tx,
                &authority.database,
                governance,
                &anchor,
                64,
                authority.limits.max_bindings,
                remaining,
            )
            .await
        } else {
            astral_db::unified_atomic_commit::verify_atomic_scope_current_in_transaction(
                tx,
                &authority.database,
                governance,
                &anchor,
                64,
                authority.limits.max_bindings,
                remaining,
            )
            .await
        }
        .map_err(|_| Error::Unknown)?;
        verified.push(observation);
    }

    Ok(verified)
}

/// Reconstruct historical committed facts while retaining the exact active
/// snapshot locks. A valid ledger or publication is not a node admission.
async fn verify_advanced_recovery(
    authority: &UnifiedBootstrapSelfAuthority,
    snapshot: &mut LockedActiveFenceSnapshot<'_, '_>,
    mut rules: Option<&mut RecoveryRules>,
    deadline: Instant,
) -> Result<AdvancedRecovery, Error> {
    let verifier = authority
        .governance_fence_verifier
        .as_ref()
        .ok_or(Error::Conflict)?;
    let governance = authority
        .governance_admission_verifier()
        .map_err(|_| Error::Unknown)?;
    if !verifier.matches_membership(snapshot.membership())
        || snapshot.governance_key() != &governance.pinned_key()
    {
        return Err(Error::Conflict);
    }
    let plans: Vec<_> = snapshot
        .plans()
        .iter()
        .filter(|item| item.phase() != ActiveFencePhase::Preparing)
        .map(|item| (item.phase(), item.plan().clone(), *item.request_digest()))
        .collect();
    let mut completed = Vec::new();
    let mut replacements = Vec::new();
    let mut scope_proofs = Vec::new();
    for (phase, plan, request_digest) in &plans {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(Error::Unknown)?;
        let tx = snapshot.transaction();
        match phase {
            ActiveFencePhase::Committed => {
                let ledger = recover_committed_fence_ledger_in_transaction(
                    &mut *tx,
                    &authority.database,
                    plan,
                    request_digest,
                    verifier,
                    &governance,
                    remaining,
                )
                .await
                .map_err(|error| {
                    tracing::error!(batch_id = %plan.batch_id(), ?error, "committed recovery ledger verification failed");
                    Error::Unknown
                })?;
                recover_prepare_context_in_transaction(&mut *tx, plan, ledger.created_at())
                    .await
                    .map_err(|error| {
                        tracing::error!(batch_id = %plan.batch_id(), ?error, "committed recovery context verification failed");
                        Error::Unknown
                    })?;
                let scopes = ledger
                    .signed_scopes_in_transaction(&mut *tx, &governance)
                    .await
                    .map_err(|error| {
                        tracing::error!(batch_id = %plan.batch_id(), ?error, "committed recovery signed-scope verification failed");
                        Error::Unknown
                    })?;
                check_recovery_scope_coverage(plan, &scopes).map_err(|error| {
                    tracing::error!(batch_id = %plan.batch_id(), ?error, "committed recovery scope coverage failed");
                    error
                })?;
                let checked = verify_anchored_current(
                    authority,
                    &mut *tx,
                    &governance,
                    scopes.iter().copied(), false,
                    deadline,
                )
                .await
                .map_err(|error| {
                    tracing::error!(batch_id = %plan.batch_id(), ?error, "committed recovery current-scope verification failed");
                    error
                })?;
                let commitment =
                    super::governance_published_content::current_scope_commitment(
                        plan, &checked, None,
                    )
                        .map_err(|error| {
                            tracing::error!(batch_id = %plan.batch_id(), ?error, "committed recovery current-scope commitment failed");
                            Error::Unknown
                        })?;
                if let Some(rules) = rules.as_deref_mut() {
                    rules.add(checked)?;
                }
                scope_proofs.push((plan.batch_id(), commitment));
            }
            ActiveFencePhase::Published => {
                let ledger = recover_published_fence_ledger_in_transaction(
                    &mut *tx,
                    &authority.database,
                    plan,
                    request_digest,
                    verifier,
                    &governance,
                    remaining,
                )
                .await
                .map_err(|error| {
                    tracing::error!(batch_id = %plan.batch_id(), ?error, "published recovery ledger verification failed");
                    Error::Unknown
                })?;
                verify_notice_history(
                    &mut *tx,
                    plan,
                    ledger.created_at(),
                    ledger.published_at(),
                    governance.pinned_key(),
                )
                .await?;
                let scopes = ledger
                    .signed_scopes_in_transaction(&mut *tx, &governance)
                    .await
                    .map_err(|error| {
                        tracing::error!(batch_id = %plan.batch_id(), ?error, "published recovery signed-scope verification failed");
                        Error::Unknown
                    })?;
                check_recovery_scope_coverage(plan, &scopes).map_err(|error| {
                    tracing::error!(batch_id = %plan.batch_id(), ?error, "published recovery scope coverage failed");
                    error
                })?;
                let checked = verify_anchored_current(
                    authority,
                    &mut *tx,
                    &governance,
                    scopes.iter().copied(), false,
                    deadline,
                )
                .await
                .map_err(|error| {
                    tracing::error!(batch_id = %plan.batch_id(), ?error, "published recovery current-scope verification failed");
                    error
                })?;
                let commitment =
                    super::governance_published_content::current_scope_commitment(
                        plan, &checked, None,
                    )
                        .map_err(|error| {
                            tracing::error!(batch_id = %plan.batch_id(), ?error, "published recovery current-scope commitment failed");
                            Error::Unknown
                        })?;
                if let Some(rules) = rules.as_deref_mut() {
                    rules.add(checked)?;
                }
                scope_proofs.push((plan.batch_id(), commitment));
                if ledger.all_historically_applied() {
                    completed.push((plan.batch_id(), *plan.batch_digest()));
                } else {
                    replacements.push((plan.batch_id(), *plan.batch_digest()));
                }
            }
            ActiveFencePhase::Preparing => return Err(Error::Unknown),
        }
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
    }
    scope_proofs.sort_by_key(|(batch_id, _)| *batch_id);
    let mut commitment = Sha256::new();
    commitment.update(b"astrallight/unified-active-recovery-current-scopes/1\0");
    commitment.update(authority.database.fingerprint());
    commitment.update(snapshot.membership().cluster_id().as_bytes());
    commitment.update(snapshot.membership().generation().get().to_be_bytes());
    commitment.update(snapshot.membership().digest());
    commitment.update(snapshot.revision().get().to_be_bytes());
    commitment.update(governance.pinned_key());
    commitment.update((snapshot.plans().len() as u32).to_be_bytes());
    for item in snapshot.plans() {
        commitment.update(item.plan().batch_id().as_bytes());
        commitment.update(item.plan().batch_digest());
        commitment.update(item.plan().digest());
        commitment.update(item.request_digest());
        commitment.update([match item.phase() {
            ActiveFencePhase::Preparing => 1,
            ActiveFencePhase::Committed => 2,
            ActiveFencePhase::Published => 3,
        }]);
    }
    commitment.update((scope_proofs.len() as u32).to_be_bytes());
    for (batch_id, proof) in scope_proofs {
        commitment.update(batch_id.as_bytes());
        commitment.update(proof);
    }
    snapshot
        .recheck_writer(&authority.database)
        .await
        .map_err(|_| Error::Unknown)?;
    if Instant::now() >= deadline {
        return Err(Error::Unknown);
    }
    Ok(AdvancedRecovery {
        count: plans.len(),
        completed,
        replacements,
        content_commitment: commitment.finalize().into(),
    })
}

fn check_recovery_scope_coverage(
    plan: &FencePlan,
    scopes: &[astral_types::unified_authorization::PublicationScope],
) -> Result<(), Error> {
    use astral_types::unified_authorization::{FenceScope, FenceScopes, PublicationScopeKind};
    let recovered = FenceScopes::recover(scopes.iter().copied().map(|scope| match scope.kind {
        PublicationScopeKind::CardBindings => FenceScope::Card {
            tenant: scope.tenant_id,
            card: scope.aggregate_id,
        },
        PublicationScopeKind::SharedRuleSet => FenceScope::SharedRuleSet {
            rule_set: scope.aggregate_id,
        },
    }))
    .map_err(|_| Error::Unknown)?;
    if recovered != *plan.scopes() {
        return Err(Error::Unknown);
    }
    Ok(())
}

impl<'a, 'db> LockedRecoveryComparison<'a, 'db> {
    fn active_snapshot(&self) -> Option<&LockedActiveFenceSnapshot<'a, 'db>> {
        match &self.snapshot {
            RecoverySnapshot::Active(snapshot) => Some(snapshot),
            _ => None,
        }
    }

    fn content_commitment(&self) -> Option<[u8; 32]> {
        self.is_current()
            .then_some(self.comparison.content_commitment)
    }

    /// Bind a verified durable recovery set and a content comparison to the
    /// same node, local fence, incarnation and still-locked active snapshot.
    /// The returned borrow retains these locks and cannot admit the node.
    pub async fn verify_candidate_node_recovery<'c>(
        &'c mut self,
        node: &'c GovernanceFenceNode,
        observed: &'c RecoveredNodeFenceSet,
        timeout: Duration,
    ) -> Result<LockedCandidateNodeRecovery<'c, 'a, 'db>, Error> {
        let started = Instant::now();
        let boundary = &self.comparison.boundary;
        let material = &observed.signed_set().material;
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || !node.owns_recovery_fence(self.fence)
            || material.node_id != boundary.node_id
            || material.incarnation_id != boundary.incarnation_id
            || material.node_generation.get() != boundary.node_generation
            || !self.is_current()
        {
            return Err(Error::Conflict);
        }
        let content_commitment = self.content_commitment().ok_or(Error::Unknown)?;
        let remaining = boundary
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(Error::Unknown)?
            .min(timeout);
        let (receipt, preparing_receipt) = match &mut self.snapshot {
            RecoverySnapshot::Active(snapshot) => node
                .read_recovered_fences_locked(observed, snapshot, remaining)
                .await
                .map_err(|_| Error::Unknown)?,
            RecoverySnapshot::Preparing(_) => return Err(Error::Conflict),
        };
        let advanced_deadline = started
            .checked_add(timeout)
            .ok_or(Error::Conflict)?
            .min(self.comparison.boundary.deadline);
        let advanced = match &mut self.snapshot {
            RecoverySnapshot::Active(snapshot) => tokio::time::timeout_at(
                tokio::time::Instant::from_std(advanced_deadline),
                verify_advanced_recovery(self.authority, snapshot, None, advanced_deadline),
            )
            .await
            .map_err(|_| Error::Unknown)??,
            RecoverySnapshot::Preparing(_) => return Err(Error::Conflict),
        };
        if !self.is_current()
            || self.content_commitment() != Some(content_commitment)
            || advanced.content_commitment != content_commitment
        {
            return Err(Error::Unknown);
        }
        metrics::histogram!("astral_unified_candidate_node_recovery_verify_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_candidate_node_recovery_verify_total").increment(1);
        Ok(LockedCandidateNodeRecovery {
            comparison: self,
            node,
            observed,
            receipt,
            preparing_receipt,
            content_commitment,
            advanced_count: advanced.count,
            completed: advanced.completed,
            replacements: advanced.replacements,
        })
    }
    pub fn is_current(&self) -> bool {
        Instant::now() < self.comparison.boundary.deadline
            && self
                .comparison
                .installed
                .iter()
                .all(|entry| entry.current())
            && self
                .fence
                .recovery_checkpoint_is_current(&self.comparison.boundary.checkpoint)
            && self
                .fence
                .recovery_requests_drained(&self.comparison.boundary.checkpoint)
                .unwrap_or(false)
            && self.snapshot.matches(&self.comparison.boundary.stamp)
            && Instant::now() < self.comparison.boundary.deadline
    }

    /// Test-only unowned candidate deadline. It never changes durable
    /// membership or clears isolation and is not an admission capability.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_candidate_service_lease(&self, valid_for: Duration) -> Result<(), Error> {
        self.install_candidate_service_lease_inner(self.comparison.capture_started_at, valid_for)
    }

    fn install_candidate_service_lease_inner(
        &self,
        observed_at: Instant,
        valid_for: Duration,
    ) -> Result<(), Error> {
        let started = Instant::now();
        if !self.is_current() {
            tracing::error!(
                boundary_current = Instant::now() < self.comparison.boundary.deadline,
                checkpoint_current = self
                    .fence
                    .recovery_checkpoint_is_current(&self.comparison.boundary.checkpoint),
                requests_drained = self
                    .fence
                    .recovery_requests_drained(&self.comparison.boundary.checkpoint)
                    .unwrap_or(false),
                barrier_current = self.snapshot.matches(&self.comparison.boundary.stamp),
                "candidate recovery preconditions changed before service lease installation"
            );
            return Err(Error::Unknown);
        }
        if let Err(error) = self.fence.install_recovery_service_lease(
            &self.comparison.boundary.checkpoint,
            observed_at,
            valid_for,
        ) {
            tracing::error!(
                ?error,
                "candidate recovery service lease installation was rejected"
            );
            return Err(Error::Unknown);
        }
        if !self.is_current() {
            tracing::error!(
                boundary_current = Instant::now() < self.comparison.boundary.deadline,
                checkpoint_current = self
                    .fence
                    .recovery_checkpoint_is_current(&self.comparison.boundary.checkpoint),
                requests_drained = self
                    .fence
                    .recovery_requests_drained(&self.comparison.boundary.checkpoint)
                    .unwrap_or(false),
                barrier_current = self.snapshot.matches(&self.comparison.boundary.stamp),
                "candidate recovery changed while installing its service lease"
            );
            // The candidate was installed, so invalidate its checkpoint even
            // if the lock boundary changed concurrently.
            let _ = self.fence.isolate();
            return Err(Error::Unknown);
        }
        metrics::histogram!("astral_unified_recovery_candidate_lease_install_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_recovery_candidate_lease_install_total").increment(1);
        Ok(())
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Restore the observed deny-only plans and bind the exact recovering node
    /// incarnation. Node identity comes from deployment ownership, not a request.
    pub fn begin_fenced_recovery(
        &self,
        snapshot: &LockedPreparingFenceSnapshot<'_, '_>,
        node_id: AuthorizationId,
        incarnation_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<FencedRecoveryBoundary, Error> {
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || node_id.as_bytes() == &[0; 16]
            || incarnation_id.as_bytes() == &[0; 16]
        {
            return Err(Error::Conflict);
        }
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Conflict)?;
        let node = snapshot
            .nodes()
            .iter()
            .find(|node| node.node_id() == node_id)
            .ok_or(Error::Conflict)?;
        if node.state() != FenceNodeState::Recovering
            || node.incarnation_id() != Some(incarnation_id)
        {
            return Err(Error::Conflict);
        }
        self.restore_local_preparing_fences(snapshot)?;
        let checkpoint = self
            .local_request_fence
            .as_ref()
            .ok_or(Error::Conflict)?
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        Ok(FencedRecoveryBoundary {
            stamp: RecoveryStamp::Preparing(snapshot.stamp()),
            checkpoint,
            authority_instance: self.instance_id,
            node_id,
            incarnation_id,
            node_generation: node.generation(),
            deadline,
            membership: None,
        })
    }

    /// Restore every active plan under the first locked recovery boundary.
    /// Advanced source state is verified by bounded current-scope reads later.
    pub fn begin_active_fenced_recovery(
        &self,
        snapshot: &LockedActiveFenceSnapshot<'_, '_>,
        node_id: AuthorizationId,
        incarnation_id: AuthorizationId,
        timeout: Duration,
    ) -> Result<FencedRecoveryBoundary, Error> {
        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || node_id.as_bytes() == &[0; 16]
            || incarnation_id.as_bytes() == &[0; 16]
        {
            return Err(Error::Conflict);
        }
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Conflict)?;
        let node = snapshot
            .nodes()
            .iter()
            .find(|node| node.node_id() == node_id)
            .ok_or(Error::Conflict)?;
        if node.state() != FenceNodeState::Recovering
            || node.incarnation_id() != Some(incarnation_id)
        {
            return Err(Error::Conflict);
        }
        self.restore_local_active_fences(snapshot)?;
        let checkpoint = self
            .local_request_fence
            .as_ref()
            .ok_or(Error::Conflict)?
            .recovery_checkpoint()
            .map_err(|_| Error::Unknown)?;
        if Instant::now() >= deadline {
            return Err(Error::Unknown);
        }
        Ok(FencedRecoveryBoundary {
            stamp: RecoveryStamp::Active(snapshot.stamp()),
            checkpoint,
            authority_instance: self.instance_id,
            node_id,
            incarnation_id,
            node_generation: node.generation(),
            deadline,
            membership: Some(snapshot.membership().clone()),
        })
    }

    /// Verify only the signed scopes selected by the active barrier. This
    /// replaces the former database-wide startup capture with bounded reads
    /// whose work follows the active plans and their current scope contents.
    pub async fn capture_fenced_recovery_proof(
        &self,
        boundary: FencedRecoveryBoundary,
    ) -> Result<FencedRecoveryComparison, Error> {
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        if boundary.authority_instance != self.instance_id
            || !fence.recovery_checkpoint_is_current(&boundary.checkpoint)
            || !fence
                .recovery_requests_drained(&boundary.checkpoint)
                .map_err(|_| Error::Unknown)?
        {
            return Err(Error::Conflict);
        }
        self.check_rollback_witness()
            .await
            .map_err(|_| Error::Unknown)?;
        let capture_started_at = Instant::now();
        let mut rules = RecoveryRules::default();
        let content_commitment = match &boundary.stamp {
            RecoveryStamp::Preparing(_) => {
                let mut hash = Sha256::new();
                hash.update(b"astrallight/unified-preparing-recovery-boundary/1\0");
                hash.update(self.database.fingerprint());
                hash.update(boundary.node_id.as_bytes());
                hash.update(boundary.incarnation_id.as_bytes());
                hash.update(boundary.node_generation.to_be_bytes());
                hash.update(
                    boundary
                        .checkpoint
                        .next_local_generation()
                        .map_err(|_| Error::Unknown)?
                        .to_be_bytes(),
                );
                hash.finalize().into()
            }
            RecoveryStamp::Active(expected) => {
                let membership = boundary.membership.as_ref().ok_or(Error::Conflict)?;
                let verifier = self
                    .governance_fence_verifier
                    .as_ref()
                    .ok_or(Error::Conflict)?;
                let governance = self
                    .governance_admission_verifier()
                    .map_err(|_| Error::Unknown)?;
                if !verifier.matches_membership(membership) {
                    return Err(Error::Conflict);
                }
                let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
                let result = async {
                    let remaining = boundary
                        .deadline
                        .checked_duration_since(Instant::now())
                        .filter(|value| !value.is_zero())
                        .ok_or(Error::Unknown)?;
                    let mut snapshot = lock_active_fence_snapshot(
                        &mut tx,
                        &self.database,
                        membership,
                        verifier,
                        &governance,
                        remaining,
                    )
                    .await
                    .map_err(|_| Error::Unknown)?;
                    if snapshot.stamp() != *expected {
                        return Err(Error::Unknown);
                    }
                    let proof = verify_advanced_recovery(
                        self,
                        &mut snapshot,
                        Some(&mut rules),
                        boundary.deadline,
                    )
                    .await?;
                    Ok(proof.content_commitment)
                }
                .await;
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                result?
            }
        };
        if Instant::now() >= boundary.deadline
            || !fence.recovery_checkpoint_is_current(&boundary.checkpoint)
            || !fence
                .recovery_requests_drained(&boundary.checkpoint)
                .unwrap_or(false)
        {
            return Err(Error::Unknown);
        }
        self.check_rollback_witness()
            .await
            .map_err(|_| Error::Unknown)?;
        // No database locks while waiting for local IDs. Only the later
        // re-locked verification and matching local roots can lead to READY.
        let installed = self
            .shared_rules
            .install(
                rules.items.into_values().collect(),
                Vec::new(),
                super::shared_rules::InstallMode::IsolatedRecovery,
                boundary.deadline,
                || {
                    fence.recovery_checkpoint_is_current(&boundary.checkpoint)
                        && fence
                            .recovery_requests_drained(&boundary.checkpoint)
                            .unwrap_or(false)
                },
            )
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(FencedRecoveryComparison {
            installed,
            boundary,
            content_commitment,
            capture_started_at,
        })
    }

    /// Reacquire and retain the exact original barrier locks. The final
    /// candidate verification rereads current signed scopes under these locks.
    pub async fn lock_unchanged_fenced_recovery<'a, 'db>(
        &'a self,
        tx: &'a mut Transaction<'db, MySql>,
        comparison: &'a FencedRecoveryComparison,
    ) -> Result<LockedRecoveryComparison<'a, 'db>, Error> {
        let fence = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        let verifier = self
            .governance_fence_verifier
            .as_ref()
            .ok_or(Error::Conflict)?;
        if comparison.boundary.authority_instance != self.instance_id
            || !fence.recovery_checkpoint_is_current(&comparison.boundary.checkpoint)
        {
            return Err(Error::Conflict);
        }
        let remaining = comparison
            .boundary
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or(Error::Unknown)?;
        let governance = self
            .governance_admission_verifier()
            .map_err(|_| Error::Unknown)?;
        let snapshot = match &comparison.boundary.stamp {
            RecoveryStamp::Preparing(stamp) => RecoverySnapshot::Preparing(
                relock_unchanged_preparing_fence_snapshot(
                    tx,
                    &self.database,
                    stamp,
                    verifier,
                    &governance,
                    remaining,
                )
                .await
                .map_err(|_| Error::Unknown)?,
            ),
            RecoveryStamp::Active(stamp) => RecoverySnapshot::Active(
                relock_unchanged_active_fence_snapshot(
                    tx,
                    &self.database,
                    stamp,
                    verifier,
                    &governance,
                    remaining,
                )
                .await
                .map_err(|_| Error::Unknown)?,
            ),
        };
        let result = LockedRecoveryComparison {
            snapshot,
            comparison,
            fence,
            authority: self,
        };
        if !result.is_current() {
            return Err(Error::Unknown);
        }
        Ok(result)
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Own this node, prove its active-set/current-scope recovery, transition
    /// the pinned member to READY, and release only this verified local fence.
    /// A failure or cancellation leaves the fence isolated; an uncertain commit
    /// is never replayed by the next startup.
    pub(crate) async fn recover_owned_session_fence_node(
        &self,
        node: &Arc<GovernanceFenceNode>,
        worker: &GovernanceFenceNodeWorker,
    ) -> anyhow::Result<Arc<GovernanceFenceNodeOwnership>> {
        use anyhow::Context;
        self.check_rollback_witness()
            .await
            .map_err(|_| anyhow::anyhow!("independent rollback witness is unavailable"))?;
        let started = Instant::now();
        let deadline = started
            .checked_add(Duration::from_secs(90))
            .ok_or(Error::Unknown)?;
        if *worker.observation().borrow() != NodeSubscriptionObservation::WaitingRecovery {
            return Err(Error::Conflict.into());
        }
        let ownership = Arc::new(
            GovernanceFenceNodeOwnership::acquire(node, Duration::from_secs(10))
                .await
                .context("ownership")?,
        );
        let operation_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let active = lock_active_fence_snapshot(
            &mut tx,
            &self.database,
            node.membership(),
            self.governance_fence_verifier
                .as_ref()
                .ok_or(Error::Conflict)?,
            &self
                .governance_admission_verifier()
                .map_err(|_| Error::Unknown)?,
            Duration::from_secs(30),
        )
        .await
        .context("active_snapshot")?;
        let boundary = self
            .begin_active_fenced_recovery(
                &active,
                node.node_id(),
                node.incarnation(),
                Duration::from_secs(30),
            )
            .context("recovery_boundary")?;
        let observed = node
            .observe_recovered_fences(&active, operation_id, Duration::from_secs(30))
            .context("observe_fences")?;
        drop(active);
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        node.persist_recovered_fences(&observed, Duration::from_secs(30))
            .await
            .context("persist_fences")?;
        if observed.preparing_acknowledgements().next().is_some() {
            node.persist_recovered_preparing_acks(&observed, Duration::from_secs(30))
                .await
                .context("preparing_ack")?;
        }
        let comparison = self
            .capture_fenced_recovery_proof(boundary)
            .await
            .context("verify_current_scopes")?;
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unknown)?;
        let mut locked = self
            .lock_unchanged_fenced_recovery(&mut tx, &comparison)
            .await
            .context("relock")?;
        let mut verified = locked
            .verify_candidate_node_recovery(node, &observed, Duration::from_secs(30))
            .await
            .context("verify_candidate")?;
        // This bounded lease must be anchored after current-scope verification.
        // It also has to cover the durable READY
        // transition and the first mixed-state renewal on a remote writer.
        let ownership_observation = ownership
            .observe(node, Duration::from_secs(1))
            .await
            .context("ownership_recheck")?;
        verified
            .install_owned_candidate_service_lease(&ownership_observation, Duration::from_secs(4))
            .context("install_lease")?;
        let completion = verified.prepare_recovery_completion(&observed)?;
        let replacements = verified.replacements;
        let completed = verified.completed;
        drop(locked);
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        self.check_rollback_witness()
            .await
            .map_err(|_| Error::Unknown)?;
        node.persist_member_transition(&completion, Duration::from_secs(30))
            .await
            .context("ready_transition")?;
        if self.check_rollback_witness().await.is_err() {
            let _ = node.fence_isolate();
            return Err(Error::Unknown.into());
        }
        node.release_recovered_fences(&observed, &completion)
            .context("release_recovered")?;
        // Replacement proofs only cover this exact locally installed snapshot.
        // Keep the overlay until the signed original publication is rechecked.
        if !replacements.is_empty()
            && self
                .recovered_publications
                .set(super::RecoveredPublications {
                    incarnation: node.incarnation(),
                    generation: node.runtime_generation().get(),
                    plans: replacements,
                })
                .is_err()
        {
            let _ = node.fence_isolate();
            return Err(Error::Conflict.into());
        }
        // Only after READY and the new incarnation's verified snapshot, retire
        // the local overlays whose original participants all signed APPLIED.
        // Missing proofs retain their scopes. Never mint an ack on restart.
        let local = self.local_request_fence.as_ref().ok_or(Error::Conflict)?;
        for (operation, digest) in completed {
            if local
                .finish_after_external_reconciliation(operation, digest)
                .is_err()
            {
                let _ = node.fence_isolate();
                return Err(Error::Unknown.into());
            }
        }
        if Instant::now() >= deadline || !node.fence_requires_service_lease() {
            let _ = node.fence_isolate();
            return Err(Error::Unknown.into());
        }
        metrics::histogram!("astral_unified_session_fence_recovery_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_session_fence_recovery_total").increment(1);
        Ok(ownership)
    }
}
