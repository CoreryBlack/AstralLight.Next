//! Evaluate every action of a locked governance batch through PolicyEngine.
//!
//! This preflight does not commit or publish a mutation. The final owner must
//! keep the same transaction and recheck this result immediately before use.

use astral_common::unified_gateway::BoundUnifiedGovernanceAction;
use astral_db::unified_candidate::{LockedDelegationObservation, LockedGovernanceScope};
use astral_types::unified_authorization::{
    AuthorizationId, GovernanceAdmissionMaterial, SignedGovernanceAdmission,
};
use ed25519_dalek::Signer;
use policy_engine::{
    unified_governance::{DelegationCoverageCandidate, GovernanceRequirement},
    PolicyEngine, UnifiedGroupRecheck, UnifiedMutationCandidate, UnifiedMutationPlan,
    UnifiedPolicyDecision, UnifiedPolicyRequest,
};
use sha2::{Digest, Sha256};

use super::{TrustedUnifiedGovernanceRequest, UnifiedBootstrapSelfAuthority};

#[derive(Debug, thiserror::Error)]
pub enum UnifiedGovernancePreflightError {
    #[error("governance scope, source, or authority is unavailable")]
    Unavailable,
    #[error("the complete governance delegation scope was not admitted")]
    Delegation(DelegationCoverageCandidate),
    #[error("a required governance action was denied or is pending")]
    Policy(Box<UnifiedPolicyDecision>),
    #[error("the governance state changed before its final recheck")]
    Changed,
}

struct EvaluatedAction {
    requirement: GovernanceRequirement,
    action: BoundUnifiedGovernanceAction,
    request: UnifiedPolicyRequest,
    candidate: Box<UnifiedMutationCandidate>,
}

/// A batch-bound set of engine prechecks. It is not a permit or a receipt.
pub struct UnifiedGovernancePreflight {
    scope_id: AuthorizationId,
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    delegation: LockedDelegationObservation,
    actions: Vec<EvaluatedAction>,
}

#[cfg(feature = "test-support")]
impl UnifiedBootstrapSelfAuthority {
    /// Only standalone SQL fixture tests need to own the preflight across
    /// a simulated response. The HTTP router has no local SQL fallback.
    pub async fn fixture_commit_candidates(
        &self,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<
        (Vec<UnifiedMutationCandidate>, std::time::Instant),
        super::UnifiedGovernanceCommitError,
    > {
        let (_, checked) = self.commit_governance_guarded(trusted).await?;
        Ok((
            checked
                .actions
                .into_iter()
                .map(|entry| *entry.candidate)
                .collect(),
            trusted.gateway_deadline,
        ))
    }
}

impl UnifiedGovernancePreflight {
    pub fn action_count(&self) -> usize {
        self.actions.len()
    }

    pub fn valid_until(&self) -> Option<i64> {
        self.actions
            .iter()
            .map(|item| item.candidate.valid_until())
            .min()
    }

    /// Local guard and trusted-time recheck only; transaction locks and
    /// authority checks remain the owning coordinator's responsibility.
    pub(super) fn retained_actions(
        &self,
    ) -> impl Iterator<Item = (&UnifiedPolicyRequest, &UnifiedMutationCandidate)> {
        self.actions
            .iter()
            .map(|item| (&item.request, item.candidate.as_ref()))
    }

    pub(super) fn is_current_at(&self, observed_at: i64) -> bool {
        UnifiedMutationCandidate::all_current_at(
            self.actions
                .iter()
                .map(|item| (&item.request, item.candidate.as_ref())),
            observed_at,
        )
    }

    pub(super) fn is_locally_current(&self) -> bool {
        !self.actions.is_empty()
            && self
                .actions
                .iter()
                .all(|item| item.candidate.remaining().is_some())
    }

    pub(super) fn local_observations(
        &self,
    ) -> Option<Vec<&policy_engine::unified_request_fence::LocalFenceObservation>> {
        if !self.is_locally_current() {
            return None;
        }
        let mut observations = self
            .actions
            .iter()
            .map(|item| item.candidate.local_fence_observation())
            .collect::<Option<Vec<_>>>()?;
        observations.dedup_by(|a, b| std::ptr::eq(*a, *b));
        Some(observations)
    }
}

pub(super) fn audit_id(
    batch_id: AuthorizationId,
    requirement: &GovernanceRequirement,
) -> AuthorizationId {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-governance/decision-audit/1\0");
    hash.update(batch_id.as_bytes());
    hash.update(requirement.operation_id().as_bytes());
    let permission = requirement.permission();
    for field in [permission.resource(), permission.action()] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Preserve a stable non-zero identity even in the negligible all-zero case.
    if bytes == [0; 16] {
        bytes[15] = 1;
    }
    AuthorizationId::from_bytes(bytes)
}

impl UnifiedBootstrapSelfAuthority {
    /// Evaluate every action applicable to the locked batch, including the
    /// overlay-only check when the exact locked before-image requires it.
    /// No result can commit a mutation by itself.
    pub async fn preflight_governance(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
    ) -> Result<UnifiedGovernancePreflight, UnifiedGovernancePreflightError> {
        let engine = self
            .policy_engine()
            .map_err(|_| UnifiedGovernancePreflightError::Unavailable)?;
        self.preflight_governance_with_engine(scope, trusted, &engine)
            .await
    }

    pub(super) async fn preflight_governance_with_engine(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        engine: &PolicyEngine,
    ) -> Result<UnifiedGovernancePreflight, UnifiedGovernancePreflightError> {
        tokio::time::timeout(
            self.limits.timeout,
            self.preflight_governance_inner(scope, trusted, engine),
        )
        .await
        .map_err(|_| UnifiedGovernancePreflightError::Unavailable)?
    }

    async fn preflight_governance_inner(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        engine: &PolicyEngine,
    ) -> Result<UnifiedGovernancePreflight, UnifiedGovernancePreflightError> {
        use UnifiedGovernancePreflightError as Error;
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
        {
            return Err(Error::Unavailable);
        }
        let delegation = scope
            .delegation_candidate(trusted.request(), self.limits.timeout)
            .await
            .map_err(|_| Error::Unavailable)?;
        if !matches!(
            delegation.outcome(),
            DelegationCoverageCandidate::Covered | DelegationCoverageCandidate::NoExpansion
        ) {
            return Err(Error::Delegation(delegation.outcome()));
        }
        let plan = trusted.request().requirements();
        let batch = trusted.request().batch();
        if !plan.matches_batch(batch) || plan.requirements().is_empty() {
            return Err(Error::Unavailable);
        }
        let mut required = Vec::with_capacity(plan.requirements().len());
        for requirement in plan.requirements() {
            if scope
                .requirement_applies(trusted.request(), requirement)
                .map_err(|_| Error::Unavailable)?
            {
                required.push(requirement.clone());
            }
        }
        if required.is_empty() {
            return Err(Error::Unavailable);
        }
        let mut planned = Vec::new();
        let mut requests = Vec::new();
        for requirement in &required {
            let action = scope
                .action(trusted.request(), requirement)
                .map_err(|_| Error::Unavailable)?;
            let request = action
                .request()
                .policy_request(audit_id(batch.batch_id(), requirement), self.limits.timeout)
                .map_err(|_| Error::Unavailable)?;
            planned.push((requirement.clone(), action));
            requests.push(request);
        }
        let plan = UnifiedMutationPlan::new(requests).map_err(Error::Policy)?;
        let repository = self
            .governance_policy_repository(
                scope,
                trusted,
                planned.iter().map(|(r, a)| (r, a)).collect(),
            )
            .map_err(|_| Error::Unavailable)?;
        let drafts = engine
            .evaluate(&plan, &repository)
            .await
            .map_err(Error::Policy)?;
        drop(repository);
        let actions = planned
            .into_iter()
            .zip(drafts)
            .map(
                |((requirement, action), (request, candidate))| EvaluatedAction {
                    requirement,
                    action,
                    request,
                    candidate,
                },
            )
            .collect::<Vec<_>>();
        let result = UnifiedGovernancePreflight {
            scope_id: scope.scope_id(),
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            delegation,
            actions,
        };
        Ok(result)
    }

    /// Recheck every previously evaluated action on the same locked actor and
    /// target scope. The eventual transaction owner must still validate the
    /// writer, time, audit and commit conditions; this remains non-authorizing.
    pub async fn recheck_governance_preflight(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        preflight: &UnifiedGovernancePreflight,
    ) -> Result<(), UnifiedGovernancePreflightError> {
        let engine = self
            .policy_engine()
            .map_err(|_| UnifiedGovernancePreflightError::Unavailable)?;
        tokio::time::timeout(
            self.limits.timeout,
            self.recheck_governance_preflight_inner(scope, trusted, preflight, &engine),
        )
        .await
        .map_err(|_| UnifiedGovernancePreflightError::Unavailable)?
        .map(|_| ())
    }

    async fn recheck_governance_preflight_inner(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        preflight: &UnifiedGovernancePreflight,
        engine: &PolicyEngine,
    ) -> Result<i64, UnifiedGovernancePreflightError> {
        use UnifiedGovernancePreflightError as Error;
        let batch = trusted.request().batch();
        let plan = trusted.request().requirements();
        let mut required = Vec::with_capacity(plan.requirements().len());
        for requirement in plan.requirements() {
            if scope
                .requirement_applies(trusted.request(), requirement)
                .map_err(|_| Error::Unavailable)?
            {
                required.push(requirement.clone());
            }
        }
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
            || scope.scope_id() != preflight.scope_id
            || batch.batch_id() != preflight.batch_id
            || batch.digest() != &preflight.batch_digest
            || required.len() != preflight.actions.len()
            || required
                .iter()
                .zip(&preflight.actions)
                .any(|(requirement, item)| requirement != &item.requirement)
        {
            return Err(Error::Changed);
        }
        if !scope
            .recheck_delegation(
                trusted.request(),
                &preflight.delegation,
                self.limits.timeout,
            )
            .await
            .map_err(|_| Error::Unavailable)?
        {
            return Err(Error::Changed);
        }
        let repository = self
            .governance_policy_repository(
                scope,
                trusted,
                preflight
                    .actions
                    .iter()
                    .map(|i| (&i.requirement, &i.action))
                    .collect(),
            )
            .map_err(|_| Error::Unavailable)?;
        let recheck = UnifiedGroupRecheck::new(
            preflight
                .actions
                .iter()
                .map(|i| (&i.request, i.candidate.as_ref())),
        )
        .map_err(|_| Error::Changed)?;
        engine
            .evaluate(&recheck, &repository)
            .await
            .map_err(|_| Error::Changed)?;
        drop(repository);
        // The earliest action may expire while later actions are checked.
        let now = scope
            .database_time(&self.database, self.limits.timeout)
            .await
            .map_err(|_| Error::Unavailable)?;
        if !preflight.is_current_at(now) {
            return Err(Error::Changed);
        }
        Ok(now)
    }

    /// Sign one exact, still-locked and freshly rechecked batch. The signature
    /// is an admission input for the transaction owner, not a commit receipt.
    pub async fn sign_governance_admission(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        preflight: &UnifiedGovernancePreflight,
    ) -> Result<SignedGovernanceAdmission, UnifiedGovernancePreflightError> {
        let engine = self
            .policy_engine()
            .map_err(|_| UnifiedGovernancePreflightError::Unavailable)?;
        self.sign_governance_admission_with_engine(scope, trusted, preflight, &engine)
            .await
    }

    pub(super) async fn sign_governance_admission_with_engine(
        &self,
        scope: &mut LockedGovernanceScope<'_, '_>,
        trusted: &TrustedUnifiedGovernanceRequest,
        preflight: &UnifiedGovernancePreflight,
        engine: &PolicyEngine,
    ) -> Result<SignedGovernanceAdmission, UnifiedGovernancePreflightError> {
        tokio::time::timeout(self.limits.timeout, async {
            use UnifiedGovernancePreflightError as Error;
            // The recheck ends with a verified writer clock. No await or
            // mutable transaction access intervenes before signing.
            let now = self
                .recheck_governance_preflight_inner(scope, trusted, preflight, engine)
                .await?;
            let mut decisions = Sha256::new();
            decisions.update(b"astrallight/unified-governance/decisions/1\0");
            decisions.update(preflight.batch_id.as_bytes());
            decisions.update(preflight.batch_digest);
            decisions.update(preflight.scope_id.as_bytes());
            decisions.update((preflight.actions.len() as u64).to_be_bytes());
            for item in &preflight.actions {
                decisions.update(item.requirement.operation_id().as_bytes());
                decisions.update(item.requirement.message_id().as_bytes());
                decisions.update(item.request.audit_id().as_bytes());
                decisions.update(item.request.request_digest());
                decisions.update(item.candidate.evidence_digest());
                decisions.update(item.candidate.observed_at().to_be_bytes());
                decisions.update(item.candidate.valid_until().to_be_bytes());
            }
            let batch = trusted.request().batch();
            let material = GovernanceAdmissionMaterial {
                batch_id: batch.batch_id(),
                batch_digest: *batch.digest(),
                actor: batch.actor(),
                target_tenant_id: batch.target_tenant_id(),
                scope_id: scope.scope_id(),
                database_fingerprint: self.database.fingerprint(),
                scope_digest: scope.scope_digest(),
                decisions_digest: decisions.finalize().into(),
                observed_at: scope.observed_at(),
                issued_at: now,
                valid_until: preflight.valid_until().ok_or(Error::Unavailable)?,
            };
            let message = material
                .signature_message()
                .map_err(|_| Error::Unavailable)?;
            Ok(SignedGovernanceAdmission {
                material,
                signature: self.signer.sign(&message).to_bytes(),
            })
        })
        .await
        .map_err(|_| UnifiedGovernancePreflightError::Unavailable)?
    }
}
