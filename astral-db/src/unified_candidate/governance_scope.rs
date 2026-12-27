//! Bind governance targets and affected rules to an already locked actor.
//!
//! These are still candidates: the owning service must run every action
//! through PolicyEngine, recheck it before commit, and establish the writer
//! and publication contracts. Dropping this guard does not commit or unlock.

use std::time::Duration;

use astral_common::unified_gateway::{
    BoundUnifiedGovernanceAction, BoundUnifiedGovernanceRequest, UnifiedGatewayContext,
    UnifiedTargetCandidate,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity, RuleVersionRead};
use policy_engine::{
    unified_governance::{
        plan_governance_rule_impacts, BindingStepCandidate, DelegationCoverageCandidate,
        GovernanceImpactStepCandidate, GovernanceRequirement, GovernanceRequirementCondition,
        GovernanceRuleImpactPlan, GovernanceTarget, OverlayClassificationCandidate,
    },
    unified_rules::CandidateTokenSession,
};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Transaction};
use uuid::Uuid;

use super::{
    capture_card_for_observation, lock_batch_rows, CaptureBudget, CardCandidateCapture,
    GovernanceBindingLockError, GovernanceDelegationCaptureRequest,
    LockedAuthenticatedActorPolicyScope,
};
use crate::{unified_tenant_tree::UnifiedTenantRelationObservation, UnifiedDatabaseAuthority};

/// Bound to one locked batch and its original actor observation. A matching
/// digest only preserves this candidate. All action proofs remain mandatory.
pub struct LockedDelegationObservation {
    digest: [u8; 32],
    outcome: DelegationCoverageCandidate,
}

impl LockedDelegationObservation {
    pub fn outcome(&self) -> DelegationCoverageCandidate {
        self.outcome
    }
}

/// Carries the actor, exact request and target/impact locks in one transaction.
/// This guard neither authorizes a mutation nor proves complete writer coverage.
pub struct LockedGovernanceScope<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    reads: crate::unified_policy_snapshot::LockedActorRows,
    scope_id: AuthorizationId,
    context: UnifiedGatewayContext,
    actor: CandidateIdentity,
    token: CandidateTokenSession,
    rule_sets: Vec<AuthorizationId>,
    batch_id: AuthorizationId,
    batch_digest: [u8; 32],
    observed_at: i64,
    relation: UnifiedTenantRelationObservation,
    binding_steps: Vec<BindingStepCandidate>,
    steps: Vec<GovernanceImpactStepCandidate>,
    plan: GovernanceRuleImpactPlan,
}

impl<'db> LockedAuthenticatedActorPolicyScope<'_, 'db> {
    /// Lock all target and reverse-impact candidates before producing an
    /// object-bound policy request. The caller bounds the complete transaction
    /// and must roll it back and discard its connection on any failure.
    pub async fn lock_governance_scope<'a>(
        &'a mut self,
        authority: &UnifiedDatabaseAuthority,
        request: &BoundUnifiedGovernanceRequest,
        timeout: Duration,
    ) -> Result<LockedGovernanceScope<'a, 'db>, GovernanceBindingLockError> {
        let actor = self.actor();
        let token = self.token();
        let context = request.gateway().context().clone();
        let batch = request.batch();
        if batch.actor() != actor
            || context.identity != actor
            || request.gateway().candidate_token_session() != token
            || context.operation_id != Some(batch.batch_id())
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
        {
            return Err(GovernanceBindingLockError::InvalidRequest);
        }
        let rule_sets = self.rule_sets().to_vec();
        let tx = self.transaction();
        let (observed_at, relation, binding_steps, steps, plan) =
            tokio::time::timeout(timeout, async {
                let observed_at = authority
                    .verified_time(tx)
                    .await
                    .map_err(|_| GovernanceBindingLockError::Unknown)?;
                let relation = crate::unified_tenant_tree::capture_in_tx(
                    tx,
                    actor.tenant_id,
                    batch.target_tenant_id(),
                )
                .await
                .map_err(|_| GovernanceBindingLockError::Conflict)?;
                let (binding_steps, versions, impacts) =
                    lock_batch_rows(tx, authority, batch, observed_at).await?;
                let steps = impacts.steps().to_vec();
                let plan = plan_governance_rule_impacts(batch, &steps, &versions)
                    .map_err(|_| GovernanceBindingLockError::Conflict)?;
                Ok::<_, GovernanceBindingLockError>((
                    observed_at,
                    relation,
                    binding_steps,
                    steps,
                    plan,
                ))
            })
            .await
            .map_err(|_| GovernanceBindingLockError::Unknown)??;
        Ok(LockedGovernanceScope {
            transaction: tx,
            reads: Default::default(),
            scope_id: AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes()),
            context,
            actor,
            token,
            rule_sets,
            batch_id: batch.batch_id(),
            batch_digest: *batch.digest(),
            observed_at,
            relation,
            binding_steps,
            steps,
            plan,
        })
    }
}

impl<'db> LockedGovernanceScope<'_, 'db> {
    /// Identifies this particular in-process lock lifetime, not a durable ID.
    pub fn scope_id(&self) -> AuthorizationId {
        self.scope_id
    }

    /// Commit to the held actor, request, tenant path and ordered impact rows.
    /// This correlation digest is not itself an authorization or signature.
    pub fn scope_digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-governance/locked-scope/2\0");
        for id in [
            self.scope_id,
            self.batch_id,
            self.actor.user_id,
            self.actor.identity_card_id,
            self.actor.user_card_id,
            self.actor.tenant_id,
            self.token.binding.session_id,
            self.token.binding.token_id,
            self.token.binding.family_id,
        ] {
            hash.update(id.as_bytes());
        }
        hash.update(self.batch_digest);
        hash.update(self.token.binding.generation.get().to_be_bytes());
        hash.update(self.token.binding.epoch.get().to_be_bytes());
        hash.update(self.token.token_expires_at.to_be_bytes());
        hash.update(self.token.token_digest);
        hash.update(self.context.body_digest);
        hash.update(self.observed_at.to_be_bytes());
        hash.update(self.relation.path_hash());
        hash.update((self.binding_steps.len() as u64).to_be_bytes());
        for step in &self.binding_steps {
            hash.update(step.operation_id().as_bytes());
            hash.update(step.before_digest());
            hash.update(step.after_digest());
            hash.update([match step.overlay() {
                OverlayClassificationCandidate::NotOverlay => 0,
                OverlayClassificationCandidate::OverlayOnly => 1,
                OverlayClassificationCandidate::HasBase => 2,
            }]);
        }
        hash.update((self.steps.len() as u64).to_be_bytes());
        for step in &self.steps {
            hash.update(step.digest());
        }
        hash.finalize().into()
    }

    pub fn actor(&self) -> CandidateIdentity {
        self.actor
    }
    pub fn token(&self) -> CandidateTokenSession {
        self.token
    }
    pub fn rule_sets(&self) -> &[AuthorizationId] {
        &self.rule_sets
    }
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        // A caller with raw transaction access can issue DML, even under
        // repeatable read. No actor rows may survive that handoff.
        self.reads = Default::default();
        self.transaction
    }

    pub fn policy_reader(&mut self) -> crate::unified_policy_snapshot::LockedPolicyReader<'_, 'db> {
        crate::unified_policy_snapshot::LockedPolicyReader {
            transaction: self.transaction,
            rows: &mut self.reads,
            context: &self.context,
        }
    }

    /// Read the selected writer's time while retaining the same locks. This is
    /// a bounded observation, not a commit or a distributed topology proof.
    pub async fn database_time(
        &mut self,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<i64, GovernanceBindingLockError> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(GovernanceBindingLockError::InvalidRequest);
        }
        let now = tokio::time::timeout(timeout, async {
            authority
                .verified_time(self.transaction)
                .await
                .map_err(|_| GovernanceBindingLockError::Unknown)
        })
        .await
        .map_err(|_| GovernanceBindingLockError::Unknown)??;
        if now < self.observed_at {
            return Err(GovernanceBindingLockError::Conflict);
        }
        Ok(now)
    }

    /// Check correlation with the exact request that acquired these locks.
    /// This does not authorize that request.
    pub fn matches_request(&self, request: &BoundUnifiedGovernanceRequest) -> bool {
        request.gateway().context() == &self.context
            && request.batch().batch_id() == self.batch_id
            && request.batch().digest() == &self.batch_digest
            && self.plan.matches_inputs(request.batch(), &self.steps)
    }

    /// Resolve a conditional permission from the exact locked before-image,
    /// rather than trusting a caller-provided classification.
    pub fn requirement_applies(
        &self,
        request: &BoundUnifiedGovernanceRequest,
        requirement: &GovernanceRequirement,
    ) -> Result<bool, GovernanceBindingLockError> {
        if !self.matches_request(request)
            || !request.requirements().requirements().contains(requirement)
        {
            return Err(GovernanceBindingLockError::Conflict);
        }
        match requirement.condition() {
            GovernanceRequirementCondition::Always => Ok(true),
            GovernanceRequirementCondition::OverlayOnly => {
                let step = self
                    .binding_steps
                    .iter()
                    .find(|step| step.operation_id() == requirement.operation_id())
                    .filter(|step| step.matches_batch(request.batch()))
                    .ok_or(GovernanceBindingLockError::Conflict)?;
                match step.overlay() {
                    OverlayClassificationCandidate::OverlayOnly => Ok(true),
                    OverlayClassificationCandidate::HasBase => Ok(false),
                    OverlayClassificationCandidate::NotOverlay => {
                        Err(GovernanceBindingLockError::Conflict)
                    }
                }
            }
        }
    }

    /// Resolve the object from the validated batch and its locked source rows.
    /// This does not evaluate the required permission.
    pub fn action(
        &self,
        request: &BoundUnifiedGovernanceRequest,
        requirement: &GovernanceRequirement,
    ) -> Result<BoundUnifiedGovernanceAction, GovernanceBindingLockError> {
        if !self.matches_request(request)
            || !request.requirements().requirements().contains(requirement)
            || !self.requirement_applies(request, requirement)?
        {
            return Err(GovernanceBindingLockError::Conflict);
        }
        let change = request
            .batch()
            .changes()
            .iter()
            .find(|change| change.event().operation_id == requirement.operation_id())
            .ok_or(GovernanceBindingLockError::Conflict)?;
        let relation = self.relation.candidate_relation();
        let target = match requirement.target() {
            GovernanceTarget::Confirmation {
                tenant_id,
                confirmation_id: binding_id,
                beneficiary_user_id,
            }
            | GovernanceTarget::UserCard {
                tenant_id,
                user_card_id: binding_id,
                beneficiary_user_id,
            }
            | GovernanceTarget::Binding {
                tenant_id,
                binding_id,
                beneficiary_user_id,
                ..
            } => {
                let revision = change
                    .draft()
                    .expected_binding_set
                    .as_ref()
                    .ok_or(GovernanceBindingLockError::Conflict)?
                    .generation;
                UnifiedTargetCandidate::Object {
                    object_key: binding_id.as_bytes().to_vec(),
                    owner: beneficiary_user_id,
                    tenant: tenant_id,
                    relation,
                    revision,
                    valid_until: None,
                }
            }
            GovernanceTarget::RuleSet {
                tenant_id,
                rule_set_id,
            } => UnifiedTargetCandidate::TenantObject {
                object_key: rule_set_id.as_bytes().to_vec(),
                tenant: tenant_id,
                relation,
                revision: change
                    .draft()
                    .expected_rule_set
                    .as_ref()
                    .ok_or(GovernanceBindingLockError::Conflict)?
                    .generation,
                valid_until: None,
            },
        };
        request
            .authorization_request_for(requirement, target)
            .map_err(|_| GovernanceBindingLockError::Conflict)
    }

    /// Assess potential expansions once with verified rule bodies.
    pub async fn delegation_candidate(
        &mut self,
        request: &BoundUnifiedGovernanceRequest,
        timeout: Duration,
    ) -> Result<LockedDelegationObservation, GovernanceBindingLockError> {
        self.reads.begin_phase();
        let source = self
            .delegation_source(request, timeout, RuleVersionRead::Full)
            .await?;
        let rules = source.captured_rules();
        let outcome = rules
            .assess_delegation(&GovernanceDelegationCaptureRequest {
                batch: request.batch(),
                steps: &self.steps,
                plan: &self.plan,
                target_relation: self.relation.candidate_relation(),
                observed_at: self.observed_at,
            })
            .outcome;
        let digest = rules
            .delegation_digest(self.scope_digest())
            .map_err(|_| GovernanceBindingLockError::Conflict)?;
        self.reads.full = Some(Box::new(source));
        Ok(LockedDelegationObservation { digest, outcome })
    }

    pub async fn recheck_delegation(
        &mut self,
        request: &BoundUnifiedGovernanceRequest,
        prior: &LockedDelegationObservation,
        timeout: Duration,
    ) -> Result<bool, GovernanceBindingLockError> {
        if !self.matches_request(request) || timeout.is_zero() || timeout > Duration::from_secs(30)
        {
            return Err(GovernanceBindingLockError::InvalidRequest);
        }
        // Only immutable actor data from this locked phase can be reused.
        // Raw transaction access clears both slots. Publication heads, actor
        // validity and writer time are checked again by the recheck below.
        let source = match self.reads.slot(RuleVersionRead::Metadata).take() {
            Some(source) => *source,
            None => {
                self.delegation_source(request, timeout, RuleVersionRead::Metadata)
                    .await?
            }
        };
        self.reads.begin_phase();
        let digest = source
            .captured_rules()
            .delegation_digest(self.scope_digest())
            .map_err(|_| GovernanceBindingLockError::Conflict)?;
        if prior.digest == digest {
            self.reads.metadata = Some(Box::new(source));
        }
        Ok(prior.digest == digest)
    }

    async fn delegation_source(
        &mut self,
        request: &BoundUnifiedGovernanceRequest,
        timeout: Duration,
        read: RuleVersionRead,
    ) -> Result<CardCandidateCapture, GovernanceBindingLockError> {
        if !self.matches_request(request) || timeout.is_zero() || timeout > Duration::from_secs(30)
        {
            return Err(GovernanceBindingLockError::InvalidRequest);
        }
        let actor = self.actor;
        let observed_at = self.observed_at;
        let source = tokio::time::timeout(
            timeout,
            capture_card_for_observation(
                self.transaction,
                actor,
                CaptureBudget::new(64, timeout)
                    .map_err(|_| GovernanceBindingLockError::InvalidRequest)?,
                observed_at,
                read,
            ),
        )
        .await
        .map_err(|_| GovernanceBindingLockError::Unknown)?
        .map_err(|_| GovernanceBindingLockError::Conflict)?;
        if source.generations.tenant_tree != Some(self.relation.tree_generation()) {
            return Err(GovernanceBindingLockError::Conflict);
        }
        Ok(source)
    }
}
