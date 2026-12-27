//! Policy observations for guarded governance, creation and target reads.
//!
//! This adapter does not itself authorize a request. Its constructors bind the
//! exact route and locked target; writes also require a final transaction guard.

#[cfg(any(test, feature = "test-support"))]
use astral_common::unified_gateway::parse_unified_rule_set_collection_path;
use astral_common::unified_gateway::{
    prepare_unified_authorization_request, prepare_unified_sdk_recovery_request,
    BoundUnifiedGovernanceAction, BoundUnifiedRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_GOVERNANCE_BATCH_PATH, UNIFIED_SDK_MAPPING_CHANGE_PATH,
};
#[cfg(any(test, feature = "test-support"))]
use astral_db::unified_candidate::LockedRuleSetCollectionScope;
use astral_db::{
    unified_candidate::{LockedAuthenticatedActorPolicyScope, LockedGovernanceScope},
    unified_deny_audit::UnifiedPolicyDenyAuditStore,
    unified_policy_snapshot::UnifiedPolicySnapshotPins,
    unified_sdk_business_operation::{
        UnifiedSdkBusinessOperation, UnifiedSdkOriginalBusinessOperation,
    },
    unified_sdk_mapping::LockedSdkMappingScope,
};
use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, PublicationScope, PublicationScopeKind,
};
use ed25519_dalek::Signer;
use policy_engine::RequestOwner;
use policy_engine::{
    unified_authority_attestation_message, unified_governance::GovernanceRequirement,
    unified_rules::TargetDependency, UnifiedAuthorityProof, UnifiedCaptureNonce,
    UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedPolicyEvidence,
    UnifiedPolicyRepository, UnifiedPolicyRepositoryError, UnifiedPolicyRequest,
};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Transaction};

use super::{
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapAuthorityError, UnifiedBootstrapSelfAuthority,
};

enum PolicySource<'a, 'db> {
    Direct(&'a mut Transaction<'db, MySql>),
    LockedActor(astral_db::unified_policy_snapshot::LockedPolicyReader<'a, 'db>),
}

/// Same-transaction evidence adapter, not a decision or a target-owner proof.
pub struct UnifiedTransactionPolicyRepository<'a, 'db> {
    authority: &'a UnifiedBootstrapSelfAuthority,
    transaction: RequestOwner<Box<PolicySource<'a, 'db>>>,
    bounds: Vec<&'a BoundUnifiedRequest>,
    card_scope: PublicationScope,
    rule_set_scopes: Vec<PublicationScope>,
    authority_digest: [u8; 32],
}

impl UnifiedBootstrapSelfAuthority {
    fn locked_transaction_repository<'a, 'db>(
        &'a self,
        transaction: &'a mut Transaction<'db, MySql>,
        bound: &'a BoundUnifiedRequest,
        actor: CandidateIdentity,
        rule_sets: &[AuthorizationId],
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        self.policy_repository_from_source(
            PolicySource::Direct(transaction),
            bound,
            actor,
            rule_sets,
        )
    }

    fn policy_repository_from_source<'a, 'db>(
        &'a self,
        transaction: PolicySource<'a, 'db>,
        bound: &'a BoundUnifiedRequest,
        actor: CandidateIdentity,
        rule_sets: &[AuthorizationId],
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        if rule_sets.len() + 1 > self.limits.max_scopes {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        let card_scope = PublicationScope {
            tenant_id: actor.tenant_id,
            aggregate_id: actor.user_card_id,
            kind: PublicationScopeKind::CardBindings,
        };
        let mut rule_set_scopes = Vec::with_capacity(rule_sets.len());
        for set in rule_sets {
            let scope = PublicationScope {
                tenant_id: actor.tenant_id,
                aggregate_id: *set,
                kind: PublicationScopeKind::SharedRuleSet,
            };
            rule_set_scopes.push(scope);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/bootstrap-transaction-probe/1\0");
        hash.update(self.authority_digest);
        Ok(UnifiedTransactionPolicyRepository {
            authority: self,
            transaction: RequestOwner::new(Box::new(transaction)),
            bounds: vec![bound],
            card_scope,
            rule_set_scopes,
            authority_digest: hash.finalize().into(),
        })
    }

    /// Monitor has no personal objects. Binding to the actor tenant is
    /// mandatory on every repository query, including detail lookups.
    pub(super) fn monitor_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedAuthenticatedActorPolicyScope<'_, 'db>,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        let context = bound.gateway().context();
        let path = context.path_and_query.split('?').next().unwrap_or_default();
        let route = astral_common::middleware::monitor_routes::operation(path, &context.method)
            .ok_or(UnifiedBootstrapAuthorityError::Request)?;
        let expected = super::monitor::bind(bound.gateway(), route)
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        if bound.identity() != scope.actor()
            || bound.token() != scope.token()
            || context.audience != self.route.audience
            || expected.digest() != bound.digest()
        {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        let actor = scope.actor();
        let sets = scope.rule_sets().to_vec();
        self.locked_transaction_repository(scope.transaction(), bound, actor, &sets)
    }

    /// Exact owner-only recovery target on an already held operation row.
    pub(super) fn sdk_recovery_policy_repository<'a, 'db: 'a>(
        &'a self,
        actor_scope: &'a mut impl astral_db::unified_sdk_mapping::SdkActor<'db>,
        gateway: &VerifiedUnifiedGatewayContext,
        original: &UnifiedSdkOriginalBusinessOperation,
        locked: &UnifiedSdkBusinessOperation,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        let target = super::sdk_business_reconcile::recovery_target(original);
        let expected = prepare_unified_sdk_recovery_request(gateway, target)
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        if gateway.context().audience != self.route.audience
            || original.actor() != actor_scope.actor()
            || &locked.original() != original
            || bound.identity() != actor_scope.actor()
            || bound.token() != actor_scope.token()
            || bound.digest() != expected.digest()
            || actor_scope.rule_sets().len() + 1 > self.limits.max_scopes
        {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        let actor = actor_scope.actor();
        let rule_sets = actor_scope.rule_sets().to_vec();
        self.locked_transaction_repository(actor_scope.transaction(), bound, actor, &rule_sets)
    }

    /// An issuance observation is bound to the exact locked beneficiary and
    /// fixed resource/action. The returned candidate still needs rechecking.
    pub(super) fn sdk_mapping_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedSdkMappingScope<'_, 'db>,
        gateway: &VerifiedUnifiedGatewayContext,
        bounds: Vec<&'a BoundUnifiedRequest>,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        if bounds.is_empty() || bounds.len() != scope.targets().len() {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        for (target_index, &bound) in bounds.iter().enumerate() {
            let context = gateway.context();
            let target = scope
                .targets()
                .get(target_index)
                .cloned()
                .ok_or(UnifiedBootstrapAuthorityError::Request)?;
            let expected = prepare_unified_authorization_request(
                gateway,
                scope.transition().record().value.governance_resource(),
                scope.action().as_str(),
                target,
            )
            .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
            if context != scope.context()
                || context.audience != self.route.audience
                || context.method != "POST"
                || context.path_and_query != UNIFIED_SDK_MAPPING_CHANGE_PATH
                || context.operation_id != Some(scope.transition().record().operation_id)
                || bound.identity() != scope.actor()
                || bound.token() != scope.token()
                || bound.digest() != expected.digest()
                || scope.rule_sets().len() + 1 > self.limits.max_scopes
            {
                return Err(UnifiedBootstrapAuthorityError::Request);
            }
        }
        let actor = scope.actor();
        let rule_sets = scope.rule_sets().to_vec();
        let mut repo =
            self.locked_transaction_repository(scope.transaction(), bounds[0], actor, &rule_sets)?;
        repo.bounds = bounds;
        Ok(repo)
    }

    /// The collection is limited to tenant-owned objects and the current
    /// rule language has no object-ID predicates. Its target and locked page
    /// are candidates; each returned version still needs publication proof.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn rule_set_collection_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedRuleSetCollectionScope<'_, 'db>,
        gateway: &VerifiedUnifiedGatewayContext,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        let context = gateway.context();
        let expected =
            prepare_unified_authorization_request(gateway, "rule_set", "read", scope.target())
                .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        if context != scope.context()
            || context.audience != self.route.audience
            || context.method != "GET"
            || context.operation_id.is_some()
            || parse_unified_rule_set_collection_path(&context.path_and_query).is_none()
            || bound.identity() != scope.actor()
            || bound.token() != scope.token()
            || bound.digest() != expected.digest()
            || scope.rule_sets().len() + 1 > self.limits.max_scopes
        {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        let actor = scope.actor();
        let rule_sets = scope.rule_sets().to_vec();
        self.locked_transaction_repository(scope.transaction(), bound, actor, &rule_sets)
    }

    /// Bind a verified batch request to the exact locked actor session. Only
    /// type-level probing is supported; object-level governance stays closed
    /// until target ownership and the complete affected scope are locked.
    pub fn transaction_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedAuthenticatedActorPolicyScope<'_, 'db>,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        let context = bound.gateway().context();
        if bound.identity() != scope.actor()
            || bound.token() != scope.token()
            || context.audience != self.route.audience
            || context.method != "POST"
            || context.path_and_query != UNIFIED_GOVERNANCE_BATCH_PATH
            || context.operation_id.is_none()
            || bound.target_dependency() != TargetDependency::TypeOnly
            || scope.rule_sets().len() + 1 > self.limits.max_scopes
        {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        let actor = scope.actor();
        let rule_sets = scope.rule_sets().to_vec();
        self.locked_transaction_repository(scope.transaction(), bound, actor, &rule_sets)
    }

    /// Produce a challenge-bound observation only for an exact action whose
    /// Gateway request and target/impact rows were verified and locked by this
    /// authority. This is still a precheck; it does not admit any write.
    pub fn governance_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedGovernanceScope<'_, 'db>,
        trusted: &TrustedUnifiedGovernanceRequest,
        actions: Vec<(&GovernanceRequirement, &'a BoundUnifiedGovernanceAction)>,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        if actions.is_empty() {
            return Err(UnifiedBootstrapAuthorityError::Request);
        }
        let mut bounds = Vec::with_capacity(actions.len());
        for (requirement, action) in actions {
            bounds.push(action.request());
            let expected = scope
                .action(trusted.request(), requirement)
                .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
            let bound = action.request();
            if trusted.authority_digest != self.authority_digest
                || trusted.instance_id != self.instance_id
                || expected.binding_digest() != action.binding_digest()
                || expected.operation_id() != action.operation_id()
                || expected.message_id() != action.message_id()
                || expected.batch_id() != action.batch_id()
                || bound.identity() != scope.actor()
                || bound.token() != scope.token()
                || bound.gateway().context() != trusted.request().gateway().context()
                || bound.target_dependency() == TargetDependency::TypeOnly
                || scope.rule_sets().len() + 1 > self.limits.max_scopes
            {
                return Err(UnifiedBootstrapAuthorityError::Request);
            }
        }
        let actor = scope.actor();
        let rule_sets = scope.rule_sets().to_vec();
        let mut repo = self.policy_repository_from_source(
            PolicySource::LockedActor(scope.policy_reader()),
            bounds[0],
            actor,
            &rule_sets,
        )?;
        repo.bounds = bounds;
        Ok(repo)
    }
}

impl UnifiedTransactionPolicyRepository<'_, '_> {
    async fn facts(
        &self,
        bound: &BoundUnifiedRequest,
        request: &UnifiedPolicyRequest,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        if self.authority.replica_stage.get().is_some() {
            return self
                .authority
                .sdk_evidence(bound, request, self.authority_digest, false);
        }
        let mut transaction = self.transaction.take()?;
        let pins = UnifiedPolicySnapshotPins {
            database: &self.authority.database,
            governance_public_key: self.authority.signer.verifying_key().to_bytes(),
            registry_generation: self.authority.registry_generation,
            registry_hash: self.authority.registry_hash,
            anchors: &self.authority.anchors,
            limits: self.authority.limits,
            max_gateway_skew_ms: self.authority.max_gateway_skew_ms,
        };
        let scopes = astral_db::unified_policy_snapshot::UnifiedPolicyScopes {
            card: self.card_scope,
            rule_sets: &self.rule_set_scopes,
        };
        let evidence = match &mut *transaction {
            PolicySource::LockedActor(reader) => {
                reader
                    .capture(&pins, bound, request, scopes, self.authority_digest)
                    .await?
            }
            PolicySource::Direct(tx) => {
                self.authority
                    .capture_locked_source(
                        tx,
                        &pins,
                        super::source_policy::LockedCandidateInput {
                            bound,
                            request,
                            scopes,
                            authority_digest: self.authority_digest,
                        },
                    )
                    .await?
            }
        };

        self.transaction.complete(transaction);
        Ok(evidence)
    }
}

#[async_trait::async_trait]
impl policy_engine::UnifiedGroupRepository for UnifiedTransactionPolicyRepository<'_, '_> {
    async fn capture_group(
        &self,
        requests: &[UnifiedPolicyRequest],
        nonce: UnifiedCaptureNonce,
    ) -> Result<
        (policy_engine::UnifiedGroupEvidence, UnifiedAuthorityProof),
        UnifiedPolicyRepositoryError,
    > {
        use policy_engine::unified_rules::CandidateTarget;
        if requests.is_empty() || requests.len() != self.bounds.len() {
            return Err(UnifiedPolicyRepositoryError);
        }
        let actor = self.facts(self.bounds[0], &requests[0]).await?;
        let mut paths = Vec::with_capacity(requests.len());
        let mut relations = Vec::new();
        for (i, (bound, r)) in self.bounds.iter().zip(requests).enumerate() {
            astral_db::unified_snapshot::validate_bound_policy_request(
                bound,
                r,
                actor.observed_at(),
            )?;
            if bound.gateway().context() != self.bounds[0].gateway().context()
                || bound.token() != self.bounds[0].token()
            {
                return Err(UnifiedPolicyRepositoryError);
            }
            let key = match r.target() {
                CandidateTarget::TypeOnly => {
                    paths.push(Some(None));
                    continue;
                }
                CandidateTarget::Object {
                    tenant, relation, ..
                }
                | CandidateTarget::TenantObject { tenant, relation } => {
                    (tenant.ok_or(UnifiedPolicyRepositoryError)?, relation)
                }
            };
            let path = if let Some((_, p)) = relations.iter().find(|(k, _)| *k == key) {
                *p
            } else {
                let path = if i == 0 {
                    actor.tenant_path_hash()
                } else {
                    let other = self.facts(bound, r).await?;
                    if !actor.same_actor_view(&other) {
                        return Err(UnifiedPolicyRepositoryError);
                    }
                    other.tenant_path_hash()
                };
                relations.push((key, path));
                path
            };
            paths.push(path.map(Some));
        }
        let group = policy_engine::UnifiedGroupEvidence::new(actor, paths);
        let message = group.signature_message(requests, nonce)?;
        Ok((
            group,
            UnifiedAuthorityProof::from_signature(self.authority.signer.sign(&message).to_bytes()),
        ))
    }
}
#[async_trait::async_trait]
impl UnifiedPolicyRepository for UnifiedTransactionPolicyRepository<'_, '_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let bound = self
            .bounds
            .iter()
            .find(|b| b.digest() == request.request_digest())
            .ok_or(UnifiedPolicyRepositoryError)?;
        let evidence = self.facts(bound, request).await?;
        let message = unified_authority_attestation_message(request, &evidence, nonce)?;

        Ok(
            evidence.with_authority_proof(UnifiedAuthorityProof::from_signature(
                self.authority.signer.sign(&message).to_bytes(),
            )),
        )
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
        if let Some(stage) = self.authority.replica_stage.get() {
            return stage
                .control
                .record_denial(intent)
                .await
                .map_err(|_| UnifiedPolicyRepositoryError);
        }
        UnifiedPolicyDenyAuditStore::new(
            &self.authority.pool,
            &self.authority.database,
            self.authority.limits.timeout,
        )
        .map_err(|_| UnifiedPolicyRepositoryError)?
        .persist(intent)
        .await
        .map_err(|_| UnifiedPolicyRepositoryError)
    }
}
