//! Policy observations for guarded governance, creation and target reads.
//!
//! This adapter does not itself authorize a request. Its constructors bind the
//! exact route and locked target; writes also require a final transaction guard.

use astral_common::unified_gateway::{
    parse_unified_rule_set_collection_path, parse_unified_rule_set_detail_path,
    parse_unified_user_card_detail_path, prepare_unified_authorization_request,
    prepare_unified_sdk_recovery_request, BoundUnifiedGovernanceAction, BoundUnifiedRequest,
    VerifiedUnifiedGatewayContext, UNIFIED_GOVERNANCE_BATCH_PATH, UNIFIED_RULE_SET_CREATION_PATH,
    UNIFIED_RULE_SET_CREATION_RECONCILE_PATH, UNIFIED_SDK_MAPPING_CHANGE_PATH,
    UNIFIED_USER_CARD_ISSUANCE_PATH, UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
};
use astral_db::{
    unified_candidate::{
        LockedAuthenticatedActorPolicyScope, LockedCardCreationScope, LockedGovernanceScope,
        LockedRuleSetCollectionScope, LockedRuleSetCreationScope, LockedRuleSetReadScope,
        LockedUserCardReadScope,
    },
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
use policy_engine::{
    unified_authority_attestation_message, unified_governance::GovernanceRequirement,
    unified_rules::TargetDependency, UnifiedAuthorityProof, UnifiedCaptureNonce,
    UnifiedDenyAuditIntent, UnifiedDenyAuditReceipt, UnifiedPolicyEvidence,
    UnifiedPolicyRepository, UnifiedPolicyRepositoryError, UnifiedPolicyRequest,
};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Transaction};
use tokio::sync::Mutex;

use super::{
    TrustedUnifiedGovernanceRequest, UnifiedBootstrapAuthorityError, UnifiedBootstrapSelfAuthority,
};

/// Same-transaction evidence adapter, not a decision or a target-owner proof.
pub struct UnifiedTransactionPolicyRepository<'a, 'db> {
    authority: &'a UnifiedBootstrapSelfAuthority,
    transaction: Mutex<&'a mut Transaction<'db, MySql>>,
    bound: &'a BoundUnifiedRequest,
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
            transaction: Mutex::new(transaction),
            bound,
            card_scope,
            rule_set_scopes,
            authority_digest: hash.finalize().into(),
        })
    }

    /// Exact owner-only recovery target on an already held operation row.
    pub(super) fn sdk_recovery_policy_repository<'a, 'db>(
        &'a self,
        actor_scope: &'a mut LockedAuthenticatedActorPolicyScope<'_, 'db>,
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
    pub(super) fn card_creation_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedCardCreationScope<'_, 'db>,
        gateway: &VerifiedUnifiedGatewayContext,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        let context = gateway.context();
        let expected =
            prepare_unified_authorization_request(gateway, "user_card", "create", scope.target())
                .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        if context != scope.context()
            || context.audience != self.route.audience
            || context.method != "POST"
            || !matches!(
                context.path_and_query.as_str(),
                UNIFIED_USER_CARD_ISSUANCE_PATH | UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH
            )
            || context.operation_id.is_none()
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

    /// An empty rule-set creation is checked against the locked tenant target;
    /// subsequent versions and bindings require their own governance checks.
    pub(super) fn rule_set_creation_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedRuleSetCreationScope<'_, 'db>,
        gateway: &VerifiedUnifiedGatewayContext,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        let context = gateway.context();
        let expected =
            prepare_unified_authorization_request(gateway, "rule_set", "create", scope.target())
                .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        if context != scope.context()
            || context.audience != self.route.audience
            || context.method != "POST"
            || !matches!(
                context.path_and_query.as_str(),
                UNIFIED_RULE_SET_CREATION_PATH | UNIFIED_RULE_SET_CREATION_RECONCILE_PATH
            )
            || context.operation_id.is_none()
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

    /// The service must call this separately for every locked old/new tenant
    /// target and repeat those decisions before committing the mapping change.
    pub(super) fn sdk_mapping_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedSdkMappingScope<'_, 'db>,
        gateway: &VerifiedUnifiedGatewayContext,
        bound: &'a BoundUnifiedRequest,
        target_index: usize,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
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
        let actor = scope.actor();
        let rule_sets = scope.rule_sets().to_vec();
        self.locked_transaction_repository(scope.transaction(), bound, actor, &rule_sets)
    }

    /// Bind a read decision to the exact target protected by this transaction.
    pub(super) fn rule_set_read_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedRuleSetReadScope<'_, 'db>,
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
            || parse_unified_rule_set_detail_path(&context.path_and_query)
                != Some(scope.detail().rule_set_id)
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

    /// Bind user-card metadata to the exact locked card and authenticated route.
    pub(super) fn user_card_read_policy_repository<'a, 'db>(
        &'a self,
        scope: &'a mut LockedUserCardReadScope<'_, 'db>,
        gateway: &VerifiedUnifiedGatewayContext,
        bound: &'a BoundUnifiedRequest,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
        let context = gateway.context();
        let expected =
            prepare_unified_authorization_request(gateway, "user_card", "read", scope.target())
                .map_err(|_| UnifiedBootstrapAuthorityError::Request)?;
        if context != scope.context()
            || context.audience != self.route.audience
            || context.method != "GET"
            || context.operation_id.is_some()
            || parse_unified_user_card_detail_path(&context.path_and_query)
                != Some(scope.detail().user_card_id)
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

    /// The collection is limited to tenant-owned objects and the current
    /// rule language has no object-ID predicates. Its target and locked page
    /// are candidates; each returned version still needs publication proof.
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
        requirement: &GovernanceRequirement,
        action: &'a BoundUnifiedGovernanceAction,
    ) -> Result<UnifiedTransactionPolicyRepository<'a, 'db>, UnifiedBootstrapAuthorityError> {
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
        let actor = scope.actor();
        let rule_sets = scope.rule_sets().to_vec();
        self.locked_transaction_repository(scope.transaction(), bound, actor, &rule_sets)
    }
}

#[async_trait::async_trait]
impl UnifiedPolicyRepository for UnifiedTransactionPolicyRepository<'_, '_> {
    async fn capture(
        &self,
        request: &UnifiedPolicyRequest,
        nonce: UnifiedCaptureNonce,
    ) -> Result<UnifiedPolicyEvidence, UnifiedPolicyRepositoryError> {
        let mut transaction = self.transaction.lock().await;
        let pins = UnifiedPolicySnapshotPins {
            database: &self.authority.database,
            governance_public_key: self.authority.signer.verifying_key().to_bytes(),
            registry_generation: self.authority.registry_generation,
            registry_hash: self.authority.registry_hash,
            anchors: &self.authority.anchors,
            limits: self.authority.limits,
            max_gateway_skew_ms: self.authority.max_gateway_skew_ms,
        };
        let (evidence, mirror_observation) = self
            .authority
            .capture_locked_candidate(
                &mut transaction,
                &pins,
                super::mirror_policy::LockedCandidateInput {
                    bound: self.bound,
                    request,
                    scopes: astral_db::unified_policy_snapshot::UnifiedPolicyScopes {
                        card: self.card_scope,
                        rule_sets: &self.rule_set_scopes,
                    },
                    authority_digest: self.authority_digest,
                    nonce,
                },
            )
            .await?;
        self.authority
            .recheck_locked_candidate(&mirror_observation)?;
        let message = unified_authority_attestation_message(request, &evidence, nonce)?;
        let evidence = evidence.with_authority_proof(UnifiedAuthorityProof::from_signature(
            self.authority.signer.sign(&message).to_bytes(),
        ));
        let evidence = self
            .authority
            .attach_locked_candidate(evidence, &mirror_observation)?;
        self.authority
            .recheck_locked_candidate(&mirror_observation)?;
        Ok(evidence)
    }

    async fn persist_deny(
        &self,
        intent: &UnifiedDenyAuditIntent,
    ) -> Result<UnifiedDenyAuditReceipt, UnifiedPolicyRepositoryError> {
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
