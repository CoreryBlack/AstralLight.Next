//! Authorized creation of a tenant-owned, empty rule-set genesis.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use astral_common::unified_gateway::{
    prepare_unified_authorization_request, verify_unified_gateway_headers, ObservedGatewayRequest,
    VerifiedUnifiedGatewayContext, UNIFIED_RULE_SET_CREATION_PATH,
    UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
};
use astral_db::{
    unified_candidate::GovernanceBindingLockError,
    unified_publication::{
        reconcile_dynamic_rule_set_creation, reconcile_dynamic_rule_set_creation_in_transaction,
        stage_dynamic_rule_set_creation, DynamicRuleSetBootstrapError,
        DynamicRuleSetBootstrapMaterial,
    },
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
};
use astral_types::unified_authorization::{
    AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use axum::http::HeaderMap;
use ed25519_dalek::Signer;
use policy_engine::{
    UnifiedMutationProbe, UnifiedMutationProbeDecision, UnifiedMutationRecheck,
    UnifiedMutationRecheckDecision, UnifiedPolicyDecision,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Connection;

use super::UnifiedBootstrapSelfAuthority;

pub(super) const MAX_RULE_SET_CREATION_BODY: usize = 4096;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleSetCreationCommand {
    schema_version: u16,
    operation_id: AuthorizationId,
    rule_set_id: AuthorizationId,
}

struct TrustedRuleSetCreation {
    gateway: VerifiedUnifiedGatewayContext,
    command: RuleSetCreationCommand,
    authority_digest: [u8; 32],
    instance_id: AuthorizationId,
    gateway_deadline: Instant,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RuleSetCreationReceipt {
    operation_id: AuthorizationId,
    rule_set_id: AuthorizationId,
    tenant_id: AuthorizationId,
    initial_version: &'static str,
    initial_timestamp: String,
    initial_hash: String,
    initial_state: &'static str,
}

#[derive(Debug)]
pub(super) enum RuleSetCreationError {
    BadRequest,
    Unauthenticated,
    Denied(Box<UnifiedPolicyDecision>, Instant),
    Conflict,
    Unknown,
}

fn session_error(error: SessionCandidateError) -> RuleSetCreationError {
    match error {
        SessionCandidateError::InvalidBudget
        | SessionCandidateError::Missing
        | SessionCandidateError::Invalid
        | SessionCandidateError::Inactive => RuleSetCreationError::Conflict,
        SessionCandidateError::Timeout
        | SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Database(_) => RuleSetCreationError::Unknown,
    }
}

fn lock_error(error: GovernanceBindingLockError) -> RuleSetCreationError {
    match error {
        GovernanceBindingLockError::InvalidRequest
        | GovernanceBindingLockError::Conflict
        | GovernanceBindingLockError::BudgetExceeded => RuleSetCreationError::Conflict,
        GovernanceBindingLockError::Unknown => RuleSetCreationError::Unknown,
    }
}

fn stage_error(error: DynamicRuleSetBootstrapError) -> RuleSetCreationError {
    match error {
        DynamicRuleSetBootstrapError::Invalid | DynamicRuleSetBootstrapError::Conflict => {
            RuleSetCreationError::Conflict
        }
        DynamicRuleSetBootstrapError::Missing | DynamicRuleSetBootstrapError::Unknown => {
            RuleSetCreationError::Unknown
        }
    }
}

fn audit_id(operation_id: AuthorizationId) -> AuthorizationId {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/rule-set-creation-audit/1\0");
    hash.update(operation_id.as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes == [0; 16] {
        bytes[15] = 1;
    }
    AuthorizationId::from_bytes(bytes)
}

impl UnifiedBootstrapSelfAuthority {
    fn bind_rule_set_creation(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        reconcile_only: bool,
    ) -> Result<TrustedRuleSetCreation, RuleSetCreationError> {
        if actual.audience != self.route.audience
            || actual.method != "POST"
            || actual.path_and_query
                != if reconcile_only {
                    UNIFIED_RULE_SET_CREATION_RECONCILE_PATH
                } else {
                    UNIFIED_RULE_SET_CREATION_PATH
                }
            || actual.body.is_empty()
            || actual.body.len() > MAX_RULE_SET_CREATION_BODY
            || actual.operation_id.is_none()
        {
            return Err(RuleSetCreationError::BadRequest);
        }
        let command: RuleSetCreationCommand =
            serde_json::from_slice(actual.body).map_err(|_| RuleSetCreationError::BadRequest)?;
        if command.schema_version != 1
            || [command.operation_id, command.rule_set_id]
                .iter()
                .any(|id| id.as_bytes() == &[0; 16])
            || actual.operation_id != Some(command.operation_id)
        {
            return Err(RuleSetCreationError::BadRequest);
        }
        let clock_started = Instant::now();
        let now_ms: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RuleSetCreationError::Unknown)?
            .as_millis()
            .try_into()
            .map_err(|_| RuleSetCreationError::Unknown)?;
        let gateway = verify_unified_gateway_headers(
            &self.gateway_secret,
            headers,
            actual,
            now_ms,
            self.max_gateway_skew_ms,
            MAX_RULE_SET_CREATION_BODY,
        )
        .map_err(|_| RuleSetCreationError::Unauthenticated)?;
        let gateway_deadline = gateway
            .transport_deadline(clock_started, now_ms, self.max_gateway_skew_ms)
            .map_err(|_| RuleSetCreationError::Unknown)?;
        Ok(TrustedRuleSetCreation {
            gateway,
            command,
            authority_digest: self.authority_digest,
            instance_id: self.instance_id,
            gateway_deadline,
        })
    }

    pub(super) async fn create_rule_set_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<
        (
            RuleSetCreationReceipt,
            Box<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        RuleSetCreationError,
    > {
        self.process_rule_set_creation(headers, actual, false).await
    }

    pub(super) async fn reconcile_rule_set_creation_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<
        (
            RuleSetCreationReceipt,
            Box<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        RuleSetCreationError,
    > {
        self.process_rule_set_creation(headers, actual, true).await
    }

    async fn process_rule_set_creation(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        reconcile_only: bool,
    ) -> Result<
        (
            RuleSetCreationReceipt,
            Box<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        RuleSetCreationError,
    > {
        let trusted = self.bind_rule_set_creation(headers, actual, reconcile_only)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.create_rule_set_inner(&trusted, reconcile_only),
        )
        .await
        .unwrap_or(Err(RuleSetCreationError::Unknown));
        let result = if Instant::now() >= trusted.gateway_deadline {
            Err(RuleSetCreationError::Unknown)
        } else {
            result
        };
        let outcome = match &result {
            Ok(_) => "verified",
            Err(RuleSetCreationError::BadRequest) => "invalid",
            Err(RuleSetCreationError::Unauthenticated) => "unauthenticated",
            Err(RuleSetCreationError::Denied(..)) => "denied",
            Err(RuleSetCreationError::Conflict) => "conflict",
            Err(RuleSetCreationError::Unknown) => "unknown",
        };
        metrics::histogram!("astral_unified_rule_set_creation_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_rule_set_creation_total", "outcome" => outcome)
            .increment(1);
        result
    }

    async fn create_rule_set_inner(
        &self,
        trusted: &TrustedRuleSetCreation,
        reconcile_only: bool,
    ) -> Result<
        (
            RuleSetCreationReceipt,
            Box<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        RuleSetCreationError,
    > {
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
        {
            return Err(RuleSetCreationError::Conflict);
        }
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| RuleSetCreationError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| RuleSetCreationError::Unknown)?;
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| RuleSetCreationError::Unknown)?;
        let staged: Result<
            (
                PublicationBootstrapAnchor,
                DynamicRuleSetBootstrapMaterial,
                bool,
                Box<policy_engine::UnifiedMutationCandidate>,
            ),
            RuleSetCreationError,
        > = async {
            let context = trusted.gateway.context();
            let mut session = lock_access_session_candidate(
                &mut tx,
                &self.database,
                &trusted.gateway,
                context.issued_at_ms / 1_000,
                self.limits.timeout,
            )
            .await
            .map_err(session_error)?;
            let mut actor = session
                .lock_actor_policy_scope(&self.database, self.limits.timeout)
                .await
                .map_err(session_error)?;
            let mut scope = actor
                .lock_rule_set_creation(
                    &self.database,
                    &trusted.gateway,
                    trusted.command.rule_set_id,
                    self.limits.timeout,
                )
                .await
                .map_err(|error| {
                    if reconcile_only {
                        RuleSetCreationError::Unknown
                    } else {
                        lock_error(error)
                    }
                })?;
            let bound = prepare_unified_authorization_request(
                &trusted.gateway,
                "rule_set",
                "create",
                scope.target(),
            )
            .map_err(|_| RuleSetCreationError::Conflict)?;
            let request = bound
                .policy_request(audit_id(trusted.command.operation_id), self.limits.timeout)
                .map_err(|_| RuleSetCreationError::Unknown)?;
            let engine = self
                .policy_engine()
                .map_err(|_| RuleSetCreationError::Unknown)?;
            let repository = self
                .rule_set_creation_policy_repository(&mut scope, &trusted.gateway, &bound)
                .map_err(|_| RuleSetCreationError::Unknown)?;
            let probe =
                UnifiedMutationProbe::new(&request).map_err(|_| RuleSetCreationError::Unknown)?;
            let candidate = match engine.evaluate(&probe, &repository).await {
                UnifiedMutationProbeDecision::Candidate(candidate) => candidate,
                UnifiedMutationProbeDecision::Rejected(
                    decision @ UnifiedPolicyDecision::Deny { .. },
                ) => {
                    return Err(RuleSetCreationError::Denied(
                        Box::new(decision),
                        trusted.gateway_deadline,
                    ));
                }
                UnifiedMutationProbeDecision::Rejected(_) => {
                    return Err(RuleSetCreationError::Unknown);
                }
            };
            drop(repository);
            let now = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(lock_error)?;
            if !candidate.matches_request_at(&request, now) {
                return Err(RuleSetCreationError::Conflict);
            }
            let valid_until = candidate
                .valid_until()
                .min(now.checked_add(120).ok_or(RuleSetCreationError::Unknown)?);
            if valid_until <= now {
                return Err(RuleSetCreationError::Conflict);
            }
            let existing = scope.existing();
            if reconcile_only && !existing {
                return Err(RuleSetCreationError::Unknown);
            }
            let (anchor, material) = if existing {
                let publication_scope = PublicationScope {
                    tenant_id: context.identity.tenant_id,
                    aggregate_id: trusted.command.rule_set_id,
                    kind: PublicationScopeKind::SharedRuleSet,
                };
                let receipt = reconcile_dynamic_rule_set_creation_in_transaction(
                    scope.transaction(),
                    &self.database,
                    publication_scope,
                    self.signer.verifying_key().to_bytes(),
                    self.limits.timeout,
                )
                .await
                .map_err(|_| RuleSetCreationError::Unknown)?;
                let material = receipt.material();
                if material.operation_id != trusted.command.operation_id
                    || material.rule_set_id != trusted.command.rule_set_id
                    || material.actor != context.identity
                    || material.request_digest != context.body_digest
                {
                    return Err(RuleSetCreationError::Conflict);
                }
                (receipt.anchor().clone(), material.clone())
            } else {
                let mut decisions = Sha256::new();
                decisions
                    .update(b"astrallight/unified-authorization/rule-set-creation-decision/1\0");
                decisions.update(trusted.command.operation_id.as_bytes());
                decisions.update(scope.scope_id().as_bytes());
                decisions.update(request.request_digest());
                decisions.update(candidate.evidence_digest());
                decisions.update(candidate.observed_at().to_be_bytes());
                decisions.update(candidate.valid_until().to_be_bytes());
                let material = DynamicRuleSetBootstrapMaterial {
                    database_fingerprint: self.database.fingerprint(),
                    operation_id: trusted.command.operation_id,
                    tenant_id: context.identity.tenant_id,
                    rule_set_id: trusted.command.rule_set_id,
                    actor: context.identity,
                    actor_session_id: context.session_id,
                    scope_id: scope.scope_id(),
                    request_digest: context.body_digest,
                    decisions_digest: decisions.finalize().into(),
                    issued_at: now,
                    valid_until,
                };
                let signature = self
                    .signer
                    .sign(&material.signature_message().map_err(stage_error)?)
                    .to_bytes();
                let anchor = stage_dynamic_rule_set_creation(
                    &mut scope,
                    &self.database,
                    &material,
                    signature,
                    self.signer.verifying_key().to_bytes(),
                    self.limits.timeout,
                )
                .await
                .map_err(stage_error)?;
                (anchor, material)
            };
            let repository = self
                .rule_set_creation_policy_repository(&mut scope, &trusted.gateway, &bound)
                .map_err(|_| RuleSetCreationError::Unknown)?;
            let recheck = UnifiedMutationRecheck::new(&request, &candidate)
                .map_err(|_| RuleSetCreationError::Unknown)?;
            if engine.evaluate(&recheck, &repository).await
                != UnifiedMutationRecheckDecision::Unchanged
            {
                return Err(RuleSetCreationError::Unknown);
            }
            drop(repository);
            let later = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(lock_error)?;
            if later < now || later >= valid_until || !candidate.matches_request_at(&request, later)
            {
                return Err(RuleSetCreationError::Conflict);
            }
            Ok((anchor, material, existing, candidate))
        }
        .await;
        let (anchor, material, existing, candidate) = match staged {
            Ok(staged) => staged,
            Err(error) => {
                return match tx.rollback().await {
                    Ok(()) => Err(error),
                    Err(_) => Err(RuleSetCreationError::Unknown),
                };
            }
        };
        if Instant::now() >= trusted.gateway_deadline || candidate.remaining().is_none() {
            tx.rollback()
                .await
                .map_err(|_| RuleSetCreationError::Unknown)?;
            return Err(RuleSetCreationError::Unknown);
        }
        let mut pending_commit = super::commit_uncertainty::PendingCommitIsolation::new(
            self.local_request_fence.as_ref(),
        );
        if existing {
            tx.rollback()
                .await
                .map_err(|_| RuleSetCreationError::Unknown)?;
        } else {
            pending_commit.arm();
            tx.commit()
                .await
                .map_err(|_| RuleSetCreationError::Unknown)?;
        }
        drop(connection);
        let receipt = reconcile_dynamic_rule_set_creation(
            &self.pool,
            &self.database,
            anchor.scope(),
            self.signer.verifying_key().to_bytes(),
            self.limits.timeout,
        )
        .await
        .map_err(|_| RuleSetCreationError::Unknown)?;
        if receipt.anchor() != &anchor || receipt.material() != &material {
            return Err(RuleSetCreationError::Unknown);
        }
        pending_commit.resolved();
        Ok((
            RuleSetCreationReceipt {
                operation_id: trusted.command.operation_id,
                rule_set_id: trusted.command.rule_set_id,
                tenant_id: trusted.gateway.context().identity.tenant_id,
                initial_version: "1",
                initial_timestamp: material.issued_at.to_string(),
                initial_hash: hex::encode(material.initial_version().hash),
                initial_state: "EMPTY_UNCONFIRMED",
            },
            candidate,
            trusted.gateway_deadline,
        ))
    }
}
