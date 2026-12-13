//! Governed creation of an initially unbound user card for an existing user.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use astral_common::unified_gateway::{
    prepare_unified_authorization_request, verify_unified_gateway_headers, ObservedGatewayRequest,
    VerifiedUnifiedGatewayContext, UNIFIED_USER_CARD_ISSUANCE_PATH,
    UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
};
use astral_db::{
    unified_candidate::GovernanceBindingLockError,
    unified_publication::{
        reconcile_dynamic_card_creation, reconcile_dynamic_card_creation_in_transaction,
        stage_dynamic_card_creation, DynamicCardBootstrapError, DynamicCardBootstrapMaterial,
    },
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
};
use astral_types::unified_authorization::{AuthorizationId, PublicationBootstrapAnchor};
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

pub(super) const MAX_ISSUANCE_BODY: usize = 4096;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CardIssuanceCommand {
    schema_version: u16,
    operation_id: AuthorizationId,
    beneficiary_user_id: AuthorizationId,
    user_card_id: AuthorizationId,
}

struct TrustedCardIssuance {
    gateway: VerifiedUnifiedGatewayContext,
    command: CardIssuanceCommand,
    authority_digest: [u8; 32],
    instance_id: AuthorizationId,
    gateway_deadline: Instant,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CardIssuanceReceipt {
    operation_id: AuthorizationId,
    user_card_id: AuthorizationId,
    tenant_id: AuthorizationId,
    initial_state: &'static str,
}

#[derive(Debug)]
pub(super) enum CardIssuanceError {
    BadRequest,
    Unauthenticated,
    Denied(Box<UnifiedPolicyDecision>, Instant),
    Conflict,
    Unknown,
}

fn session_error(error: SessionCandidateError) -> CardIssuanceError {
    match error {
        SessionCandidateError::InvalidBudget
        | SessionCandidateError::Missing
        | SessionCandidateError::Invalid
        | SessionCandidateError::Inactive => CardIssuanceError::Conflict,
        SessionCandidateError::Timeout
        | SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Database(_) => CardIssuanceError::Unknown,
    }
}

fn lock_error(error: GovernanceBindingLockError) -> CardIssuanceError {
    match error {
        GovernanceBindingLockError::InvalidRequest
        | GovernanceBindingLockError::Conflict
        | GovernanceBindingLockError::BudgetExceeded => CardIssuanceError::Conflict,
        GovernanceBindingLockError::Unknown => CardIssuanceError::Unknown,
    }
}

fn stage_error(error: DynamicCardBootstrapError) -> CardIssuanceError {
    match error {
        DynamicCardBootstrapError::Invalid | DynamicCardBootstrapError::Conflict => {
            CardIssuanceError::Conflict
        }
        DynamicCardBootstrapError::Missing | DynamicCardBootstrapError::Unknown => {
            CardIssuanceError::Unknown
        }
    }
}

fn audit_id(operation_id: AuthorizationId) -> AuthorizationId {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/card-issuance-audit/1\0");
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
    fn bind_card_issuance(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        reconcile_only: bool,
    ) -> Result<TrustedCardIssuance, CardIssuanceError> {
        if actual.audience != self.route.audience
            || actual.method != "POST"
            || actual.path_and_query
                != if reconcile_only {
                    UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH
                } else {
                    UNIFIED_USER_CARD_ISSUANCE_PATH
                }
            || actual.body.is_empty()
            || actual.body.len() > MAX_ISSUANCE_BODY
            || actual.operation_id.is_none()
        {
            return Err(CardIssuanceError::BadRequest);
        }
        let command: CardIssuanceCommand =
            serde_json::from_slice(actual.body).map_err(|_| CardIssuanceError::BadRequest)?;
        if command.schema_version != 1
            || [
                command.operation_id,
                command.beneficiary_user_id,
                command.user_card_id,
            ]
            .iter()
            .any(|id| id.as_bytes() == &[0; 16])
            || actual.operation_id != Some(command.operation_id)
        {
            return Err(CardIssuanceError::BadRequest);
        }
        let clock_started = Instant::now();
        let now_ms: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CardIssuanceError::Unknown)?
            .as_millis()
            .try_into()
            .map_err(|_| CardIssuanceError::Unknown)?;
        let gateway = verify_unified_gateway_headers(
            &self.gateway_secret,
            headers,
            actual,
            now_ms,
            self.max_gateway_skew_ms,
            MAX_ISSUANCE_BODY,
        )
        .map_err(|_| CardIssuanceError::Unauthenticated)?;
        let gateway_deadline = gateway
            .transport_deadline(clock_started, now_ms, self.max_gateway_skew_ms)
            .map_err(|_| CardIssuanceError::Unknown)?;
        Ok(TrustedCardIssuance {
            gateway,
            command,
            authority_digest: self.authority_digest,
            instance_id: self.instance_id,
            gateway_deadline,
        })
    }

    pub(super) async fn issue_card_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<
        (
            CardIssuanceReceipt,
            Box<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        CardIssuanceError,
    > {
        self.process_card_issuance(headers, actual, false).await
    }

    pub(super) async fn reconcile_card_issuance_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<
        (
            CardIssuanceReceipt,
            Box<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        CardIssuanceError,
    > {
        self.process_card_issuance(headers, actual, true).await
    }

    async fn process_card_issuance(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        reconcile_only: bool,
    ) -> Result<
        (
            CardIssuanceReceipt,
            Box<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        CardIssuanceError,
    > {
        let trusted = self.bind_card_issuance(headers, actual, reconcile_only)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.issue_card_inner(&trusted, reconcile_only),
        )
        .await
        .unwrap_or(Err(CardIssuanceError::Unknown));
        let result = if Instant::now() >= trusted.gateway_deadline {
            Err(CardIssuanceError::Unknown)
        } else {
            result
        };
        let outcome = match &result {
            Ok(_) => "verified",
            Err(CardIssuanceError::BadRequest) => "invalid",
            Err(CardIssuanceError::Unauthenticated) => "unauthenticated",
            Err(CardIssuanceError::Denied(..)) => "denied",
            Err(CardIssuanceError::Conflict) => "conflict",
            Err(CardIssuanceError::Unknown) => "unknown",
        };
        metrics::histogram!("astral_unified_card_issuance_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_card_issuance_total", "outcome" => outcome).increment(1);
        result
    }

    async fn issue_card_inner(
        &self,
        trusted: &TrustedCardIssuance,
        reconcile_only: bool,
    ) -> Result<
        (
            CardIssuanceReceipt,
            Box<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        CardIssuanceError,
    > {
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
        {
            return Err(CardIssuanceError::Conflict);
        }
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| CardIssuanceError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| CardIssuanceError::Unknown)?;
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| CardIssuanceError::Unknown)?;
        let staged: Result<
            (
                PublicationBootstrapAnchor,
                DynamicCardBootstrapMaterial,
                bool,
                Box<policy_engine::UnifiedMutationCandidate>,
            ),
            CardIssuanceError,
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
                .lock_card_creation(
                    &self.database,
                    &trusted.gateway,
                    trusted.command.beneficiary_user_id,
                    trusted.command.user_card_id,
                    self.limits.timeout,
                )
                .await
                .map_err(|error| {
                    if reconcile_only {
                        CardIssuanceError::Unknown
                    } else {
                        lock_error(error)
                    }
                })?;
            let bound = prepare_unified_authorization_request(
                &trusted.gateway,
                "user_card",
                "create",
                scope.target(),
            )
            .map_err(|_| CardIssuanceError::Conflict)?;
            let request = bound
                .policy_request(audit_id(trusted.command.operation_id), self.limits.timeout)
                .map_err(|_| CardIssuanceError::Unknown)?;
            let engine = self
                .policy_engine()
                .map_err(|_| CardIssuanceError::Unknown)?;
            let repository = self
                .card_creation_policy_repository(&mut scope, &trusted.gateway, &bound)
                .map_err(|_| CardIssuanceError::Unknown)?;
            let probe =
                UnifiedMutationProbe::new(&request).map_err(|_| CardIssuanceError::Unknown)?;
            let candidate = match engine.evaluate(&probe, &repository).await {
                UnifiedMutationProbeDecision::Candidate(candidate) => candidate,
                UnifiedMutationProbeDecision::Rejected(
                    decision @ UnifiedPolicyDecision::Deny { .. },
                ) => {
                    return Err(CardIssuanceError::Denied(
                        Box::new(decision),
                        trusted.gateway_deadline,
                    ));
                }
                UnifiedMutationProbeDecision::Rejected(_) => {
                    return Err(CardIssuanceError::Unknown);
                }
            };
            drop(repository);
            let now = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(lock_error)?;
            if !candidate.matches_request_at(&request, now) {
                return Err(CardIssuanceError::Conflict);
            }
            let valid_until = candidate
                .valid_until()
                .min(now.checked_add(120).ok_or(CardIssuanceError::Unknown)?);
            if valid_until <= now {
                return Err(CardIssuanceError::Conflict);
            }
            let existing = scope.existing();
            if reconcile_only && !existing {
                return Err(CardIssuanceError::Unknown);
            }
            let (anchor, material) = if existing {
                let publication_scope = astral_types::unified_authorization::PublicationScope {
                    tenant_id: context.identity.tenant_id,
                    aggregate_id: trusted.command.user_card_id,
                    kind: astral_types::unified_authorization::PublicationScopeKind::CardBindings,
                };
                let receipt = reconcile_dynamic_card_creation_in_transaction(
                    scope.transaction(),
                    &self.database,
                    publication_scope,
                    self.signer.verifying_key().to_bytes(),
                    self.limits.timeout,
                )
                .await
                .map_err(|_| CardIssuanceError::Unknown)?;
                let material = receipt.material();
                if material.operation_id != trusted.command.operation_id
                    || material.user_card_id != trusted.command.user_card_id
                    || material.beneficiary_user_id != trusted.command.beneficiary_user_id
                    || material.actor != context.identity
                    || material.request_digest != context.body_digest
                {
                    return Err(CardIssuanceError::Conflict);
                }
                (receipt.anchor().clone(), material.clone())
            } else {
                let mut decisions = Sha256::new();
                decisions.update(b"astrallight/unified-authorization/card-issuance-decision/1\0");
                decisions.update(trusted.command.operation_id.as_bytes());
                decisions.update(scope.scope_id().as_bytes());
                decisions.update(request.request_digest());
                decisions.update(candidate.evidence_digest());
                decisions.update(candidate.observed_at().to_be_bytes());
                decisions.update(candidate.valid_until().to_be_bytes());
                let material = DynamicCardBootstrapMaterial {
                    database_fingerprint: self.database.fingerprint(),
                    operation_id: trusted.command.operation_id,
                    tenant_id: context.identity.tenant_id,
                    user_card_id: trusted.command.user_card_id,
                    beneficiary_user_id: trusted.command.beneficiary_user_id,
                    actor: context.identity,
                    actor_session_id: context.session_id,
                    scope_id: scope.scope_id(),
                    request_digest: context.body_digest,
                    decisions_digest: decisions.finalize().into(),
                    issued_at: now,
                    valid_until,
                };
                let message = material.signature_message().map_err(stage_error)?;
                let signature = self.signer.sign(&message).to_bytes();
                let anchor = stage_dynamic_card_creation(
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
                .card_creation_policy_repository(&mut scope, &trusted.gateway, &bound)
                .map_err(|_| CardIssuanceError::Unknown)?;
            let recheck = UnifiedMutationRecheck::new(&request, &candidate)
                .map_err(|_| CardIssuanceError::Unknown)?;
            if engine.evaluate(&recheck, &repository).await
                != UnifiedMutationRecheckDecision::Unchanged
            {
                return Err(CardIssuanceError::Unknown);
            }
            drop(repository);
            let later = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(lock_error)?;
            if later < now || later >= valid_until || !candidate.matches_request_at(&request, later)
            {
                return Err(CardIssuanceError::Conflict);
            }
            Ok((anchor, material, existing, candidate))
        }
        .await;
        let (anchor, material, existing, candidate) = match staged {
            Ok(staged) => staged,
            Err(error) => {
                return match tx.rollback().await {
                    Ok(()) => Err(error),
                    Err(_) => Err(CardIssuanceError::Unknown),
                };
            }
        };
        if Instant::now() >= trusted.gateway_deadline || candidate.remaining().is_none() {
            tx.rollback()
                .await
                .map_err(|_| CardIssuanceError::Unknown)?;
            return Err(CardIssuanceError::Unknown);
        }
        let mut pending_commit = super::commit_uncertainty::PendingCommitIsolation::new(
            self.local_request_fence.as_ref(),
        );
        if existing {
            tx.rollback()
                .await
                .map_err(|_| CardIssuanceError::Unknown)?;
        } else {
            pending_commit.arm();
            tx.commit().await.map_err(|_| CardIssuanceError::Unknown)?;
        }
        drop(connection);
        let receipt = reconcile_dynamic_card_creation(
            &self.pool,
            &self.database,
            anchor.scope(),
            self.signer.verifying_key().to_bytes(),
            self.limits.timeout,
        )
        .await
        .map_err(|_| CardIssuanceError::Unknown)?;
        if receipt.anchor() != &anchor || receipt.material() != &material {
            return Err(CardIssuanceError::Unknown);
        }
        pending_commit.resolved();
        Ok((
            CardIssuanceReceipt {
                operation_id: trusted.command.operation_id,
                user_card_id: trusted.command.user_card_id,
                tenant_id: trusted.gateway.context().identity.tenant_id,
                initial_state: "UNBOUND",
            },
            candidate,
            trusted.gateway_deadline,
        ))
    }
}
