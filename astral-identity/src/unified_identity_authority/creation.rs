//! Same-writer, policy-checked creation of an identity without a user card.

use std::time::Instant;

use argon2::password_hash::PasswordHash;
use astral_common::{
    middleware::constant_time_eq,
    password_hash::bounded_argon2id_password_hash,
    unified_gateway::{
        prepare_unified_authorization_request, ObservedGatewayRequest,
        VerifiedUnifiedGatewayContext, UNIFIED_USER_CREATION_PATH,
        UNIFIED_USER_CREATION_RECONCILE_PATH,
    },
};
use astral_db::{
    unified_candidate::{
        GovernanceBindingLockError, IdentityCreationTarget, LockedIdentityCreationScope,
    },
    unified_session_candidate::{lock_access_session_candidate, SessionCandidateError},
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use axum::http::HeaderMap;
use policy_engine::{
    UnifiedMutationProbe, UnifiedMutationProbeDecision, UnifiedMutationRecheck,
    UnifiedMutationRecheckDecision, UnifiedPolicyDecision,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, Row, Transaction};

use super::UnifiedIdentityAuthority;

/// The password verifier is sensitive; this command must never be logged.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IdentityCreationCommand {
    schema_version: u16,
    operation_id: AuthorizationId,
    user_id: AuthorizationId,
    identity_card_id: AuthorizationId,
    credential_id: AuthorizationId,
    login_name: String,
    password_hash: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct IdentityCreationReceipt {
    operation_id: AuthorizationId,
    user_id: AuthorizationId,
    identity_card_id: AuthorizationId,
    scope_tenant_id: AuthorizationId,
    initial_state: &'static str,
}

#[derive(Debug)]
pub(super) enum IdentityCreationError {
    BadRequest,
    Unauthenticated,
    Denied(Box<UnifiedPolicyDecision>),
    Conflict,
    Unknown,
}

struct TrustedCreation {
    gateway: VerifiedUnifiedGatewayContext,
    command: IdentityCreationCommand,
    gateway_deadline: Instant,
}

#[derive(PartialEq, Eq)]
struct Material {
    operation: AuthorizationId,
    actor: CandidateIdentity,
    session_id: AuthorizationId,
    user: AuthorizationId,
    identity_card: AuthorizationId,
    credential: AuthorizationId,
    request_digest: [u8; 32],
    decision_digest: [u8; 32],
    created_at: i64,
}

fn audit_id(operation: AuthorizationId) -> AuthorizationId {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-identity/creation-audit/1\0");
    hash.update(operation.as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes == [0; 16] {
        bytes[15] = 1;
    }
    AuthorizationId::from_bytes(bytes)
}

fn valid_password_hash(value: &str) -> bool {
    if value.len() > 1024 || !bounded_argon2id_password_hash(value) {
        return false;
    }
    let Ok(hash) = PasswordHash::new(value) else {
        return false;
    };
    let Some(salt) = hash.salt else {
        return false;
    };
    let mut bytes = [0; 64];
    salt.decode_b64(&mut bytes)
        .is_ok_and(|decoded| decoded.len() >= 16)
}

fn session_error(error: SessionCandidateError) -> IdentityCreationError {
    match error {
        SessionCandidateError::InvalidBudget
        | SessionCandidateError::Missing
        | SessionCandidateError::Invalid
        | SessionCandidateError::Inactive => IdentityCreationError::Conflict,
        SessionCandidateError::Timeout
        | SessionCandidateError::AuthorityUnavailable
        | SessionCandidateError::Database(_) => IdentityCreationError::Unknown,
    }
}
fn lock_error(error: GovernanceBindingLockError) -> IdentityCreationError {
    match error {
        GovernanceBindingLockError::InvalidRequest
        | GovernanceBindingLockError::Conflict
        | GovernanceBindingLockError::BudgetExceeded => IdentityCreationError::Conflict,
        GovernanceBindingLockError::Unknown => IdentityCreationError::Unknown,
    }
}
fn write_error(error: sqlx::Error) -> IdentityCreationError {
    if error
        .as_database_error()
        .and_then(|error| error.code())
        .as_deref()
        == Some("23000")
    {
        IdentityCreationError::Conflict
    } else {
        IdentityCreationError::Unknown
    }
}
fn array<const N: usize>(value: Vec<u8>) -> Result<[u8; N], IdentityCreationError> {
    value.try_into().map_err(|_| IdentityCreationError::Unknown)
}
fn id(value: Vec<u8>) -> Result<AuthorizationId, IdentityCreationError> {
    Ok(AuthorizationId::from_bytes(array(value)?))
}

impl UnifiedIdentityAuthority {
    fn bind_creation(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        reconcile_only: bool,
    ) -> Result<TrustedCreation, IdentityCreationError> {
        let expected_path = if reconcile_only {
            UNIFIED_USER_CREATION_RECONCILE_PATH
        } else {
            UNIFIED_USER_CREATION_PATH
        };
        if actual.path_and_query != expected_path {
            return Err(IdentityCreationError::BadRequest);
        }
        let gateway = self
            .bind_gateway(headers, actual)
            .map_err(|_| IdentityCreationError::Unauthenticated)?;
        let gateway_deadline = gateway
            .local_transport_deadline()
            .ok_or(IdentityCreationError::Unknown)?;
        let command: IdentityCreationCommand =
            serde_json::from_slice(actual.body).map_err(|_| IdentityCreationError::BadRequest)?;
        if command.schema_version != 1
            || actual.operation_id != Some(command.operation_id)
            || [
                command.operation_id,
                command.user_id,
                command.identity_card_id,
                command.credential_id,
            ]
            .iter()
            .any(|id| id.as_bytes() == &[0; 16])
            || command.login_name.is_empty()
            || command.login_name.len() > 255
            || command.login_name.trim() != command.login_name
            || command.login_name.chars().any(char::is_control)
            || !valid_password_hash(&command.password_hash)
        {
            return Err(IdentityCreationError::BadRequest);
        }
        Ok(TrustedCreation {
            gateway,
            command,
            gateway_deadline,
        })
    }

    pub(super) async fn create_identity_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<IdentityCreationReceipt, IdentityCreationError> {
        self.process_identity_creation(headers, actual, false).await
    }

    pub(super) async fn reconcile_identity_creation_http(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
    ) -> Result<IdentityCreationReceipt, IdentityCreationError> {
        self.process_identity_creation(headers, actual, true).await
    }

    async fn process_identity_creation(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        reconcile_only: bool,
    ) -> Result<IdentityCreationReceipt, IdentityCreationError> {
        let trusted = self.bind_creation(headers, actual, reconcile_only)?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.limits.timeout,
            self.create_identity_inner(&trusted, reconcile_only),
        )
        .await
        .unwrap_or(Err(IdentityCreationError::Unknown));
        let result = if Instant::now() >= trusted.gateway_deadline {
            Err(IdentityCreationError::Unknown)
        } else {
            result
        };
        let outcome = match &result {
            Ok(_) => "verified",
            Err(IdentityCreationError::BadRequest) => "invalid",
            Err(IdentityCreationError::Unauthenticated) => "unauthenticated",
            Err(IdentityCreationError::Denied(_)) => "denied",
            Err(IdentityCreationError::Conflict) => "conflict",
            Err(IdentityCreationError::Unknown) => "unknown",
        };
        metrics::histogram!("astral_unified_identity_creation_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_identity_creation_total", "outcome" => outcome)
            .increment(1);
        result
    }

    async fn create_identity_inner(
        &self,
        trusted: &TrustedCreation,
        reconcile_only: bool,
    ) -> Result<IdentityCreationReceipt, IdentityCreationError> {
        let context = trusted.gateway.context();
        let command = &trusted.command;
        let target = || IdentityCreationTarget {
            user_id: command.user_id,
            identity_card_id: command.identity_card_id,
            credential_id: command.credential_id,
            login_name: &command.login_name,
        };
        let mut connection = self
            .pool
            .acquire()
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        let staged: Result<(Material, bool), IdentityCreationError> = async {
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
                .lock_identity_creation(
                    &self.database,
                    &trusted.gateway,
                    target(),
                    self.limits.timeout,
                )
                .await
                .map_err(|error| {
                    if reconcile_only {
                        IdentityCreationError::Unknown
                    } else {
                        lock_error(error)
                    }
                })?;
            if !scope.matches_target(&target()) {
                return Err(IdentityCreationError::Conflict);
            }
            let bound = prepare_unified_authorization_request(
                &trusted.gateway,
                "identity_users",
                "create",
                scope.target(),
            )
            .map_err(|_| IdentityCreationError::Conflict)?;
            let request = bound
                .policy_request(audit_id(command.operation_id), self.limits.timeout)
                .map_err(|_| IdentityCreationError::Unknown)?;
            let engine = self
                .policy_engine()
                .map_err(|_| IdentityCreationError::Unknown)?;
            let repository = self
                .creation_repository(&mut scope, &trusted.gateway, &bound)
                .map_err(|_| IdentityCreationError::Unknown)?;
            let probe =
                UnifiedMutationProbe::new(&request).map_err(|_| IdentityCreationError::Unknown)?;
            let candidate = match engine.evaluate(&probe, &repository).await {
                UnifiedMutationProbeDecision::Candidate(candidate) => candidate,
                UnifiedMutationProbeDecision::Rejected(
                    decision @ UnifiedPolicyDecision::Deny { .. },
                ) => return Err(IdentityCreationError::Denied(Box::new(decision))),
                UnifiedMutationProbeDecision::Rejected(_) => {
                    return Err(IdentityCreationError::Unknown)
                }
            };
            drop(repository);
            let now = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(lock_error)?;
            if !candidate.matches_request_at(&request, now) {
                return Err(IdentityCreationError::Conflict);
            }
            let valid_until = candidate
                .valid_until()
                .min(now.checked_add(120).ok_or(IdentityCreationError::Unknown)?);
            if valid_until <= now {
                return Err(IdentityCreationError::Conflict);
            }
            let existing = scope.existing();
            if reconcile_only && !existing {
                return Err(IdentityCreationError::Unknown);
            }
            let material = if existing {
                read_material(
                    scope.transaction(),
                    command,
                    context.identity,
                    context.body_digest,
                )
                .await?
            } else {
                let mut hash = Sha256::new();
                hash.update(b"astrallight/unified-identity/creation-decision/1\0");
                hash.update(command.operation_id.as_bytes());
                hash.update(scope.scope_id().as_bytes());
                hash.update(request.request_digest());
                hash.update(candidate.evidence_digest());
                hash.update(candidate.observed_at().to_be_bytes());
                hash.update(candidate.valid_until().to_be_bytes());
                let material = Material {
                    operation: command.operation_id,
                    actor: context.identity,
                    session_id: context.session_id,
                    user: command.user_id,
                    identity_card: command.identity_card_id,
                    credential: command.credential_id,
                    request_digest: context.body_digest,
                    decision_digest: hash.finalize().into(),
                    created_at: now,
                };
                insert_material(&mut scope, command, &material).await?;
                material
            };
            let repository = self
                .creation_repository(&mut scope, &trusted.gateway, &bound)
                .map_err(|_| IdentityCreationError::Unknown)?;
            let recheck = UnifiedMutationRecheck::new(&request, &candidate)
                .map_err(|_| IdentityCreationError::Unknown)?;
            if engine.evaluate(&recheck, &repository).await
                != UnifiedMutationRecheckDecision::Unchanged
            {
                return Err(IdentityCreationError::Unknown);
            }
            drop(repository);
            let later = scope
                .database_time(&self.database, self.limits.timeout)
                .await
                .map_err(lock_error)?;
            if later < now || later >= valid_until || !candidate.matches_request_at(&request, later)
            {
                return Err(IdentityCreationError::Conflict);
            }
            Ok((material, existing))
        }
        .await;
        let (material, existing) = match staged {
            Ok(value) => value,
            Err(error) => {
                return match tx.rollback().await {
                    Ok(()) => Err(error),
                    Err(_) => Err(IdentityCreationError::Unknown),
                }
            }
        };
        if Instant::now() >= trusted.gateway_deadline {
            tx.rollback()
                .await
                .map_err(|_| IdentityCreationError::Unknown)?;
            return Err(IdentityCreationError::Unknown);
        }
        if existing {
            tx.rollback()
                .await
                .map_err(|_| IdentityCreationError::Unknown)?;
        } else {
            tx.commit()
                .await
                .map_err(|_| IdentityCreationError::Unknown)?;
        }
        drop(connection);
        let mut verify = self
            .pool
            .acquire()
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        verify.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *verify)
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        let mut verify_tx = verify
            .begin()
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        self.database
            .verify_in_tx(&mut verify_tx)
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        let observed = read_material(
            &mut verify_tx,
            command,
            context.identity,
            context.body_digest,
        )
        .await?;
        self.database
            .verify_in_tx(&mut verify_tx)
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        verify_tx
            .rollback()
            .await
            .map_err(|_| IdentityCreationError::Unknown)?;
        if observed != material {
            return Err(IdentityCreationError::Unknown);
        }
        Ok(IdentityCreationReceipt {
            operation_id: command.operation_id,
            user_id: command.user_id,
            identity_card_id: command.identity_card_id,
            scope_tenant_id: context.identity.tenant_id,
            initial_state: "IDENTITY_ONLY",
        })
    }
}

async fn insert_material(
    scope: &mut LockedIdentityCreationScope<'_, '_>,
    command: &IdentityCreationCommand,
    value: &Material,
) -> Result<(), IdentityCreationError> {
    if scope.context().path_and_query != UNIFIED_USER_CREATION_PATH || scope.existing() {
        return Err(IdentityCreationError::Conflict);
    }
    let tx = scope.transaction();
    sqlx::query("INSERT INTO unified_auth_user (user_id,user_state) VALUES (?,'ACTIVE')")
        .bind(value.user.as_bytes().as_slice())
        .execute(&mut **tx)
        .await
        .map_err(write_error)?;
    sqlx::query("INSERT INTO unified_auth_identity_card (identity_card_id,user_id,generation,identity_state) VALUES (?,?,1,'ACTIVE')")
        .bind(value.identity_card.as_bytes().as_slice()).bind(value.user.as_bytes().as_slice()).execute(&mut **tx).await.map_err(write_error)?;
    sqlx::query("INSERT INTO unified_auth_credential (credential_id,user_id,login_name,password_hash,credential_state,generation,mfa_required) VALUES (?,?,?,?,'ACTIVE',1,0)")
        .bind(value.credential.as_bytes().as_slice()).bind(value.user.as_bytes().as_slice()).bind(command.login_name.as_bytes())
        .bind(command.password_hash.as_bytes()).execute(&mut **tx).await.map_err(write_error)?;
    sqlx::query("INSERT INTO unified_auth_identity_creation (operation_id,tenant_id,actor_user_id,actor_identity_card_id,actor_user_card_id,actor_session_id,created_user_id,created_identity_card_id,created_credential_id,request_digest,decision_digest,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(value.operation.as_bytes().as_slice()).bind(value.actor.tenant_id.as_bytes().as_slice())
        .bind(value.actor.user_id.as_bytes().as_slice()).bind(value.actor.identity_card_id.as_bytes().as_slice())
        .bind(value.actor.user_card_id.as_bytes().as_slice()).bind(value.session_id.as_bytes().as_slice())
        .bind(value.user.as_bytes().as_slice()).bind(value.identity_card.as_bytes().as_slice()).bind(value.credential.as_bytes().as_slice())
        .bind(value.request_digest.as_slice()).bind(value.decision_digest.as_slice()).bind(value.created_at)
        .execute(&mut **tx).await.map_err(write_error)?;
    Ok(())
}

/// Read the exact operation and its initial source rows from one writer.
/// A missing or changed row is UNKNOWN, never proof of rollback.
async fn read_material(
    tx: &mut Transaction<'_, MySql>,
    command: &IdentityCreationCommand,
    actor: CandidateIdentity,
    request_digest: [u8; 32],
) -> Result<Material, IdentityCreationError> {
    let row = sqlx::query("SELECT r.operation_id,r.tenant_id,r.actor_user_id,r.actor_identity_card_id,r.actor_user_card_id,r.actor_session_id,r.created_user_id,r.created_identity_card_id,r.created_credential_id,r.request_digest,r.decision_digest,r.created_at,u.user_state,i.identity_state,i.generation AS identity_generation,i.valid_from,i.valid_until,c.credential_state,c.generation AS credential_generation,c.mfa_required,c.login_name,c.password_hash FROM unified_auth_identity_creation r JOIN unified_auth_user u ON u.user_id=r.created_user_id JOIN unified_auth_identity_card i ON i.identity_card_id=r.created_identity_card_id AND i.user_id=r.created_user_id JOIN unified_auth_credential c ON c.credential_id=r.created_credential_id AND c.user_id=r.created_user_id WHERE r.operation_id=?")
        .bind(command.operation_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| IdentityCreationError::Unknown)?
        .ok_or(IdentityCreationError::Unknown)?;
    let material = Material {
        operation: id(row
            .try_get("operation_id")
            .map_err(|_| IdentityCreationError::Unknown)?)?,
        actor: CandidateIdentity {
            user_id: id(row
                .try_get("actor_user_id")
                .map_err(|_| IdentityCreationError::Unknown)?)?,
            identity_card_id: id(row
                .try_get("actor_identity_card_id")
                .map_err(|_| IdentityCreationError::Unknown)?)?,
            user_card_id: id(row
                .try_get("actor_user_card_id")
                .map_err(|_| IdentityCreationError::Unknown)?)?,
            tenant_id: id(row
                .try_get("tenant_id")
                .map_err(|_| IdentityCreationError::Unknown)?)?,
        },
        session_id: id(row
            .try_get("actor_session_id")
            .map_err(|_| IdentityCreationError::Unknown)?)?,
        user: id(row
            .try_get("created_user_id")
            .map_err(|_| IdentityCreationError::Unknown)?)?,
        identity_card: id(row
            .try_get("created_identity_card_id")
            .map_err(|_| IdentityCreationError::Unknown)?)?,
        credential: id(row
            .try_get("created_credential_id")
            .map_err(|_| IdentityCreationError::Unknown)?)?,
        request_digest: array(
            row.try_get("request_digest")
                .map_err(|_| IdentityCreationError::Unknown)?,
        )?,
        decision_digest: array(
            row.try_get("decision_digest")
                .map_err(|_| IdentityCreationError::Unknown)?,
        )?,
        created_at: row
            .try_get("created_at")
            .map_err(|_| IdentityCreationError::Unknown)?,
    };
    let user_state: Vec<u8> = row
        .try_get("user_state")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let identity_state: Vec<u8> = row
        .try_get("identity_state")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let credential_state: Vec<u8> = row
        .try_get("credential_state")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let identity_generation: u64 = row
        .try_get("identity_generation")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let credential_generation: u64 = row
        .try_get("credential_generation")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let valid_from: Option<i64> = row
        .try_get("valid_from")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let valid_until: Option<i64> = row
        .try_get("valid_until")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let mfa: i8 = row
        .try_get("mfa_required")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let login: Vec<u8> = row
        .try_get("login_name")
        .map_err(|_| IdentityCreationError::Unknown)?;
    let password: Vec<u8> = row
        .try_get("password_hash")
        .map_err(|_| IdentityCreationError::Unknown)?;
    if material.operation != command.operation_id
        || material.actor != actor
        || material.user != command.user_id
        || material.identity_card != command.identity_card_id
        || material.credential != command.credential_id
        || material.request_digest != request_digest
        || material.decision_digest == [0; 32]
        || material.created_at <= 0
        || user_state != b"ACTIVE"
        || identity_state != b"ACTIVE"
        || credential_state != b"ACTIVE"
        || identity_generation != 1
        || credential_generation != 1
        || valid_from.is_some()
        || valid_until.is_some()
        || mfa != 0
        || login != command.login_name.as_bytes()
        || !constant_time_eq(&password, command.password_hash.as_bytes())
    {
        return Err(IdentityCreationError::Unknown);
    }
    Ok(material)
}
