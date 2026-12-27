//! Same-writer, policy-checked creation of an identity without a user card.

use std::time::Instant;

use argon2::password_hash::PasswordHash;
use astral_common::{
    password_hash::bounded_argon2id_password_hash,
    unified_gateway::{
        ObservedGatewayRequest, VerifiedUnifiedGatewayContext, UNIFIED_USER_CREATION_PATH,
        UNIFIED_USER_CREATION_RECONCILE_PATH,
    },
};
use astral_db::unified_rollback_request_guard::replica::{
    online, Account, Creation, CreationError, RelationChange,
};
use astral_types::unified_authorization::AuthorizationId;

use axum::http::HeaderMap;
use policy_engine::{UnifiedMutationCandidate, UnifiedPolicyDecision};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
    Denied(Box<UnifiedPolicyDecision>, Instant),
    Conflict,
    Unknown,
}

struct TrustedCreation {
    gateway: VerifiedUnifiedGatewayContext,
    command: IdentityCreationCommand,
    gateway_deadline: Instant,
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

    pub(super) async fn process_identity_creation(
        &self,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        reconcile_only: bool,
    ) -> Result<
        (
            IdentityCreationReceipt,
            Box<UnifiedMutationCandidate>,
            Instant,
        ),
        IdentityCreationError,
    > {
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
            Err(IdentityCreationError::Denied(..)) => "denied",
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
    ) -> Result<
        (
            IdentityCreationReceipt,
            Box<UnifiedMutationCandidate>,
            Instant,
        ),
        IdentityCreationError,
    > {
        let context = trusted.gateway.context();
        let command = &trusted.command;

        let operation_id = command.operation_id;
        let tenant_id = context.identity.tenant_id;
        use IdentityCreationError as E;
        let change = RelationChange::Principal {
            identity: command.identity_card_id,
            account: Account {
                id: command.credential_id,
                user: command.user_id,
                generation: std::num::NonZeroU64::MIN,
                login: command.login_name.as_bytes().to_vec(),
                verifier: command.password_hash.clone(),
                active: true,
                mfa: false,
            },
        };
        let actions = vec![("create", audit_id(operation_id))];
        let candidates = online()
            .ok_or(E::Unknown)?
            .create(Creation {
                gateway: &trusted.gateway,
                operation: operation_id,
                change,
                actions,
                deadline: trusted.gateway_deadline,
                reconcile: reconcile_only,
            })
            .await
            .map_err(|e| match e {
                CreationError::Conflict => E::Conflict,
                CreationError::Unknown => E::Unknown,
                CreationError::Denied(d) => E::Denied(d, trusted.gateway_deadline),
            })?;

        Ok((
            IdentityCreationReceipt {
                operation_id,
                user_id: command.user_id,
                identity_card_id: command.identity_card_id,
                scope_tenant_id: tenant_id,
                initial_state: "IDENTITY_ONLY",
            },
            Box::new(candidates.into_iter().next().ok_or(E::Unknown)?),
            trusted.gateway_deadline,
        ))
    }
}
#[cfg(test)]
mod command_tests {
    use super::IdentityCreationCommand;
    #[test]
    fn creation_rejects_untrusted_scope_and_legacy_password_fields() {
        let command = serde_json::json!({
            "schemaVersion":1,
            "operationId":"00112233-4455-6677-8899-aabbccddeeff",
            "userId":"11112233-4455-6677-8899-aabbccddeeff",
            "identityCardId":"22112233-4455-6677-8899-aabbccddeeff",
            "credentialId":"33112233-4455-6677-8899-aabbccddeeff",
            "loginName":"example",
            "passwordHash":"syntax-only"
        });
        assert!(serde_json::from_value::<IdentityCreationCommand>(command.clone()).is_ok());
        for key in [
            "username", "password", "tenantId", "domainId", "cardId", "role",
        ] {
            let mut malformed = command.clone();
            malformed[key] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<IdentityCreationCommand>(malformed).is_err(),
                "{key}"
            );
        }
    }
}
