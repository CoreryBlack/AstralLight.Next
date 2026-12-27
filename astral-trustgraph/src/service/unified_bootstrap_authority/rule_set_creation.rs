//! Authorized creation of a tenant-owned, confirmed rule-set genesis.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use astral_authorization_root::{memory_v1_db_rows::*, memory_v1_root::ManagementMutationV2};
use astral_common::unified_gateway::{
    verify_unified_gateway_headers, ObservedGatewayRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_RULE_SET_CREATION_PATH, UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,
};
use astral_db::unified_publication::InitialRuleSet;
use astral_db::unified_rollback_request_guard::replica::{
    AuthorityAccess, Creation, CreationError, RelationChange,
};
use astral_types::unified_authorization::AuthorizationId;
use axum::http::HeaderMap;
use policy_engine::UnifiedPolicyDecision;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::UnifiedBootstrapSelfAuthority;

pub(super) use astral_common::unified_gateway::MAX_RULE_SET_CREATION_BODY;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuleSetCreationCommand {
    schema_version: u16,
    operation_id: AuthorizationId,
    rule_set_id: AuthorizationId,
    version: String,
    content: String,
    change_confirmation_id: AuthorizationId,
    affected_scope: String,
}
impl RuleSetCreationCommand {
    fn initial(&self) -> InitialRuleSet {
        InitialRuleSet {
            version: self.version.clone(),
            content: self.content.clone(),
            confirmation_id: self.change_confirmation_id,
            affected_scope: self.affected_scope.clone(),
        }
    }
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
    initial_version: String,
    change_confirmation_id: AuthorizationId,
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

fn audit_id(operation_id: AuthorizationId, action: &str) -> AuthorizationId {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-authorization/rule-set-creation-audit/2\0");
    hash.update(operation_id.as_bytes());
    hash.update(action.as_bytes());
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
            || command.initial().validate().is_err()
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
            Vec<policy_engine::UnifiedMutationCandidate>,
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
            Vec<policy_engine::UnifiedMutationCandidate>,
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
            Vec<policy_engine::UnifiedMutationCandidate>,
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
            Vec<policy_engine::UnifiedMutationCandidate>,
            Instant,
        ),
        RuleSetCreationError,
    > {
        if trusted.authority_digest != self.authority_digest
            || trusted.instance_id != self.instance_id
        {
            return Err(RuleSetCreationError::Conflict);
        }
        let context = trusted.gateway.context();
        let command = &trusted.command;
        let operation_id = command.operation_id;
        let tenant_id = context.identity.tenant_id;
        use RuleSetCreationError as E;
        let rule_set_id = command.rule_set_id;
        let key = *rule_set_id.as_bytes();
        let version_bytes = command.version.as_bytes().to_vec();
        let content_bytes = command.content.as_bytes().to_vec();
        let timestamp_bytes = (context.issued_at_ms / 1000).to_string().into_bytes();
        let hash_input_bytes =
            astral_types::unified_authorization::canonical_rule_set_version_bytes(
                &version_bytes,
                &content_bytes,
                &timestamp_bytes,
            );
        let hash_bytes = Sha256::digest(&hash_input_bytes).to_vec();
        let mutation = ManagementMutationV2::RuleSetCreate {
            rule_set: RuleSetRow {
                rule_set_id: key,
                owner_tenant_id: *tenant_id.as_bytes(),
                current_version_bytes: version_bytes.clone(),
                status: RuleSetStatus::Active,
            },
            change_confirmation: RuleSetChangeConfirmationRow {
                confirmation_id: *command.change_confirmation_id.as_bytes(),
                rule_set_id: key,
                version_bytes: version_bytes.clone(),
                confirmer_user_id: *context.identity.user_id.as_bytes(),
                affected_scope_bytes: command.affected_scope.as_bytes().to_vec(),
                operation_id: operation_id.as_bytes().to_vec(),
                confirmed_at_bytes: timestamp_bytes.clone(),
                revoked_at: None,
                revoked_by: None,
            },
            version: RuleSetVersionRow {
                rule_set_id: key,
                version_bytes,
                content_bytes,
                timestamp_bytes,
                hash_input_bytes,
                hash_bytes,
            },
        };
        let change = RelationChange::Object {
            aggregate: rule_set_id,
            before: 0,
            mutation: Box::new(mutation),
        };
        let actions = ["create", "confirm-change"]
            .into_iter()
            .map(|action| (action, audit_id(operation_id, action)))
            .collect();
        let candidates = self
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
        let current = self.current().ok_or(E::Unknown)?;
        let version = current
            .root()
            .relations()
            .objects()
            .version(key, command.version.as_bytes())
            .ok_or(E::Unknown)?;
        Ok((
            RuleSetCreationReceipt {
                operation_id,
                tenant_id,
                rule_set_id,
                initial_version: command.version.clone(),
                change_confirmation_id: command.change_confirmation_id,
                initial_timestamp: String::from_utf8(version.timestamp_bytes.clone())
                    .map_err(|_| E::Unknown)?,
                initial_hash: hex::encode(&version.hash_bytes),
                initial_state: "CONFIRMED",
            },
            candidates,
            trusted.gateway_deadline,
        ))
    }
}
#[cfg(test)]
mod command_tests {
    use super::RuleSetCreationCommand;
    #[test]
    fn creation_never_accepts_legacy_ownership_or_generated_fields() {
        let command = serde_json::json!({
            "schemaVersion":1,
            "operationId":"00112233-4455-6677-8899-aabbccddeeff",
            "ruleSetId":"11112233-4455-6677-8899-aabbccddeeff","version":"v1","content":r#"{"rules":[]}"#,"changeConfirmationId":"22222233-4455-6677-8899-aabbccddeeff","affectedScope":"tenant"
        });
        serde_json::from_value::<RuleSetCreationCommand>(command.clone()).unwrap();
        for field in [
            "sourceType",
            "refType",
            "sourceId",
            "tenantId",
            "code",
            "name",
            "description",
            "id",
            "enabled",
            "createdAt",
            "updatedAt",
        ] {
            for value in [serde_json::Value::Null, serde_json::json!("TEMPLATE")] {
                let mut input = command.clone();
                input[field] = value;
                assert!(
                    serde_json::from_value::<RuleSetCreationCommand>(input).is_err(),
                    "{field}"
                );
            }
        }
    }
}
