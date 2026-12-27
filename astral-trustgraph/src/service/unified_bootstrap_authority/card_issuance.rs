//! Governed creation of an initially unbound user card for an existing user.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use astral_authorization_root::{memory_v1_db_rows::*, memory_v1_root::ManagementMutationV2};
use astral_common::unified_gateway::{
    verify_unified_gateway_headers, ObservedGatewayRequest, VerifiedUnifiedGatewayContext,
    UNIFIED_USER_CARD_ISSUANCE_PATH, UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
};
use astral_db::unified_rollback_request_guard::replica::{
    AuthorityAccess, Creation, CreationError, RelationChange,
};
use astral_types::unified_authorization::AuthorizationId;

use axum::http::HeaderMap;
use policy_engine::UnifiedPolicyDecision;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
        let context = trusted.gateway.context();
        let command = &trusted.command;
        let operation_id = command.operation_id;
        let tenant_id = context.identity.tenant_id;
        use CardIssuanceError as E;
        let user_card_id = command.user_card_id;
        let mutation = ManagementMutationV2::UserCardCreate {
            row: UserCardRow {
                user_card_id: *user_card_id.as_bytes(),
                user_id: *command.beneficiary_user_id.as_bytes(),
                tenant_id: *tenant_id.as_bytes(),
                status: UserCardStatus::Active,
            },
        };
        let change = RelationChange::Object {
            aggregate: user_card_id,
            before: 0,
            mutation: Box::new(mutation),
        };
        let actions = vec![("create", audit_id(operation_id))];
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

        Ok((
            CardIssuanceReceipt {
                operation_id,
                tenant_id,
                user_card_id,
                initial_state: "UNBOUND",
            },
            Box::new(candidates.into_iter().next().ok_or(E::Unknown)?),
            trusted.gateway_deadline,
        ))
    }
}
