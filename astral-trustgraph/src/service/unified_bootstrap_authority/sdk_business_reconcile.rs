//! Original-actor session binding for candidate SDK recovery observation.
//! No route is registered; sensitive-read audit and deployment adoption remain
//! necessary before exposing this internally authenticated operation.

use std::{
    num::NonZeroU64,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub use astral_common::unified_gateway::UNIFIED_SDK_BUSINESS_RECOVERY_PATH;
use astral_common::unified_gateway::{
    prepare_unified_sdk_recovery_request, verify_unified_gateway_headers, ObservedGatewayRequest,
    UnifiedTargetCandidate,
};
use astral_db::{
    unified_sdk_business_operation::{
        UnifiedSdkBusinessOperationObservation, UnifiedSdkBusinessOperationStore,
        UnifiedSdkBusinessPostconditionReader, UnifiedSdkOriginalBusinessOperation,
    },
    unified_sensitive_read_audit::{
        reconcile_sensitive_read_audit, stage_sensitive_read_audit, SensitiveReadAuditInput,
    },
    unified_session_candidate::lock_access_session_candidate,
};
use astral_sdk_contracts::UnifiedSdkBusinessRecoveryRequest;
use astral_types::unified_authorization::AuthorizationId;
use axum::http::HeaderMap;
use policy_engine::{unified_rules::TenantRelation, UnifiedPolicyDecision};
use sha2::{Digest, Sha256};
use sqlx::Connection;
use uuid::Uuid;

use super::{sdk_recovery_ticket::MAX_TICKET_BYTES, UnifiedBootstrapSelfAuthority};
use crate::service::unified_target_owner::UnifiedSdkMappedAdmission;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedSdkRecoveryError {
    #[error("invalid SDK recovery request")]
    Invalid,
    #[error("SDK recovery observation is unavailable")]
    Unavailable,
    #[error("SDK recovery audit outcome is unknown")]
    AuditUnknown(AuthorizationId),
}

pub(super) struct FreshSdkRecoveryObservation {
    pub(super) observation: UnifiedSdkBusinessOperationObservation,
    validity: policy_engine::UnifiedDecisionValidity,
    session_deadline: Instant,
    gateway_deadline: Instant,
}

impl FreshSdkRecoveryObservation {
    pub(super) fn into_response_guard(self) -> (policy_engine::UnifiedDecisionValidity, Instant) {
        (
            self.validity,
            self.gateway_deadline.min(self.session_deadline),
        )
    }

    pub(super) fn is_current(&self) -> bool {
        self.remaining().is_some()
    }
    pub(super) fn remaining(&self) -> Option<Duration> {
        let now = Instant::now();
        let remaining = self
            .validity
            .remaining()?
            .min(self.session_deadline.checked_duration_since(now)?)
            .min(self.gateway_deadline.checked_duration_since(now)?);
        (!remaining.is_zero()).then_some(remaining)
    }
}

pub(super) fn recovery_target(
    original: &UnifiedSdkOriginalBusinessOperation,
) -> UnifiedTargetCandidate {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/business-operation-target/1\0");
    for value in [
        original.app_id().as_bytes(),
        original.operation_id().as_bytes(),
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value);
    }
    let key: [u8; 32] = hash.finalize().into();
    UnifiedTargetCandidate::Object {
        object_key: key.to_vec(),
        owner: original.actor().user_id,
        tenant: original.actor().tenant_id,
        relation: TenantRelation::Unknown,
        revision: NonZeroU64::MIN,
        valid_until: None,
    }
}

impl UnifiedBootstrapSelfAuthority {
    /// Verify a Gateway-authenticated original actor and inspect the original
    /// operation while its current session and actor remain locked. This is an
    /// internal observation, not a route, current business permission or
    /// COMMIT-time proof. The host still owes writer fencing and adoption.
    pub async fn observe_sdk_business_recovery(
        &self,
        admission: &UnifiedSdkMappedAdmission,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        ledger: &UnifiedSdkBusinessOperationStore<'_>,
        reader: &dyn UnifiedSdkBusinessPostconditionReader,
    ) -> Result<UnifiedSdkBusinessOperationObservation, UnifiedSdkRecoveryError> {
        self.observe_sdk_business_recovery_with_budget(
            admission,
            headers,
            actual,
            ledger,
            reader,
            self.limits.timeout,
        )
        .await
        .map(|result| result.observation)
    }

    pub(super) async fn observe_sdk_business_recovery_with_budget(
        &self,
        admission: &UnifiedSdkMappedAdmission,
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        ledger: &UnifiedSdkBusinessOperationStore<'_>,
        reader: &dyn UnifiedSdkBusinessPostconditionReader,
        budget: Duration,
    ) -> Result<FreshSdkRecoveryObservation, UnifiedSdkRecoveryError> {
        use UnifiedSdkRecoveryError as Error;
        if budget.is_zero() || budget > self.limits.timeout {
            return Err(Error::Invalid);
        }
        if actual.audience != self.route.audience
            || actual.method != "POST"
            || actual.path_and_query != UNIFIED_SDK_BUSINESS_RECOVERY_PATH
            || actual.operation_id.is_some()
            || ledger.writer_fingerprint() != self.database.fingerprint()
        {
            return Err(Error::Invalid);
        }
        let monotonic_start = Instant::now();
        let wall_ms: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_millis()
            .try_into()
            .map_err(|_| Error::Unavailable)?;
        let gateway = verify_unified_gateway_headers(
            &self.gateway_secret,
            headers,
            actual,
            wall_ms,
            self.max_gateway_skew_ms,
            MAX_TICKET_BYTES,
        )
        .map_err(|_| Error::Invalid)?;
        let original = match self.verify_sdk_recovery_ticket(admission, actual.body) {
            Ok(original) => original,
            Err(_) => {
                let query: UnifiedSdkBusinessRecoveryRequest =
                    serde_json::from_slice(actual.body).map_err(|_| Error::Invalid)?;
                query.validate().map_err(|_| Error::Invalid)?;
                let lookup = query.lookup;
                let available = budget
                    .checked_sub(monotonic_start.elapsed())
                    .filter(|remaining| !remaining.is_zero())
                    .ok_or(Error::Unavailable)?;
                let bytes = tokio::time::timeout(
                    available,
                    ledger.load_recovery_ticket(&lookup.app_id, &lookup.operation_id),
                )
                .await
                .map_err(|_| Error::Unavailable)?
                .map_err(|_| Error::Unavailable)?;
                let (original, client_request_digest) = self
                    .verify_sdk_recovery_ticket_with_client_digest(admission, &bytes)
                    .map_err(|_| Error::Unavailable)?;
                if original.app_id() != lookup.app_id
                    || original.operation_id() != lookup.operation_id
                    || hex::encode(original.operation_digest()) != query.operation_digest
                    || hex::encode(client_request_digest) != query.original_request_digest
                {
                    return Err(Error::Unavailable);
                }
                original
            }
        };
        if gateway.context().identity != original.actor() || reader.app_id() != original.app_id() {
            return Err(Error::Invalid);
        }
        let skew: i64 = self
            .max_gateway_skew_ms
            .try_into()
            .map_err(|_| Error::Unavailable)?;
        let remaining_ms = gateway
            .context()
            .issued_at_ms
            .checked_add(skew)
            .and_then(|end| end.checked_sub(wall_ms))
            .and_then(|remaining| remaining.checked_sub(1))
            .and_then(|remaining| u64::try_from(remaining).ok())
            .filter(|value| *value > 0)
            .ok_or(Error::Unavailable)?;
        let gateway_deadline = monotonic_start
            .checked_add(Duration::from_millis(remaining_ms))
            .ok_or(Error::Unavailable)?;
        let audit_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let available = budget
            .checked_sub(monotonic_start.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(Error::Unavailable)?;
        let result = tokio::time::timeout(available, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unavailable)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unavailable)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unavailable)?;
            let staged = async {
                let mut session = lock_access_session_candidate(
                    &mut tx,
                    &self.database,
                    &gateway,
                    gateway.context().issued_at_ms / 1_000,
                    self.limits.timeout,
                )
                .await
                .map_err(|_| Error::Unavailable)?;
                let valid_until = session.dependency().dependency.valid_until;
                let mut actor = session
                    .lock_actor_policy_scope(&self.database, self.limits.timeout)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                if actor.actor() != original.actor()
                    || actor.token() != gateway.candidate_token_session()
                {
                    return Err(Error::Unavailable);
                }
                let locked = ledger
                    .lock_original_operation_in_transaction(actor.transaction(), &original)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                let target = recovery_target(&original);
                let target_key = match &target {
                    UnifiedTargetCandidate::Object { object_key, .. } => object_key,
                    _ => return Err(Error::Unavailable),
                };
                let audit_target = AuthorizationId::from_bytes(
                    target_key[..16]
                        .try_into()
                        .map_err(|_| Error::Unavailable)?,
                );
                if audit_target.as_bytes() == &[0; 16] {
                    return Err(Error::Unavailable);
                }
                let bound = prepare_unified_sdk_recovery_request(&gateway, target.clone())
                    .map_err(|_| Error::Unavailable)?;
                let request = bound
                    .policy_request(audit_id, self.limits.timeout)
                    .map_err(|_| Error::Unavailable)?;
                let engine = self.policy_engine().map_err(|_| Error::Unavailable)?;
                let repository = self
                    .sdk_recovery_policy_repository(
                        &mut actor, &gateway, &original, &locked, &bound,
                    )
                    .map_err(|_| Error::Unavailable)?;
                let decision = engine.evaluate(&request, &repository).await;
                drop(repository);
                let validity = match decision {
                    UnifiedPolicyDecision::Allow { validity, .. }
                        if validity.remaining().is_some() =>
                    {
                        validity
                    }
                    _ => return Err(Error::Unavailable),
                };
                let (_, observation) = ledger
                    .observe_original_in_transaction(actor.transaction(), &original, reader)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                let mut output_hash = Sha256::new();
                output_hash.update(b"astrallight/unified-sdk/business-recovery-output/1\0");
                output_hash.update(target_key.as_slice());
                output_hash.update(observation.recorded_at.to_be_bytes());
                output_hash.update(observation.observed_at.to_be_bytes());
                let audit = stage_sensitive_read_audit(
                    actor.transaction(),
                    &self.database,
                    SensitiveReadAuditInput {
                        audit_id,
                        actor: gateway.context().identity,
                        session_id: gateway.context().session_id,
                        target_id: audit_target,
                        resource: "sdk_business_operation".into(),
                        action: "read".into(),
                        request_digest: *bound.digest(),
                        output_digest: output_hash.finalize().into(),
                    },
                    self.limits.timeout,
                )
                .await
                .map_err(|_| Error::AuditUnknown(audit_id))?;
                tracing::info!(audit_id = %audit.input.audit_id, target_id = %audit.input.target_id,
                    request_digest = %hex::encode(audit.input.request_digest),
                    output_digest = %hex::encode(audit.input.output_digest),
                    created_at = audit.created_at,
                    "sdk business recovery sensitive audit prepared");
                if validity.remaining().is_none() {
                    return Err(Error::AuditUnknown(audit_id));
                }
                let clock_started = Instant::now();
                sqlx::query("SET timestamp=DEFAULT")
                    .execute(&mut **actor.transaction())
                    .await
                    .map_err(|_| Error::Unavailable)?;
                let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
                    .fetch_one(&mut **actor.transaction())
                    .await
                    .map_err(|_| Error::Unavailable)?;
                if now < observation.observed_at || now < gateway.context().issued_at_ms / 1_000 {
                    return Err(Error::Unavailable);
                }
                let seconds: u64 = valid_until
                    .checked_sub(now)
                    .and_then(|s| s.checked_sub(1))
                    .and_then(|s| s.try_into().ok())
                    .filter(|s: &u64| *s > 0)
                    .ok_or(Error::Unavailable)?;
                let deadline = clock_started
                    .checked_add(Duration::from_secs(seconds))
                    .ok_or(Error::Unavailable)?;
                Ok::<_, Error>((observation, validity, audit, deadline))
            }
            .await;
            let (observation, validity, audit, session_deadline) = match staged {
                Ok(value) => value,
                Err(error) => {
                    tx.rollback()
                        .await
                        .map_err(|_| Error::AuditUnknown(audit_id))?;
                    return Err(error);
                }
            };
            self.database
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| Error::AuditUnknown(audit_id))?;
            if Instant::now() >= session_deadline
                || Instant::now() >= gateway_deadline
                || validity.remaining().is_none()
            {
                tx.rollback()
                    .await
                    .map_err(|_| Error::AuditUnknown(audit_id))?;
                return Err(Error::AuditUnknown(audit_id));
            }
            tx.commit()
                .await
                .map_err(|_| Error::AuditUnknown(audit_id))?;
            drop(connection);
            reconcile_sensitive_read_audit(&self.pool, &self.database, &audit, self.limits.timeout)
                .await
                .map_err(|_| Error::AuditUnknown(audit_id))?;
            if Instant::now() >= session_deadline
                || Instant::now() >= gateway_deadline
                || validity.remaining().is_none()
            {
                return Err(Error::AuditUnknown(audit_id));
            }
            Ok(FreshSdkRecoveryObservation {
                observation,
                validity,
                session_deadline,
                gateway_deadline,
            })
        })
        .await
        .unwrap_or(Err(Error::AuditUnknown(audit_id)));
        metrics::histogram!("astral_unified_sdk_business_recovery_seconds")
            .record(monotonic_start.elapsed().as_secs_f64());
        result
    }
}
