//! One same-writer SDK business read, with mandatory durable sensitive audit.
use super::{
    UnifiedBootstrapSelfAuthority, UnifiedSdkLocalBusinessReader, UnifiedSdkLockedReadError,
};
use crate::service::unified_target_owner::{
    UnifiedSdkAdmittedRequest, UnifiedSdkLocalTargetOwner, UnifiedSdkMappedAdmission,
};
use astral_db::{
    unified_sensitive_read_audit::reconcile_sensitive_read_audit,
    unified_session_candidate::lock_access_session_candidate,
};
use astral_sdk_contracts::MAX_DECISION_TTL_MS;
use astral_types::unified_authorization::AuthorizationId;
use policy_engine::{UnifiedDecisionValidity, UnifiedPolicyDecision};
use sqlx::Connection;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum UnifiedSdkBusinessReadError {
    #[error("invalid SDK business read parameters")]
    Invalid,
    #[error("SDK business read is unavailable")]
    Unavailable,
    #[error("SDK business read was denied or remains pending")]
    Decision(Box<UnifiedPolicyDecision>),
    #[error("SDK business read audit outcome is unknown")]
    AuditUnknown(AuthorizationId),
}

/// Actual bytes are available only after same-writer audit reconciliation.
/// This does not prove delivery to the caller or future authorization.
pub struct UnifiedSdkBusinessReadObservation {
    pub body: Vec<u8>,
    pub audit_id: AuthorizationId,
    validity: UnifiedDecisionValidity,
    gateway_deadline: Instant,
    session_deadline: Instant,
}

impl UnifiedSdkBusinessReadObservation {
    pub(super) fn into_response_guard(self) -> (UnifiedDecisionValidity, Instant) {
        (
            self.validity,
            self.gateway_deadline.min(self.session_deadline),
        )
    }

    /// Recheck after encoding; this never extends the original read deadline.
    pub fn is_current(&self) -> bool {
        Instant::now() < self.gateway_deadline
            && Instant::now() < self.session_deadline
            && self.validity.remaining().is_some()
    }
    /// Conservative signed deadline in Unix seconds. Zero means the
    /// observation is no longer safe to sign or its time cannot be computed.
    pub fn valid_until(&self) -> i64 {
        let Some(now_ms) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|value| u64::try_from(value.as_millis()).ok())
        else {
            return 0;
        };
        let now = Instant::now();
        let Some(policy_remaining) = self.validity.remaining() else {
            return 0;
        };
        let Some(gateway_remaining) = self.gateway_deadline.checked_duration_since(now) else {
            return 0;
        };
        let Some(session_remaining) = self.session_deadline.checked_duration_since(now) else {
            return 0;
        };
        bounded_signed_expiry(
            now_ms,
            policy_remaining,
            gateway_remaining,
            session_remaining,
            self.validity.valid_until(),
        )
        .unwrap_or(0)
    }
}

fn bounded_signed_expiry(
    now_ms: u64,
    policy_remaining: Duration,
    gateway_remaining: Duration,
    session_remaining: Duration,
    policy_until: i64,
) -> Option<i64> {
    let remaining = policy_remaining
        .min(gateway_remaining)
        .min(session_remaining);
    let remaining_ms: u64 = remaining.as_millis().try_into().ok()?;
    let bounded_ms = remaining_ms.checked_sub(1)?.min(MAX_DECISION_TTL_MS);
    let expiry = i64::try_from(now_ms.checked_add(bounded_ms)? / 1_000)
        .ok()?
        .min(policy_until);
    (expiry > i64::try_from(now_ms / 1_000).ok()?).then_some(expiry)
}

impl UnifiedBootstrapSelfAuthority {
    /// Consume the admitted request exactly once and perform the actual read
    /// while holding the actor, mapping, replay, target and policy locks. The
    /// owner, reader, all competing writers and topology require deployment
    /// review; this method does not install a network route.
    pub async fn read_sdk_business_once(
        &self,
        admission: &UnifiedSdkMappedAdmission,
        request: UnifiedSdkAdmittedRequest,
        owner: &dyn UnifiedSdkLocalTargetOwner,
        reader: &dyn UnifiedSdkLocalBusinessReader,
    ) -> Result<UnifiedSdkBusinessReadObservation, UnifiedSdkBusinessReadError> {
        self.read_sdk_business_once_with_budget(
            admission,
            request,
            owner,
            reader,
            self.limits.timeout,
        )
        .await
    }

    pub(super) async fn read_sdk_business_once_with_budget(
        &self,
        admission: &UnifiedSdkMappedAdmission,
        request: UnifiedSdkAdmittedRequest,
        owner: &dyn UnifiedSdkLocalTargetOwner,
        reader: &dyn UnifiedSdkLocalBusinessReader,
        budget: Duration,
    ) -> Result<UnifiedSdkBusinessReadObservation, UnifiedSdkBusinessReadError> {
        use UnifiedSdkBusinessReadError as Error;
        if budget.is_zero() || budget > self.limits.timeout {
            return Err(Error::Invalid);
        }
        let started = Instant::now();
        let bound = request.bound().clone();
        let context = bound.gateway().context();
        if !admission.matches_policy_pins(
            self.database.fingerprint(),
            &self.gateway_secret,
            self.signer.verifying_key().to_bytes(),
        ) || context.audience != self.route.audience
        {
            return Err(Error::Invalid);
        }
        let gateway_deadline = request.gateway_deadline().ok_or(Error::Unavailable)?;
        if Instant::now() >= gateway_deadline {
            return Err(Error::Unavailable);
        }
        let audit_id = AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes());
        let result = tokio::time::timeout(budget, async {
            self.verify_sensitive_read_schema().await.map_err(|_| Error::Unavailable)?;
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unavailable)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ").execute(&mut *connection).await.map_err(|_| Error::Unavailable)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unavailable)?;
            let staged = async {
                let mut session = lock_access_session_candidate(&mut tx, &self.database, bound.gateway(), context.issued_at_ms / 1_000, self.limits.timeout).await.map_err(|_| Error::Unavailable)?;
                let valid_until = session.dependency().dependency.valid_until;
                let mut actor = session.lock_actor_policy_scope(&self.database, self.limits.timeout).await.map_err(|_| Error::Unavailable)?;
                let mut mappings = admission.lock_read_mapping_sources(&request, &mut actor).await.map_err(|_| Error::Unavailable)?;
                let replay = admission.lock_read_replay(&request, &mut mappings).await.map_err(|_| Error::Unavailable)?;
                let mut target = admission.lock_read_target(replay, owner, self.limits.timeout.min(Duration::from_secs(5))).await.map_err(|_| Error::Unavailable)?;
                let policy = self.evaluate_locked_sdk_read_with_audit_id(&mut target, audit_id).await.map_err(map_policy_error)?;
                let mut staged = policy.stage(reader).await.map_err(map_policy_error)?;
                staged.recheck_before_commit().await.map_err(map_policy_error)?;
                let (body, validity, audit) = staged.into_commit_parts();
                drop(target);
                drop(mappings);
                let clock_started = Instant::now();
                sqlx::query("SET timestamp=DEFAULT").execute(&mut **actor.transaction()).await.map_err(|_| Error::AuditUnknown(audit_id))?;
                let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)").fetch_one(&mut **actor.transaction()).await.map_err(|_| Error::AuditUnknown(audit_id))?;
                if now < audit.created_at || now < context.issued_at_ms / 1_000 { return Err(Error::AuditUnknown(audit_id)); }
                let seconds: u64 = valid_until.checked_sub(now).and_then(|s| s.checked_sub(1)).and_then(|s| s.try_into().ok()).filter(|s: &u64| *s > 0).ok_or(Error::AuditUnknown(audit_id))?;
                let session_deadline = clock_started.checked_add(Duration::from_secs(seconds)).ok_or(Error::AuditUnknown(audit_id))?;
                Ok::<_, Error>((body, validity, audit, session_deadline))
            }.await;
            let (body, validity, audit, session_deadline) = match staged {
                Ok(value) => value,
                Err(error) => { tx.rollback().await.map_err(|_| Error::AuditUnknown(audit_id))?; return Err(error); }
            };
            tracing::info!(audit_id = %audit.input.audit_id, target_id = %audit.input.target_id,
                request_digest = %hex::encode(audit.input.request_digest), output_digest = %hex::encode(audit.input.output_digest),
                created_at = audit.created_at, "sdk business read audit prepared");
            self.database.verify_in_tx(&mut tx).await.map_err(|_| Error::AuditUnknown(audit_id))?;
            if Instant::now() >= session_deadline || Instant::now() >= gateway_deadline || validity.remaining().is_none() {
                tx.rollback().await.map_err(|_| Error::AuditUnknown(audit_id))?;
                return Err(Error::AuditUnknown(audit_id));
            }
            tx.commit().await.map_err(|_| Error::AuditUnknown(audit_id))?;
            drop(connection);
            reconcile_sensitive_read_audit(&self.pool, &self.database, &audit, self.limits.timeout).await.map_err(|_| Error::AuditUnknown(audit_id))?;
            if Instant::now() >= session_deadline || Instant::now() >= gateway_deadline || validity.remaining().is_none() { return Err(Error::AuditUnknown(audit_id)); }
            Ok(UnifiedSdkBusinessReadObservation { body, audit_id, validity, gateway_deadline, session_deadline })
        }).await.unwrap_or(Err(Error::AuditUnknown(audit_id)));
        metrics::histogram!("astral_unified_sdk_business_read_seconds")
            .record(started.elapsed().as_secs_f64());
        if Instant::now() >= gateway_deadline {
            Err(Error::AuditUnknown(audit_id))
        } else {
            result
        }
    }
}

fn map_policy_error(error: UnifiedSdkLockedReadError) -> UnifiedSdkBusinessReadError {
    match error {
        UnifiedSdkLockedReadError::Invalid => UnifiedSdkBusinessReadError::Invalid,
        UnifiedSdkLockedReadError::Unavailable => UnifiedSdkBusinessReadError::Unavailable,
        UnifiedSdkLockedReadError::Decision(decision) => {
            UnifiedSdkBusinessReadError::Decision(decision)
        }
        UnifiedSdkLockedReadError::AuditUnknown(audit_id) => {
            UnifiedSdkBusinessReadError::AuditUnknown(audit_id)
        }
    }
}

#[cfg(test)]
mod expiry_tests {
    use super::*;

    #[test]
    fn signed_expiry_never_exceeds_shortest_window_or_protocol_limit() {
        let now = 100_123;
        let long = Duration::from_secs(20);
        let short = Duration::from_secs(2);
        assert_eq!(
            bounded_signed_expiry(now, short, long, long, 200),
            Some(102)
        );
        assert_eq!(
            bounded_signed_expiry(now, long, short, long, 200),
            Some(102)
        );
        assert_eq!(
            bounded_signed_expiry(now, long, long, short, 200),
            Some(102)
        );
        assert_eq!(bounded_signed_expiry(now, long, long, long, 200), Some(105));
        assert_eq!(bounded_signed_expiry(now, long, long, long, 103), Some(103));
        assert_eq!(
            bounded_signed_expiry(now, long, Duration::from_millis(1), long, 200),
            None
        );
        assert_eq!(bounded_signed_expiry(u64::MAX, long, long, long, 200), None);
    }
}
