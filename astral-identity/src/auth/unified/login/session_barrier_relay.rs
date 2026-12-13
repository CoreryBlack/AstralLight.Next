//! Durable relay for session-barrier PREPARE and PUBLISHED notices.
//!
//! A pending row is claimed `SENDING` before broker contact. Any cancellation,
//! timeout or ambiguous broker result remains blocked; this runner never
//! automatically replays a message whose admission may already be known.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{GovernanceFenceVerifier, SessionFenceVerifier},
    unified_session_barrier::{lock_combined_recovery_fences, ActiveSessionBarrierPhase},
};
use astral_mq::unified_session_barrier::{
    SessionBarrierNoticePhase, SessionBarrierPublishOutcome, SessionBarrierTransport,
    UnifiedSessionBarrierNotice,
};
use astral_types::unified_authorization::{
    AuthorizationId, FenceMembership, SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, Row, Transaction};
use tokio::{sync::watch, task::JoinHandle};

use super::{
    database_time,
    session_fence_lifecycle::{
        CredentialRevokeFenceCommitRequest, LogoutFenceCommitRequest, SwitchFenceCommitRequest,
    },
    UnifiedLoginError, UnifiedLoginService,
};

const MAX_ATTEMPTS: u64 = 8;
const LEASE_SECONDS: i64 = 30;
const MAX_MESSAGES_PER_TICK: usize = 8;
const RELAY_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_INTERVAL: Duration = Duration::from_secs(1);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionBarrierRelayError {
    #[error("invalid session-barrier relay configuration or notice")]
    Invalid,
    #[error("a session-barrier notice needs reconciliation before dispatch")]
    Blocked,
    #[error("another worker owns the pending session-barrier notice")]
    Busy,
    #[error("session-barrier relay outcome is unknown")]
    Unknown,
}

#[derive(Clone)]
pub struct SessionBarrierRelayAuthorities {
    pub membership: FenceMembership,
    pub governance_fence: Arc<GovernanceFenceVerifier>,
    pub governance_admission: Arc<UnifiedGovernanceAdmissionVerifier>,
    pub session_fence: Arc<SessionFenceVerifier>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionBarrierRelayTick {
    pub discovered: usize,
    pub broker_confirmed: usize,
    pub retry_scheduled: usize,
    pub blocked: usize,
}

struct PendingNotice {
    operation: AuthorizationId,
    message_id: AuthorizationId,
    plan: SignedSessionFencePlan,
    admission: SignedSessionFenceAdmission,
    notice: UnifiedSessionBarrierNotice,
    wire: Vec<u8>,
    wire_digest: [u8; 32],
    expected_generation: u64,
    attempts: u32,
}

struct ClaimedNotice {
    pending: PendingNotice,
    generation: u64,
    owner: AuthorizationId,
    token: AuthorizationId,
}

impl UnifiedLoginService {
    /// Dispatch at most one bounded page of exact canonical notices. A live
    /// sender owns the cluster until settlement. Ambiguous sends block dispatch.
    pub async fn run_session_barrier_relay_once<T: SessionBarrierTransport + ?Sized>(
        &self,
        authorities: &SessionBarrierRelayAuthorities,
        transport: &T,
    ) -> Result<SessionBarrierRelayTick, SessionBarrierRelayError> {
        use SessionBarrierRelayError as Error;
        let started = Instant::now();
        let result = tokio::time::timeout(RELAY_TIMEOUT, async {
            let mut tick = SessionBarrierRelayTick::default();
            loop {
                if started.elapsed() >= RELAY_TIMEOUT {
                    return Ok(tick);
                }
                match self
                    .send_next_session_barrier_notice(authorities, transport)
                    .await?
                {
                    Some(outcome) => {
                        tick.discovered += 1;
                        match outcome {
                            SessionBarrierPublishOutcome::Confirmed => {
                                tick.broker_confirmed += 1;
                            }
                            SessionBarrierPublishOutcome::Unroutable => {
                                tick.retry_scheduled += 1;
                            }
                            SessionBarrierPublishOutcome::Unknown => {
                                tick.blocked += 1;
                                return Ok(tick);
                            }
                        }
                        if tick.discovered >= MAX_MESSAGES_PER_TICK {
                            return Ok(tick);
                        }
                    }
                    None => return Ok(tick),
                }
            }
        })
        .await
        .unwrap_or(Err(Error::Unknown));
        metrics::histogram!("astral_unified_session_barrier_relay_tick_seconds")
            .record(started.elapsed().as_secs_f64());
        let outcome = if result.is_ok() { "ok" } else { "unknown" };
        metrics::counter!(
            "astral_unified_session_barrier_relay_tick_total",
            "outcome" => outcome
        )
        .increment(1);
        result
    }

    async fn send_next_session_barrier_notice<T: SessionBarrierTransport + ?Sized>(
        &self,
        authorities: &SessionBarrierRelayAuthorities,
        transport: &T,
    ) -> Result<Option<SessionBarrierPublishOutcome>, SessionBarrierRelayError> {
        use SessionBarrierRelayError as Error;
        let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let claimed = self
            .claim_next_session_barrier_notice(&mut tx, authorities)
            .await?;
        if claimed.is_none() {
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            return Ok(None);
        }
        let claimed = claimed.unwrap();
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        tx.commit().await.map_err(|_| Error::Unknown)?;
        let outcome = transport.publish_canonical(&claimed.pending.wire).await;
        self.settle_session_barrier_notice(authorities, &claimed, outcome)
            .await?;
        Ok(Some(outcome))
    }

    async fn claim_next_session_barrier_notice<'a>(
        &self,
        tx: &mut Transaction<'a, MySql>,
        authorities: &SessionBarrierRelayAuthorities,
    ) -> Result<Option<ClaimedNotice>, SessionBarrierRelayError> {
        use SessionBarrierRelayError as Error;
        self.authority
            .verify_in_tx(&mut *tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut combined = lock_combined_recovery_fences(
            tx,
            &self.authority,
            &authorities.membership,
            &authorities.governance_fence,
            &authorities.governance_admission,
            &authorities.session_fence,
            RELAY_TIMEOUT,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        if session_barrier_relay_has_active_owner(combined.transaction(), &authorities.membership)
            .await?
        {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT o.message_id,o.operation_id,o.transition_generation,CAST(o.notice_kind AS CHAR) AS notice_kind, \
             LEFT(o.wire_bytes,20001) AS wire_bytes,o.wire_sha256,CAST(o.delivery_state AS CHAR) AS delivery_state,o.lease_generation,o.attempt_count, \
             o.lease_owner,o.lease_token,o.lease_until,o.delivered_at,o.created_at \
             FROM unified_auth_sf_outbox o JOIN unified_auth_sf_barrier b ON b.operation_id=o.operation_id \
             WHERE b.cluster_id=? AND o.delivery_state='PENDING' \
             ORDER BY o.created_at,o.message_id LIMIT 1 FOR UPDATE",
        )
        .bind(authorities.membership.cluster_id().as_bytes().as_slice())
        .fetch_optional({
            let tx = combined.transaction();
            &mut **tx
        })
        .await
        .map_err(|_| Error::Unknown)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let message_id = decode_id(row.try_get("message_id").map_err(|_| Error::Unknown)?)?;
        let operation = decode_id(row.try_get("operation_id").map_err(|_| Error::Unknown)?)?;
        let generation: u64 = row
            .try_get("lease_generation")
            .map_err(|_| Error::Unknown)?;
        let attempts: u32 = row.try_get("attempt_count").map_err(|_| Error::Unknown)?;
        let state: String = row.try_get("delivery_state").map_err(|_| Error::Unknown)?;
        let owner: Option<Vec<u8>> = row.try_get("lease_owner").map_err(|_| Error::Unknown)?;
        let token: Option<Vec<u8>> = row.try_get("lease_token").map_err(|_| Error::Unknown)?;
        let lease_until: Option<i64> = row.try_get("lease_until").map_err(|_| Error::Unknown)?;
        let delivered_at: Option<i64> = row.try_get("delivered_at").map_err(|_| Error::Unknown)?;
        let created_at: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
        if state != "PENDING"
            || owner.is_some()
            || token.is_some()
            || lease_until.is_some()
            || delivered_at.is_some()
            || attempts as u64 != generation
            || generation >= MAX_ATTEMPTS
            || created_at <= 0
        {
            return Err(Error::Unknown);
        }
        let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
        let stored_digest: [u8; 32] = row
            .try_get::<Vec<u8>, _>("wire_sha256")
            .map_err(|_| Error::Unknown)?
            .try_into()
            .map_err(|_| Error::Unknown)?;
        let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
        if wire_digest != stored_digest {
            return Err(Error::Unknown);
        }
        let notice = UnifiedSessionBarrierNotice::decode(&wire).map_err(|_| Error::Unknown)?;
        let payload = notice.payload();
        let item = combined
            .sessions()
            .plans()
            .iter()
            .find(|item| item.signed_plan().material.operation_id() == operation)
            .ok_or(Error::Unknown)?;
        let plan = item.signed_plan().clone();
        let admission = item.signed_admission().clone();
        let phase = match (payload.phase, payload.transition_generation) {
            (SessionBarrierNoticePhase::Prepare, 1) => SessionBarrierNoticePhase::Prepare,
            (SessionBarrierNoticePhase::Published, 3) => SessionBarrierNoticePhase::Published,
            _ => return Err(Error::Unknown),
        };
        let valid_phase = matches!(
            (phase, item.phase(), item.transition_generation().get()),
            (
                SessionBarrierNoticePhase::Prepare,
                ActiveSessionBarrierPhase::Preparing
                    | ActiveSessionBarrierPhase::Fenced
                    | ActiveSessionBarrierPhase::Committed
                    | ActiveSessionBarrierPhase::Published,
                _
            ) | (
                SessionBarrierNoticePhase::Published,
                ActiveSessionBarrierPhase::Published,
                3
            )
        );
        let cluster_revision = item.cluster_revision();
        let request_digest = *item.request_digest();
        authorities
            .session_fence
            .verify_plan(&plan)
            .map_err(|_| Error::Unknown)?;
        authorities
            .session_fence
            .verify_admission(&plan, &admission)
            .map_err(|_| Error::Unknown)?;
        if !valid_phase
            || notice.message_id() != message_id
            || payload.operation_id != operation
            || payload.cluster_id != authorities.membership.cluster_id()
            || payload.database_fingerprint != *authorities.membership.database_fingerprint()
            || payload.membership_generation != authorities.membership.generation().get()
            || payload.membership_digest != *authorities.membership.digest()
            || payload.cluster_revision != cluster_revision.get()
            || payload.plan_digest != plan.material.digest().map_err(|_| Error::Unknown)?
            || plan.material.operation_id() != operation
            || admission.material.operation_id != operation
            || admission.material.plan_digest
                != plan.material.digest().map_err(|_| Error::Unknown)?
            || admission.material.request_digest != request_digest
        {
            return Err(Error::Unknown);
        }
        let owner = AuthorizationId::from_bytes(*uuid::Uuid::new_v4().as_bytes());
        let token = AuthorizationId::from_bytes(*uuid::Uuid::new_v4().as_bytes());
        let now = database_time(&mut *tx).await.map_err(|_| Error::Unknown)?;
        let until = now.checked_add(LEASE_SECONDS).ok_or(Error::Unknown)?;
        let changed = sqlx::query(
            "UPDATE unified_auth_sf_outbox SET delivery_state='SENDING',lease_owner=?,lease_token=?, \
             lease_generation=lease_generation+1,lease_until=?,attempt_count=attempt_count+1 \
             WHERE message_id=? AND operation_id=? AND delivery_state='PENDING' \
             AND lease_generation=? AND attempt_count=?",
        )
        .bind(owner.as_bytes().as_slice())
        .bind(token.as_bytes().as_slice())
        .bind(until)
        .bind(message_id.as_bytes().as_slice())
        .bind(operation.as_bytes().as_slice())
        .bind(generation)
        .bind(attempts)
        .execute(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 {
            return Err(Error::Unknown);
        }
        self.authority
            .verify_in_tx(&mut *tx)
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(Some(ClaimedNotice {
            pending: PendingNotice {
                operation,
                message_id,
                plan,
                admission,
                notice,
                wire,
                wire_digest,
                expected_generation: generation,
                attempts,
            },
            generation: generation + 1,
            owner,
            token,
        }))
    }

    async fn settle_session_barrier_notice(
        &self,
        authorities: &SessionBarrierRelayAuthorities,
        claimed: &ClaimedNotice,
        outcome: SessionBarrierPublishOutcome,
    ) -> Result<(), SessionBarrierRelayError> {
        use SessionBarrierRelayError as Error;
        let pending = &claimed.pending;
        let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let combined = lock_combined_recovery_fences(
            &mut tx,
            &self.authority,
            &authorities.membership,
            &authorities.governance_fence,
            &authorities.governance_admission,
            &authorities.session_fence,
            RELAY_TIMEOUT,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let valid = {
            let item = combined
                .sessions()
                .plans()
                .iter()
                .find(|item| item.signed_plan().material.operation_id() == pending.operation)
                .ok_or(Error::Unknown)?;
            match pending.notice.payload().phase {
                SessionBarrierNoticePhase::Prepare => matches!(
                    item.phase(),
                    ActiveSessionBarrierPhase::Preparing
                        | ActiveSessionBarrierPhase::Fenced
                        | ActiveSessionBarrierPhase::Committed
                        | ActiveSessionBarrierPhase::Published
                ),
                SessionBarrierNoticePhase::Published => {
                    item.phase() == ActiveSessionBarrierPhase::Published
                        && item.transition_generation().get() == 3
                }
                SessionBarrierNoticePhase::Abort => false,
            }
        };
        if !valid {
            return Err(Error::Unknown);
        }
        let row = sqlx::query(
            "SELECT CAST(delivery_state AS CHAR) AS delivery_state,lease_generation,attempt_count,lease_owner,lease_token,lease_until,delivered_at \
             FROM unified_auth_sf_outbox WHERE message_id=? AND operation_id=? FOR UPDATE",
        )
        .bind(pending.message_id.as_bytes().as_slice())
        .bind(pending.operation.as_bytes().as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Unknown)?;
        let state: String = row.try_get("delivery_state").map_err(|_| Error::Unknown)?;
        let generation: u64 = row
            .try_get("lease_generation")
            .map_err(|_| Error::Unknown)?;
        let attempts: u32 = row.try_get("attempt_count").map_err(|_| Error::Unknown)?;
        let owner: Option<Vec<u8>> = row.try_get("lease_owner").map_err(|_| Error::Unknown)?;
        let token: Option<Vec<u8>> = row.try_get("lease_token").map_err(|_| Error::Unknown)?;
        let lease_until: Option<i64> = row.try_get("lease_until").map_err(|_| Error::Unknown)?;
        let delivered_at: Option<i64> = row.try_get("delivered_at").map_err(|_| Error::Unknown)?;
        let now = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
        if state != "SENDING"
            || generation != claimed.generation
            || attempts != pending.attempts + 1
            || owner.as_deref() != Some(claimed.owner.as_bytes().as_slice())
            || token.as_deref() != Some(claimed.token.as_bytes().as_slice())
            || lease_until.is_none_or(|until| until <= now)
            || delivered_at.is_some()
        {
            return Err(Error::Unknown);
        }
        let (state, delivered_at) = match outcome {
            SessionBarrierPublishOutcome::Confirmed => ("DELIVERED", Some(now)),
            SessionBarrierPublishOutcome::Unknown => ("IN_DOUBT", None),
            SessionBarrierPublishOutcome::Unroutable if generation >= MAX_ATTEMPTS => {
                ("QUARANTINED", None)
            }
            SessionBarrierPublishOutcome::Unroutable => ("PENDING", None),
        };
        let changed = sqlx::query(
            "UPDATE unified_auth_sf_outbox SET delivery_state=?,delivered_at=?,lease_owner=NULL,lease_token=NULL,lease_until=NULL \
             WHERE message_id=? AND operation_id=? AND delivery_state='SENDING' AND lease_owner=? \
             AND lease_token=? AND lease_generation=? AND lease_until>?",
        )
        .bind(state)
        .bind(delivered_at)
        .bind(pending.message_id.as_bytes().as_slice())
        .bind(pending.operation.as_bytes().as_slice())
        .bind(claimed.owner.as_bytes().as_slice())
        .bind(claimed.token.as_bytes().as_slice())
        .bind(claimed.generation)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?;
        if changed.rows_affected() != 1 {
            return Err(Error::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        tx.commit().await.map_err(|_| Error::Unknown)
    }

    /// Execute one complete fenced logout lifecycle. Unknown outcomes keep the
    /// exact operation for reconciliation and never retry the source write.
    pub async fn fenced_logout_session(
        &self,
        authority: &crate::auth::unified::session_barrier_authority::SessionBarrierAuthorityPins,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &astral_mq::unified_session_fence::SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        use crate::auth::unified::login::session_fence_coordinator::RefreshFenceCoordinatorAuthorities;
        use crate::auth::unified::login::session_fence_reconcile::RefreshFenceReconcileAuthorities;
        use crate::auth::unified::login::session_fence_source::RefreshFencedSourceError;

        let (Some(authorities), Some(signer)) =
            (authority.authorities.as_ref(), authority.signer.as_ref())
        else {
            return Err(UnifiedLoginError::Unknown);
        };
        let coordinator = RefreshFenceCoordinatorAuthorities {
            recovery: RefreshFenceReconcileAuthorities {
                membership: &authorities.membership,
                governance_fence: &authorities.governance_fence,
                governance_admission: &authorities.governance_admission,
                session_fence: &authorities.session_fence,
            },
            signer,
        };
        let prepare = self
            .prepare_logout_fence(coordinator, operation, refresh_token, context)
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
        let receipts = self
            .wait_lifecycle_fenced(coordinator.recovery, &prepare, RELAY_TIMEOUT)
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
        self.commit_logout_fence(
            coordinator,
            LogoutFenceCommitRequest {
                prepare: &prepare,
                refresh_token,
                context,
                node_receipts: &receipts,
            },
            RELAY_TIMEOUT,
        )
        .await
        .map_err(|error| match error {
            RefreshFencedSourceError::Conflict => UnifiedLoginError::Conflict,
            _ => UnifiedLoginError::Unknown,
        })
    }

    /// Execute one complete fenced credential revocation lifecycle.
    pub async fn fenced_revoke_credential(
        &self,
        authority: &crate::auth::unified::session_barrier_authority::SessionBarrierAuthorityPins,
        operation: AuthorizationId,
        refresh_token: &str,
        context: &astral_mq::unified_session_fence::SessionFenceContext,
    ) -> Result<(), UnifiedLoginError> {
        use crate::auth::unified::login::session_fence_coordinator::RefreshFenceCoordinatorAuthorities;
        use crate::auth::unified::login::session_fence_reconcile::RefreshFenceReconcileAuthorities;
        use crate::auth::unified::login::session_fence_source::RefreshFencedSourceError;

        let (Some(authorities), Some(signer)) =
            (authority.authorities.as_ref(), authority.signer.as_ref())
        else {
            return Err(UnifiedLoginError::Unknown);
        };
        let coordinator = RefreshFenceCoordinatorAuthorities {
            recovery: RefreshFenceReconcileAuthorities {
                membership: &authorities.membership,
                governance_fence: &authorities.governance_fence,
                governance_admission: &authorities.governance_admission,
                session_fence: &authorities.session_fence,
            },
            signer,
        };
        let prepare = self
            .prepare_credential_revoke_fence(coordinator, operation, refresh_token, context)
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
        let receipts = self
            .wait_lifecycle_fenced(coordinator.recovery, &prepare, RELAY_TIMEOUT)
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
        self.commit_credential_revoke_fence(
            coordinator,
            CredentialRevokeFenceCommitRequest {
                prepare: &prepare,
                refresh_token,
                context,
                node_receipts: &receipts,
            },
            RELAY_TIMEOUT,
        )
        .await
        .map_err(|error| match error {
            RefreshFencedSourceError::Conflict => UnifiedLoginError::Conflict,
            _ => UnifiedLoginError::Unknown,
        })
    }

    /// Execute one complete fenced switch lifecycle while the caller awaits.
    /// A timeout returns Unknown with the original operation; callers reconcile
    /// the same operation and token and never replay blindly.
    pub async fn fenced_switch_session(
        &self,
        authority: &crate::auth::unified::session_barrier_authority::SessionBarrierAuthorityPins,
        operation: AuthorizationId,
        refresh_token: &str,
        target_card: AuthorizationId,
        target_tenant: AuthorizationId,
        context: &astral_mq::unified_session_fence::SessionFenceContext,
    ) -> Result<crate::auth::unified::IssuedUnifiedSession, UnifiedLoginError> {
        use crate::auth::unified::login::session_fence_coordinator::RefreshFenceCoordinatorAuthorities;
        use crate::auth::unified::login::session_fence_reconcile::RefreshFenceReconcileAuthorities;
        use crate::auth::unified::login::session_fence_source::RefreshFencedSourceError;

        let (Some(authorities), Some(signer)) =
            (authority.authorities.as_ref(), authority.signer.as_ref())
        else {
            return Err(UnifiedLoginError::Unknown);
        };
        let coordinator = RefreshFenceCoordinatorAuthorities {
            recovery: RefreshFenceReconcileAuthorities {
                membership: &authorities.membership,
                governance_fence: &authorities.governance_fence,
                governance_admission: &authorities.governance_admission,
                session_fence: &authorities.session_fence,
            },
            signer,
        };
        let recovery = &coordinator.recovery;
        let prepare = self
            .prepare_switch_fence(
                coordinator,
                operation,
                refresh_token,
                target_card,
                target_tenant,
                context,
            )
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
        let receipts = self
            .wait_lifecycle_fenced(*recovery, &prepare, RELAY_TIMEOUT)
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
        self.commit_switch_fence(
            coordinator,
            SwitchFenceCommitRequest {
                prepare: &prepare,
                refresh_token,
                target_card,
                target_tenant,
                context,
                node_receipts: &receipts,
            },
            RELAY_TIMEOUT,
        )
        .await
        .map_err(|error| match error {
            RefreshFencedSourceError::Conflict => UnifiedLoginError::Conflict,
            _ => UnifiedLoginError::Unknown,
        })
    }
}

/// Returns true only when exactly one valid, unexpired sender currently owns
/// a notice for this cluster. Another replica waits; expired or ambiguous
/// delivery stays blocked for explicit reconciliation.
async fn session_barrier_relay_has_active_owner(
    tx: &mut sqlx::MySqlConnection,
    membership: &FenceMembership,
) -> Result<bool, SessionBarrierRelayError> {
    use SessionBarrierRelayError as Error;
    let rows = sqlx::query(
        "SELECT CAST(o.delivery_state AS CHAR) AS delivery_state, \
         CAST(o.lease_until>UNIX_TIMESTAMP() AS SIGNED) AS lease_live,o.lease_owner,o.lease_token, \
         o.lease_generation,o.attempt_count,o.delivered_at \
         FROM unified_auth_sf_outbox o \
         JOIN unified_auth_sf_barrier b ON b.operation_id=o.operation_id \
         WHERE b.cluster_id=? AND o.delivery_state IN ('SENDING','IN_DOUBT','QUARANTINED') \
         ORDER BY CASE WHEN o.delivery_state='SENDING' AND o.lease_until>UNIX_TIMESTAMP() \
           THEN 1 ELSE 0 END,o.created_at,o.message_id LIMIT 2 FOR UPDATE",
    )
    .bind(membership.cluster_id().as_bytes().as_slice())
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| Error::Unknown)?;
    if rows.len() > 1 {
        return Err(Error::Blocked);
    }
    let Some(row) = rows.first() else {
        return Ok(false);
    };
    let state: String = row.try_get("delivery_state").map_err(|_| Error::Unknown)?;
    if state != "SENDING" {
        return Err(Error::Blocked);
    }
    let lease_live: i64 = row.try_get("lease_live").map_err(|_| Error::Unknown)?;
    if lease_live != 1 {
        return Err(Error::Blocked);
    }
    let owner: Option<Vec<u8>> = row.try_get("lease_owner").map_err(|_| Error::Unknown)?;
    let token: Option<Vec<u8>> = row.try_get("lease_token").map_err(|_| Error::Unknown)?;
    let generation: u64 = row
        .try_get("lease_generation")
        .map_err(|_| Error::Unknown)?;
    let attempts: u32 = row.try_get("attempt_count").map_err(|_| Error::Unknown)?;
    let delivered_at: Option<i64> = row.try_get("delivered_at").map_err(|_| Error::Unknown)?;
    let owner = decode_id(owner.ok_or(Error::Unknown)?)?;
    let token = decode_id(token.ok_or(Error::Unknown)?)?;
    if owner == token
        || generation == 0
        || generation > MAX_ATTEMPTS
        || attempts as u64 != generation
        || delivered_at.is_some()
    {
        return Err(Error::Unknown);
    }
    Ok(true)
}

fn decode_id(value: Vec<u8>) -> Result<AuthorizationId, SessionBarrierRelayError> {
    let value: [u8; 16] = value
        .try_into()
        .map_err(|_| SessionBarrierRelayError::Unknown)?;
    if value == [0; 16] {
        return Err(SessionBarrierRelayError::Unknown);
    }
    Ok(AuthorizationId::from_bytes(value))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionBarrierRelayState {
    Starting,
    Running,
    Blocked,
    Failed,
    Stopped,
}

pub struct SessionBarrierRelayWorker<T: SessionBarrierTransport + Send + Sync + 'static> {
    service: Arc<UnifiedLoginService>,
    authorities: Arc<SessionBarrierRelayAuthorities>,
    transport: Arc<T>,
    stop: watch::Sender<bool>,
    observation: watch::Receiver<SessionBarrierRelayState>,
    join: Option<JoinHandle<Result<(), String>>>,
}

impl<T: SessionBarrierTransport> SessionBarrierRelayWorker<T> {
    /// Run a fail-closed preflight dispatch before returning the worker. A
    /// blocked or unknown row makes startup fail; recovery must settle it first.
    pub async fn start(
        service: Arc<UnifiedLoginService>,
        authorities: SessionBarrierRelayAuthorities,
        transport: Arc<T>,
    ) -> Result<Self, SessionBarrierRelayError> {
        let authorities = Arc::new(authorities);
        let preflight = service
            .run_session_barrier_relay_once(&authorities, transport.as_ref())
            .await?;
        if preflight.blocked > 0 {
            return Err(SessionBarrierRelayError::Blocked);
        }
        let (stop, stop_rx) = watch::channel(false);
        let (state_tx, state_rx) = watch::channel(SessionBarrierRelayState::Starting);
        let join = tokio::spawn(run_relay(
            Arc::clone(&service),
            Arc::clone(&authorities),
            Arc::clone(&transport),
            stop_rx,
            state_tx.clone(),
        ));
        Ok(Self {
            service,
            authorities,
            transport,
            stop,
            observation: state_rx,
            join: Some(join),
        })
    }

    pub fn observation(&self) -> watch::Receiver<SessionBarrierRelayState> {
        self.observation.clone()
    }

    pub async fn shutdown(mut self) -> Result<(), String> {
        let _ = self.stop.send(true);
        let join = self
            .join
            .as_mut()
            .ok_or_else(|| "session-barrier relay task missing".to_owned())?;
        let outcome = tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut *join).await;
        if outcome.is_err() {
            join.abort();
        }
        let result = match outcome {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(reason))) => Err(reason),
            Ok(Err(_)) => Err("session-barrier relay task failed".to_owned()),
            Err(_) => Err("session-barrier relay shutdown timed out".to_owned()),
        };
        self.join.take();
        result
    }
}

impl<T: SessionBarrierTransport> Drop for SessionBarrierRelayWorker<T> {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

async fn run_relay<T: SessionBarrierTransport>(
    service: Arc<UnifiedLoginService>,
    authorities: Arc<SessionBarrierRelayAuthorities>,
    transport: Arc<T>,
    mut stop: watch::Receiver<bool>,
    state: watch::Sender<SessionBarrierRelayState>,
) -> Result<(), String> {
    let _guard = RelayStateGuard(state.clone());
    loop {
        if *stop.borrow() {
            state.send_replace(SessionBarrierRelayState::Stopped);
            return Ok(());
        }
        state.send_replace(SessionBarrierRelayState::Running);
        let result = service
            .run_session_barrier_relay_once(&authorities, transport.as_ref())
            .await;
        let next = match result {
            Ok(tick) if tick.blocked == 0 => SessionBarrierRelayState::Running,
            Ok(_) => SessionBarrierRelayState::Blocked,
            Err(_) => SessionBarrierRelayState::Failed,
        };
        state.send_replace(next);
        if matches!(next, SessionBarrierRelayState::Failed) {
            return Err("session-barrier relay outcome unknown".to_owned());
        }
        let delay = tokio::time::sleep(IDLE_INTERVAL);
        tokio::pin!(delay);
        tokio::select! {
            biased;
            changed = stop.changed() => if changed.is_err() || *stop.borrow() {
                state.send_replace(SessionBarrierRelayState::Stopped);
                return Ok(());
            },
            _ = &mut delay => {},
        }
    }
}

struct RelayStateGuard(watch::Sender<SessionBarrierRelayState>);

impl Drop for RelayStateGuard {
    fn drop(&mut self) {
        self.0.send_replace(SessionBarrierRelayState::Failed);
    }
}
