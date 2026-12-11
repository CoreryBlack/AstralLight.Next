//! One bounded session-barrier outbox attempt; broker ACK is not node APPLIED.
//!
//! An attempt enters durable SENDING before broker contact. A canceled or
//! unknown send is never automatically retried, even if it did not happen.
use std::time::Duration;

use astral_db::unified_session_barrier::{
    lock_combined_recovery_fences, ActiveSessionBarrierPhase,
};
use astral_mq::unified_session_barrier::{
    SessionBarrierNoticePhase, SessionBarrierPublishOutcome, SessionBarrierTransport,
    UnifiedSessionBarrierNotice,
};
use astral_types::unified_authorization::{
    AuthorizationId, SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, Row, Transaction};

use super::{
    database_time,
    session_fence_publish::RefreshFencePublicationReceipt,
    session_fence_reconcile::{
        RefreshFencePrepareReceipt, RefreshFenceReconcileAuthorities, RefreshFenceReconcileRequest,
    },
    UnifiedLoginService,
};

const MAX_ATTEMPTS: u64 = 8;
const LEASE_SECONDS: i64 = 30;
const MAX_SEND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionNoticeDeliveryError {
    #[error("invalid session notice delivery request")]
    Invalid,
    #[error("session notice delivery outcome is unknown")]
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionNoticeDeliveryState {
    Pending,
    Sending,
    BrokerConfirmed,
    RetryScheduled,
    InDoubt,
    Quarantined,
}

/// Read-only durable status. `expired` only describes a SENDING lease; it
/// does not say whether the broker accepted the message.
pub struct SessionNoticeDeliveryObservation {
    state: SessionNoticeDeliveryState,
    generation: u64,
    expired: bool,
}

impl SessionNoticeDeliveryObservation {
    pub fn state(&self) -> SessionNoticeDeliveryState {
        self.state
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn expired(&self) -> bool {
        self.expired
    }
}

/// Proofs come from independently reread PREPARE or PUBLISHED records.
pub enum SessionNoticeDeliveryProof<'a> {
    Prepare(&'a RefreshFencePrepareReceipt),
    Published {
        prepare: &'a RefreshFencePrepareReceipt,
        publication: &'a RefreshFencePublicationReceipt,
    },
}

/// Retain the exact handle if a commit or broker result is unknown. Only this
/// process's initial `send_once` invocation may contact the broker; rereading
/// SENDING does not establish that a broker call did not already occur.
pub struct SessionNoticeDeliveryAttempt {
    plan: SignedSessionFencePlan,
    admission: SignedSessionFenceAdmission,
    notice: UnifiedSessionBarrierNotice,
    wire: Vec<u8>,
    wire_digest: [u8; 32],
    owner: AuthorizationId,
    token: AuthorizationId,
    expected_generation: u64,
    allow_claim: bool,
}

impl SessionNoticeDeliveryAttempt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.plan.material.operation_id()
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.notice.message_id()
    }
    pub fn generation(&self) -> u64 {
        self.expected_generation + 1
    }
}

impl UnifiedLoginService {
    /// Reconstruct the original proof after a process restart. The resulting
    /// handle can inspect or claim PENDING; it can never resume SENDING.
    pub async fn recover_session_notice_delivery(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFenceReconcileRequest<'_>,
        phase: SessionBarrierNoticePhase,
        owner: AuthorizationId,
        expected_generation: u64,
        timeout: Duration,
    ) -> Result<SessionNoticeDeliveryAttempt, SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::Invalid);
        }
        let operation = request.operation_id;
        let token = request.refresh_token;
        tokio::time::timeout(timeout, async {
            match phase {
                SessionBarrierNoticePhase::Prepare => {
                    let (prepare, allow_claim) = match self
                        .reconcile_refresh_fence_prepare(authorities, request)
                        .await
                    {
                        Ok(receipt) => (receipt, true),
                        Err(_) => (
                            self.recover_committed_refresh_prepare(
                                authorities,
                                RefreshFenceReconcileRequest {
                                    operation_id: operation,
                                    refresh_token: token,
                                },
                            )
                            .await
                            .map_err(|_| Error::Unknown)?,
                            false,
                        ),
                    };
                    let mut attempt = self.prepare_session_notice_delivery(
                        authorities,
                        SessionNoticeDeliveryProof::Prepare(&prepare),
                        owner,
                        expected_generation,
                    )?;
                    attempt.allow_claim = allow_claim;
                    Ok(attempt)
                }
                SessionBarrierNoticePhase::Published => {
                    let prepare = self
                        .recover_committed_refresh_prepare(authorities, request)
                        .await
                        .map_err(|_| Error::Unknown)?;
                    let publication = self
                        .reconcile_refresh_fence_publication(
                            authorities,
                            RefreshFenceReconcileRequest {
                                operation_id: operation,
                                refresh_token: token,
                            },
                            timeout,
                        )
                        .await
                        .map_err(|_| Error::Unknown)?;
                    self.prepare_session_notice_delivery(
                        authorities,
                        SessionNoticeDeliveryProof::Published {
                            prepare: &prepare,
                            publication: &publication,
                        },
                        owner,
                        expected_generation,
                    )
                }
                SessionBarrierNoticePhase::Abort => Err(Error::Invalid),
            }
        })
        .await
        .unwrap_or(Err(Error::Unknown))
    }

    /// Build a stable private lease identity before any database mutation.
    pub fn prepare_session_notice_delivery(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        proof: SessionNoticeDeliveryProof<'_>,
        owner: AuthorizationId,
        expected_generation: u64,
    ) -> Result<SessionNoticeDeliveryAttempt, SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        if owner.as_bytes() == &[0; 16]
            || expected_generation >= MAX_ATTEMPTS
            || authorities.membership.database_fingerprint() != &self.authority.fingerprint()
            || !authorities
                .governance_fence
                .matches_membership(authorities.membership)
            || !authorities
                .session_fence
                .matches_membership(authorities.membership)
        {
            return Err(Error::Invalid);
        }
        let (prepare, publication) = match proof {
            SessionNoticeDeliveryProof::Prepare(prepare) => (prepare, None),
            SessionNoticeDeliveryProof::Published {
                prepare,
                publication,
            } => (prepare, Some(publication)),
        };
        let plan = prepare.signed_plan().clone();
        let admission = prepare.signed_admission().clone();
        if plan.material.database_fingerprint() != &self.authority.fingerprint() {
            return Err(Error::Invalid);
        }
        authorities
            .session_fence
            .verify_plan(&plan)
            .map_err(|_| Error::Invalid)?;
        authorities
            .session_fence
            .verify_admission(&plan, &admission)
            .map_err(|_| Error::Invalid)?;
        let notice = if let Some(publication) = publication {
            let digest = plan.material.digest().map_err(|_| Error::Invalid)?;
            if publication.operation_id() != plan.material.operation_id()
                || publication.plan_digest() != &digest
            {
                return Err(Error::Invalid);
            }
            let context = prepare.notice().context().map_err(|_| Error::Invalid)?;
            let notice = UnifiedSessionBarrierNotice::new(
                &plan.material,
                authorities.membership,
                prepare.notice().payload().cluster_revision,
                SessionBarrierNoticePhase::Published,
                3,
                &context,
                publication.recorded_at(),
            )
            .map_err(|_| Error::Invalid)?;
            let wire = notice.encode().map_err(|_| Error::Invalid)?;
            let digest: [u8; 32] = Sha256::digest(&wire).into();
            if notice.message_id() != publication.message_id()
                || &digest != publication.wire_digest()
            {
                return Err(Error::Invalid);
            }
            notice
        } else {
            prepare.notice().clone()
        };
        if notice.payload().membership_digest != *authorities.membership.digest()
            || notice.payload().cluster_id != authorities.membership.cluster_id()
            || notice.payload().operation_id != plan.material.operation_id()
            || notice.payload().plan_digest != plan.material.digest().map_err(|_| Error::Invalid)?
        {
            return Err(Error::Invalid);
        }
        let wire = notice.encode().map_err(|_| Error::Invalid)?;
        let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
        if publication.is_none() && &wire_digest != prepare.wire_digest() {
            return Err(Error::Invalid);
        }
        Ok(SessionNoticeDeliveryAttempt {
            plan,
            admission,
            notice,
            wire,
            wire_digest,
            owner,
            token: AuthorizationId::from_bytes(*uuid::Uuid::new_v4().as_bytes()),
            expected_generation,
            allow_claim: true,
        })
    }

    /// Commit SENDING, independently reread it, and perform at most one broker
    /// call. If cancellation or commit uncertainty occurs, retain `attempt` and
    /// inspect it; a SENDING observation never authorizes a second broker call.
    pub async fn send_session_notice_once<T: SessionBarrierTransport + ?Sized>(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        attempt: &SessionNoticeDeliveryAttempt,
        transport: &T,
        timeout: Duration,
    ) -> Result<SessionNoticeDeliveryState, SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        if !attempt.allow_claim || timeout.is_zero() || timeout > MAX_SEND_TIMEOUT {
            return Err(Error::Invalid);
        }
        tokio::time::timeout(timeout, async {
            self.claim_session_notice(authorities, attempt).await?;
            if self
                .reconcile_session_notice_delivery(authorities, attempt, timeout)
                .await?
                != SessionNoticeDeliveryState::Sending
            {
                return Err(Error::Unknown);
            }
            let outcome = transport.publish_canonical(&attempt.wire).await;
            self.settle_session_notice(authorities, attempt, outcome)
                .await?;
            self.reconcile_session_notice_delivery(authorities, attempt, timeout)
                .await
        })
        .await
        .unwrap_or(Err(Error::Unknown))
    }
}

struct NoticeRow {
    state: String,
    generation: u64,
    attempts: u32,
    owner: Option<Vec<u8>>,
    token: Option<Vec<u8>>,
    lease_until: Option<i64>,
    delivered_at: Option<i64>,
    created_at: i64,
}

impl UnifiedLoginService {
    async fn locked_notice(
        &self,
        tx: &mut Transaction<'_, MySql>,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        attempt: &SessionNoticeDeliveryAttempt,
        sending: bool,
    ) -> Result<NoticeRow, SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        if authorities.membership.database_fingerprint() != &self.authority.fingerprint()
            || !authorities
                .governance_fence
                .matches_membership(authorities.membership)
            || !authorities
                .session_fence
                .matches_membership(authorities.membership)
            || attempt.notice.payload().membership_digest != *authorities.membership.digest()
        {
            return Err(Error::Invalid);
        }
        let mut combined = lock_combined_recovery_fences(
            tx,
            &self.authority,
            authorities.membership,
            authorities.governance_fence,
            authorities.governance_admission,
            authorities.session_fence,
            self.timeout,
        )
        .await
        .map_err(|_| Error::Unknown)?;
        let item = combined
            .sessions()
            .plans()
            .iter()
            .find(|item| item.signed_plan().material.operation_id() == attempt.operation_id())
            .ok_or(Error::Unknown)?;
        let valid_phase = match attempt.notice.payload().phase {
            SessionBarrierNoticePhase::Prepare if sending => matches!(
                item.phase(),
                ActiveSessionBarrierPhase::Preparing | ActiveSessionBarrierPhase::Fenced
            ),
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
        };
        if !valid_phase
            || item.signed_plan() != &attempt.plan
            || item.signed_admission() != &attempt.admission
            || item.request_digest() != &attempt.admission.material.request_digest
            || item.cluster_revision().get() != attempt.notice.payload().cluster_revision
        {
            return Err(Error::Unknown);
        }
        let tx = combined.transaction();
        let now = database_time(tx).await.map_err(|_| Error::Unknown)?;
        if sending
            && attempt.notice.payload().phase == SessionBarrierNoticePhase::Prepare
            && now >= attempt.admission.material.valid_until
        {
            return Err(Error::Unknown);
        }
        let row = sqlx::query("SELECT operation_id,transition_generation,CAST(notice_kind AS CHAR) AS notice_kind,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256,CAST(delivery_state AS CHAR) AS delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,created_at,delivered_at FROM unified_auth_sf_outbox WHERE message_id=? FOR UPDATE")
            .bind(attempt.message_id().as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
            .ok_or(Error::Unknown)?;
        let operation: Vec<u8> = row.try_get("operation_id").map_err(|_| Error::Unknown)?;
        let generation: u64 = row
            .try_get("transition_generation")
            .map_err(|_| Error::Unknown)?;
        let kind: String = row.try_get("notice_kind").map_err(|_| Error::Unknown)?;
        let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
        let hash: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
        let expected_kind = match attempt.notice.payload().phase {
            SessionBarrierNoticePhase::Prepare => "PREPARE",
            SessionBarrierNoticePhase::Published => "PUBLISHED",
            SessionBarrierNoticePhase::Abort => return Err(Error::Invalid),
        };
        if operation.as_slice() != attempt.operation_id().as_bytes()
            || generation != attempt.notice.payload().transition_generation
            || kind != expected_kind
            || wire != attempt.wire
            || hash.as_slice() != attempt.wire_digest
        {
            return Err(Error::Unknown);
        }
        let record = NoticeRow {
            state: row.try_get("delivery_state").map_err(|_| Error::Unknown)?,
            generation: row
                .try_get("lease_generation")
                .map_err(|_| Error::Unknown)?,
            attempts: row.try_get("attempt_count").map_err(|_| Error::Unknown)?,
            owner: row.try_get("lease_owner").map_err(|_| Error::Unknown)?,
            token: row.try_get("lease_token").map_err(|_| Error::Unknown)?,
            lease_until: row.try_get("lease_until").map_err(|_| Error::Unknown)?,
            created_at: row.try_get("created_at").map_err(|_| Error::Unknown)?,
            delivered_at: row.try_get("delivered_at").map_err(|_| Error::Unknown)?,
        };
        if record.created_at <= 0
            || record.created_at > now
            || record.generation > MAX_ATTEMPTS
            || u64::from(record.attempts) != record.generation
        {
            return Err(Error::Unknown);
        }
        self.authority
            .verify_in_tx(tx)
            .await
            .map_err(|_| Error::Unknown)?;
        Ok(record)
    }

    async fn claim_session_notice(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        attempt: &SessionNoticeDeliveryAttempt,
    ) -> Result<(), SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let row = self
            .locked_notice(&mut tx, authorities, attempt, true)
            .await?;
        if row.state != "PENDING"
            || row.generation != attempt.expected_generation
            || row.owner.is_some()
            || row.token.is_some()
            || row.lease_until.is_some()
            || row.delivered_at.is_some()
        {
            return Err(Error::Unknown);
        }
        let now = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
        let until = now.checked_add(LEASE_SECONDS).ok_or(Error::Unknown)?;
        let result = sqlx::query("UPDATE unified_auth_sf_outbox SET delivery_state='SENDING',lease_owner=?,lease_token=?,lease_generation=lease_generation+1,lease_until=?,attempt_count=attempt_count+1 WHERE message_id=? AND delivery_state='PENDING' AND lease_generation=? AND attempt_count=?")
            .bind(attempt.owner.as_bytes().as_slice()).bind(attempt.token.as_bytes().as_slice()).bind(until)
            .bind(attempt.message_id().as_bytes().as_slice()).bind(attempt.expected_generation).bind(row.attempts)
            .execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if result.rows_affected() != 1 {
            return Err(Error::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        tx.commit().await.map_err(|_| Error::Unknown)
    }

    async fn settle_session_notice(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        attempt: &SessionNoticeDeliveryAttempt,
        outcome: SessionBarrierPublishOutcome,
    ) -> Result<(), SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let row = self
            .locked_notice(&mut tx, authorities, attempt, false)
            .await?;
        let now = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
        if row.state != "SENDING"
            || row.generation != attempt.generation()
            || row.owner.as_deref() != Some(attempt.owner.as_bytes().as_slice())
            || row.token.as_deref() != Some(attempt.token.as_bytes().as_slice())
            || row.lease_until.is_none_or(|until| until <= now)
            || row.delivered_at.is_some()
        {
            return Err(Error::Unknown);
        }
        let (state, delivered) = match outcome {
            SessionBarrierPublishOutcome::Confirmed => ("DELIVERED", Some(now)),
            SessionBarrierPublishOutcome::Unknown => ("IN_DOUBT", None),
            SessionBarrierPublishOutcome::Unroutable if row.generation >= MAX_ATTEMPTS => {
                ("QUARANTINED", None)
            }
            SessionBarrierPublishOutcome::Unroutable => ("PENDING", None),
        };
        let result = sqlx::query("UPDATE unified_auth_sf_outbox SET delivery_state=?,delivered_at=?,lease_owner=NULL,lease_token=NULL,lease_until=NULL WHERE message_id=? AND delivery_state='SENDING' AND lease_owner=? AND lease_token=? AND lease_generation=? AND lease_until>?")
            .bind(state).bind(delivered).bind(attempt.message_id().as_bytes().as_slice())
            .bind(attempt.owner.as_bytes().as_slice()).bind(attempt.token.as_bytes().as_slice())
            .bind(attempt.generation()).bind(now).execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
        if result.rows_affected() != 1 {
            return Err(Error::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        tx.commit().await.map_err(|_| Error::Unknown)
    }

    /// Read the exact attempt generation. SENDING and IN_DOUBT never permit
    /// another broker call, even when no broker result can be observed.
    pub async fn reconcile_session_notice_delivery(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        attempt: &SessionNoticeDeliveryAttempt,
        timeout: Duration,
    ) -> Result<SessionNoticeDeliveryState, SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::Invalid);
        }
        tokio::time::timeout(timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let row = self
                .locked_notice(&mut tx, authorities, attempt, false)
                .await?;
            let now = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
            if row.generation != attempt.generation() {
                return Err(Error::Unknown);
            }
            let result = match row.state.as_str() {
                "SENDING"
                    if row.owner.as_deref() == Some(attempt.owner.as_bytes().as_slice())
                        && row.token.as_deref() == Some(attempt.token.as_bytes().as_slice())
                        && row.lease_until.is_some_and(|until| until > now + 1)
                        && row.delivered_at.is_none() =>
                {
                    SessionNoticeDeliveryState::Sending
                }
                "PENDING"
                    if row.owner.is_none()
                        && row.token.is_none()
                        && row.lease_until.is_none()
                        && row.delivered_at.is_none() =>
                {
                    SessionNoticeDeliveryState::RetryScheduled
                }
                "IN_DOUBT"
                    if row.owner.is_none()
                        && row.token.is_none()
                        && row.lease_until.is_none()
                        && row.delivered_at.is_none() =>
                {
                    SessionNoticeDeliveryState::InDoubt
                }
                "QUARANTINED"
                    if row.owner.is_none()
                        && row.token.is_none()
                        && row.lease_until.is_none()
                        && row.delivered_at.is_none() =>
                {
                    SessionNoticeDeliveryState::Quarantined
                }
                "DELIVERED"
                    if row.owner.is_none()
                        && row.token.is_none()
                        && row.lease_until.is_none()
                        && row
                            .delivered_at
                            .is_some_and(|at| at >= row.created_at && at <= now) =>
                {
                    SessionNoticeDeliveryState::BrokerConfirmed
                }
                _ => return Err(Error::Unknown),
            };
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| Error::Unknown)?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            Ok(result)
        })
        .await
        .unwrap_or(Err(Error::Unknown))
    }
}

impl UnifiedLoginService {
    /// Convert an expired SENDING attempt to IN_DOUBT without sending again.
    /// This is safe after process restart with a newly reconstructed proof:
    /// exact message bytes and the observed generation, rather than possession
    /// of the old lease token, identify this deny-only transition.
    pub async fn expire_session_notice_attempt(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        attempt: &SessionNoticeDeliveryAttempt,
        timeout: Duration,
    ) -> Result<SessionNoticeDeliveryState, SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::Invalid);
        }
        tokio::time::timeout(timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let row = self.locked_notice(&mut tx, authorities, attempt, false).await?;
            let now = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
            if row.state != "SENDING" || row.generation != attempt.generation()
                || row.owner.as_ref().is_none_or(|value| value.len() != 16 || value.iter().all(|byte| *byte == 0))
                || row.token.as_ref().is_none_or(|value| value.len() != 16 || value.iter().all(|byte| *byte == 0))
                || row.lease_until.is_none_or(|until| until > now) || row.delivered_at.is_some()
            { return Err(Error::Unknown); }
            let result = sqlx::query("UPDATE unified_auth_sf_outbox SET delivery_state='IN_DOUBT',lease_owner=NULL,lease_token=NULL,lease_until=NULL WHERE message_id=? AND delivery_state='SENDING' AND lease_generation=? AND lease_until<=?")
                .bind(attempt.message_id().as_bytes().as_slice()).bind(attempt.generation()).bind(now)
                .execute(&mut *tx).await.map_err(|_| Error::Unknown)?;
            if result.rows_affected() != 1 { return Err(Error::Unknown); }
            self.authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
            tx.commit().await.map_err(|_| Error::Unknown)?;
            self.reconcile_session_notice_delivery(authorities, attempt, timeout).await
        }).await.unwrap_or(Err(Error::Unknown))
    }
}

impl UnifiedLoginService {
    /// Inspect the current outbox generation from exact original proof. This
    /// observation never authorizes a broker call or exposes lease secrets.
    pub async fn inspect_session_notice_delivery(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        attempt: &SessionNoticeDeliveryAttempt,
        timeout: Duration,
    ) -> Result<SessionNoticeDeliveryObservation, SessionNoticeDeliveryError> {
        use SessionNoticeDeliveryError as Error;
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::Invalid);
        }
        tokio::time::timeout(timeout, async {
            let mut connection = self.pool.acquire().await.map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let row = self
                .locked_notice(&mut tx, authorities, attempt, false)
                .await?;
            let now = database_time(&mut tx).await.map_err(|_| Error::Unknown)?;
            let no_lease = row.owner.is_none() && row.token.is_none() && row.lease_until.is_none();
            let live_identity = |value: &Option<Vec<u8>>| {
                value
                    .as_ref()
                    .is_some_and(|value| value.len() == 16 && value.iter().any(|byte| *byte != 0))
            };
            let (state, expired) = match row.state.as_str() {
                "PENDING" if no_lease && row.delivered_at.is_none() && row.generation == 0 => {
                    (SessionNoticeDeliveryState::Pending, false)
                }
                "PENDING" if no_lease && row.delivered_at.is_none() => {
                    (SessionNoticeDeliveryState::RetryScheduled, false)
                }
                "SENDING"
                    if live_identity(&row.owner)
                        && live_identity(&row.token)
                        && row.generation > 0
                        && row.lease_until.is_some_and(|until| until > row.created_at)
                        && row.delivered_at.is_none() =>
                {
                    (
                        SessionNoticeDeliveryState::Sending,
                        row.lease_until.is_some_and(|until| until <= now),
                    )
                }
                "IN_DOUBT" if no_lease && row.delivered_at.is_none() => {
                    (SessionNoticeDeliveryState::InDoubt, false)
                }
                "QUARANTINED" if no_lease && row.delivered_at.is_none() => {
                    (SessionNoticeDeliveryState::Quarantined, false)
                }
                "DELIVERED"
                    if no_lease
                        && row
                            .delivered_at
                            .is_some_and(|at| at >= row.created_at && at <= now) =>
                {
                    (SessionNoticeDeliveryState::BrokerConfirmed, false)
                }
                _ => return Err(Error::Unknown),
            };
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(|_| Error::Unknown)?;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            Ok(SessionNoticeDeliveryObservation {
                state,
                generation: row.generation,
                expired,
            })
        })
        .await
        .unwrap_or(Err(Error::Unknown))
    }
}
