//! Candidate same-writer transaction ownership for one SDK business write.
//!
//! The host must pin honest local owner implementations, fence all source and
//! business writers, and arrange protected recovery of the original operation
//! identity. This module does not install an HTTP route or prove topology.

use std::time::{Duration, Instant};

use astral_db::{
    unified_sdk_business_operation::{
        UnifiedSdkBusinessOperation, UnifiedSdkBusinessOperationObservation,
        UnifiedSdkBusinessOperationStore, UnifiedSdkBusinessPostconditionReader,
        UnifiedSdkOriginalBusinessOperation, UnifiedSdkRecoveryTicketIntent,
        UnifiedSdkRecoveryTicketReceipt,
    },
    unified_session_candidate::lock_access_session_candidate,
};
use astral_sdk_contracts::UnifiedWriteContext;
use policy_engine::UnifiedPolicyDecision;
use sqlx::Connection;

use crate::service::unified_target_owner::{
    UnifiedSdkAdmittedWrite, UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalTargetOwner,
    UnifiedSdkMappedAdmission,
};

use super::{
    sdk_locked_policy::SdkCommitDeadline, UnifiedBootstrapSelfAuthority,
    UnifiedSdkLockedPolicyError, UnifiedSdkRecoveryTicket,
};

pub struct UnifiedSdkWriteAttemptInput<'a> {
    pub authority: &'a UnifiedBootstrapSelfAuthority,
    pub admission: &'a UnifiedSdkMappedAdmission,
    pub write: &'a UnifiedSdkAdmittedWrite,
    pub context: UnifiedWriteContext<'a>,
    pub body: &'a [u8],
    pub metadata: &'a [u8],
    pub target_owner: &'a dyn UnifiedSdkLocalTargetOwner,
    pub business_writer: &'a dyn UnifiedSdkLocalBusinessWriter,
    pub postcondition_reader: &'a dyn UnifiedSdkBusinessPostconditionReader,
    pub ledger: &'a UnifiedSdkBusinessOperationStore<'a>,
    pub timeout: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum UnifiedSdkWriteAttemptError {
    #[error("invalid SDK business transaction parameters")]
    Invalid,
    #[error("this SDK business attempt has already been dispatched")]
    AlreadyAttempted,
    #[error("the policy engine denied this SDK business write")]
    Denied(Box<UnifiedPolicyDecision>),
    #[error("SDK business transaction result is unknown")]
    Unknown,
}

/// One in-process attempt. Cancellation retains `commit_dispatched` and the
/// original operation whenever COMMIT was about to be sent. The host must
/// persist recovery identity separately before permitting process failure.
pub struct UnifiedSdkWriteAttempt<'a> {
    authority: &'a UnifiedBootstrapSelfAuthority,
    admission: &'a UnifiedSdkMappedAdmission,
    write: &'a UnifiedSdkAdmittedWrite,
    context: Option<UnifiedWriteContext<'a>>,
    body: &'a [u8],
    metadata: &'a [u8],
    target_owner: &'a dyn UnifiedSdkLocalTargetOwner,
    business_writer: &'a dyn UnifiedSdkLocalBusinessWriter,
    postcondition_reader: &'a dyn UnifiedSdkBusinessPostconditionReader,
    ledger: &'a UnifiedSdkBusinessOperationStore<'a>,
    timeout: Duration,
    original: UnifiedSdkOriginalBusinessOperation,
    ticket: UnifiedSdkRecoveryTicket,
    ticket_intent: UnifiedSdkRecoveryTicketIntent,
    ticket_receipt: Option<UnifiedSdkRecoveryTicketReceipt>,
    attempted: bool,
    pending_barrier: bool,
    commit_dispatched: bool,
    operation: Option<UnifiedSdkBusinessOperation>,
    response_deadline: Option<SdkCommitDeadline>,
}

impl<'a> UnifiedSdkWriteAttempt<'a> {
    pub fn new(
        input: UnifiedSdkWriteAttemptInput<'a>,
    ) -> Result<Self, UnifiedSdkWriteAttemptError> {
        if input.timeout.is_zero()
            || input.timeout > Duration::from_secs(30)
            || input.ledger.writer_fingerprint() != input.authority.database.fingerprint()
            || input.postcondition_reader.app_id() != input.context.app_id
        {
            return Err(UnifiedSdkWriteAttemptError::Invalid);
        }
        input
            .admission
            .verify_local_write(input.write, input.context, input.body, input.metadata)
            .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?;
        let signed = &input.write.bundle().write.intent;
        let operation_digest: [u8; 32] = hex::decode(
            signed
                .operation_digest()
                .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?,
        )
        .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?
        .try_into()
        .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?;
        let bound = input.write.request().bound();
        let original = UnifiedSdkOriginalBusinessOperation::new(
            signed.request.app_id.clone(),
            signed.request.operation_id.clone(),
            bound.identity(),
            operation_digest,
            *bound.digest(),
        )
        .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?;
        let client_request_digest: [u8; 32] = hex::decode(
            signed
                .request
                .digest()
                .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?,
        )
        .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?
        .try_into()
        .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?;
        let ticket = UnifiedSdkRecoveryTicket::issue(
            input.authority,
            input.admission,
            original.clone(),
            client_request_digest,
        )
        .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?;
        let ticket_intent = UnifiedSdkRecoveryTicketIntent::new(
            original.clone(),
            ticket
                .to_bytes()
                .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?,
        )
        .map_err(|_| UnifiedSdkWriteAttemptError::Invalid)?;
        Ok(Self {
            authority: input.authority,
            admission: input.admission,
            write: input.write,
            context: Some(input.context),
            body: input.body,
            metadata: input.metadata,
            target_owner: input.target_owner,
            business_writer: input.business_writer,
            postcondition_reader: input.postcondition_reader,
            ledger: input.ledger,
            timeout: input.timeout,
            original,
            ticket,
            ticket_intent,
            ticket_receipt: None,
            attempted: false,
            pending_barrier: false,
            commit_dispatched: false,
            operation: None,
            response_deadline: None,
        })
    }

    pub fn commit_dispatched(&self) -> bool {
        self.commit_dispatched
    }

    /// True only for an observed unresolved source barrier. A timeout,
    /// storage failure or ordinary policy denial never supplies this proof.
    pub fn held_for_pending_barrier(&self) -> bool {
        self.pending_barrier
    }

    /// Host-controlled recovery identity, available before the first dispatch.
    /// Persist it securely and authenticate its provenance on later recovery.
    pub fn original(&self) -> &UnifiedSdkOriginalBusinessOperation {
        &self.original
    }

    /// The signed bytes identify recovery; they are not authorization or
    /// evidence of a committed business operation.
    pub fn recovery_ticket(&self) -> &UnifiedSdkRecoveryTicket {
        &self.ticket
    }

    /// Write the exact ticket once and confirm it on the configured writer.
    /// On UNKNOWN, preserve this attempt and use read-only reconciliation.
    pub async fn prepare_recovery_ticket(&mut self) -> Result<(), UnifiedSdkWriteAttemptError> {
        use UnifiedSdkWriteAttemptError as Error;
        if self.attempted || self.ticket_receipt.is_some() {
            return Err(Error::AlreadyAttempted);
        }
        self.admission
            .verify_local_write(
                self.write,
                self.context.ok_or(Error::Invalid)?,
                self.body,
                self.metadata,
            )
            .map_err(|_| Error::Unknown)?;
        let receipt = self
            .ledger
            .persist_recovery_ticket(&mut self.ticket_intent)
            .await
            .map_err(|_| Error::Unknown)?;
        self.ticket_receipt = Some(receipt);
        Ok(())
    }

    /// Reconcile the original exact ticket without dispatching another insert.
    pub async fn reconcile_recovery_ticket(&mut self) -> Result<(), UnifiedSdkWriteAttemptError> {
        use UnifiedSdkWriteAttemptError as Error;
        if self.attempted {
            return Err(Error::AlreadyAttempted);
        }
        let receipt = self
            .ledger
            .reconcile_recovery_ticket(&self.ticket_intent)
            .await
            .map_err(|_| Error::Unknown)?;
        self.ticket_receipt = Some(receipt);
        Ok(())
    }

    /// Original correlation identity for protected recovery; not a receipt.
    pub fn operation(&self) -> Option<&UnifiedSdkBusinessOperation> {
        self.operation.as_ref()
    }

    /// Remaining candidate and Gateway time for this attempt's response.
    /// This is a local bound, not proof of the database's COMMIT time.
    pub(super) fn response_remaining(&self) -> Option<Duration> {
        let gateway = self
            .write
            .request()
            .gateway_deadline()?
            .checked_duration_since(Instant::now())?;
        Some(self.response_deadline.as_ref()?.remaining()?.min(gateway))
            .filter(|remaining| !remaining.is_zero())
    }

    pub(super) fn take_response_guard(
        &mut self,
    ) -> Option<policy_engine::UnifiedMutationCandidate> {
        Some(self.response_deadline.take()?.into_response_guard())
    }

    /// Execute at most once. Dropping or cancelling this future never permits
    /// the same attempt to be dispatched again. Before-COMMIT errors explicitly
    /// roll back; after dispatch all inconclusive outcomes remain UNKNOWN.
    pub async fn execute(
        &mut self,
    ) -> Result<UnifiedSdkBusinessOperationObservation, UnifiedSdkWriteAttemptError> {
        use UnifiedSdkWriteAttemptError as Error;
        if self.attempted {
            return Err(Error::AlreadyAttempted);
        }
        if self.ticket_receipt.is_none() {
            return Err(Error::Unknown);
        }
        self.attempted = true;
        let context = self.context.take().ok_or(Error::Invalid)?;
        let timeout = self.timeout;
        let started = Instant::now();
        let result = tokio::time::timeout(timeout, self.execute_inner(context))
            .await
            .unwrap_or(Err(Error::Unknown));
        let result = if self
            .write
            .request()
            .gateway_deadline()
            .is_none_or(|deadline| Instant::now() >= deadline)
        {
            Err(Error::Unknown)
        } else {
            result
        };
        metrics::histogram!("astral_unified_sdk_business_transaction_seconds")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_business_transaction_total", "outcome" => match &result {
            Ok(_) => "observed", Err(Error::Denied(_)) => "denied", Err(Error::Invalid) => "invalid",
            Err(Error::AlreadyAttempted) => "duplicate", Err(Error::Unknown) => "unknown",
        }).increment(1);
        result
    }

    async fn execute_inner(
        &mut self,
        context: UnifiedWriteContext<'a>,
    ) -> Result<UnifiedSdkBusinessOperationObservation, UnifiedSdkWriteAttemptError> {
        use UnifiedSdkWriteAttemptError as Error;
        let authority = self.authority;
        let admission = self.admission;
        let write = self.write;
        let local = admission
            .verify_local_write(write, context, self.body, self.metadata)
            .map_err(|_| Error::Unknown)?;
        let bound = write.request().bound();
        let mut connection = authority.pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        let prepared = async {
            // The broker may not yet have delivered PREPARE to this receiver.
            // Never infer order from wall time. Hold before policy or staging.
            if let Some(pin) = &authority.governance_fence_verifier {
                let order = pin.lock_sdk_write_order(&mut tx).await;
                if !matches!(order, Ok(true)) {
                    self.pending_barrier = matches!(order, Ok(false));
                    let reason = if order.is_err() {
                        "unavailable"
                    } else {
                        "unresolved"
                    };
                    metrics::counter!("astral_sdk_write_order_hold_total", "reason" => reason)
                        .increment(1);
                    tracing::warn!(reason, "SDK write held before policy evaluation");
                    return Err(Error::Unknown);
                }
            } else if authority.distributed_governance_required {
                return Err(Error::Unknown);
            }
            self.ledger
                .lock_recovery_ticket_in_transaction(
                    &mut tx,
                    &self.ticket_intent,
                    self.ticket_receipt.as_ref().ok_or(Error::Unknown)?,
                )
                .await
                .map_err(|_| Error::Unknown)?;
            let mut session = lock_access_session_candidate(
                &mut tx,
                &authority.database,
                bound.gateway(),
                bound.gateway().context().issued_at_ms / 1_000,
                self.timeout,
            )
            .await
            .map_err(|_| Error::Unknown)?;
            let mut actor = session
                .lock_actor_policy_scope(&authority.database, self.timeout)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut mappings = admission
                .lock_write_mapping_sources(write, &mut actor)
                .await
                .map_err(|_| Error::Unknown)?;
            let replay = admission
                .lock_write_replay(write, &mut mappings)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut target = admission
                .lock_local_target(
                    replay,
                    &local,
                    self.target_owner,
                    self.timeout.min(Duration::from_secs(5)),
                )
                .await
                .map_err(|_| Error::Unknown)?;
            let policy = authority
                .probe_locked_sdk_write(&mut target)
                .await
                .map_err(|error| match error {
                    UnifiedSdkLockedPolicyError::Denied(decision) => Error::Denied(decision),
                    _ => Error::Unknown,
                })?;
            let mut staged = policy
                .stage(self.business_writer, self.ledger)
                .await
                .map_err(|_| Error::Unknown)?;
            staged
                .recheck_before_commit()
                .await
                .map_err(|_| Error::Unknown)?;
            Ok::<_, Error>(staged.into_commit_parts())
        }
        .await;
        let (operation, deadline) = match prepared {
            Ok(value) => value,
            Err(error) => {
                tx.rollback().await.map_err(|_| Error::Unknown)?;
                return Err(error);
            }
        };
        self.operation = Some(operation.clone());
        if !deadline.is_current()
            || write
                .request()
                .gateway_deadline()
                .is_none_or(|gateway| Instant::now() >= gateway)
        {
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            return Err(Error::Unknown);
        }
        // Set both before sending COMMIT so cancellation cannot authorize a
        // retry with an unknown result. The identity is process-local here.
        self.commit_dispatched = true;
        let mut pending_commit = super::commit_uncertainty::PendingCommitIsolation::new(
            authority.local_request_fence.as_ref(),
        );
        pending_commit.arm();
        tx.commit().await.map_err(|_| Error::Unknown)?;
        drop(connection);
        if !deadline.is_current()
            || write
                .request()
                .gateway_deadline()
                .is_none_or(|gateway| Instant::now() >= gateway)
        {
            return Err(Error::Unknown);
        }
        let observed = self
            .ledger
            .observe_with_postcondition(&operation, self.postcondition_reader)
            .await
            .map_err(|_| Error::Unknown)?;
        if !deadline.is_current_at(observed.observed_at)
            || write
                .request()
                .gateway_deadline()
                .is_none_or(|gateway| Instant::now() >= gateway)
        {
            return Err(Error::Unknown);
        }
        pending_commit.resolved();
        self.response_deadline = Some(deadline);
        Ok(observed)
    }

    /// Only observe the original dispatched operation. This read does not
    /// prove that a delayed COMMIT met its former authorization deadline.
    /// An external endpoint must additionally authenticate the original actor.
    pub async fn reconcile(
        &self,
    ) -> Result<UnifiedSdkBusinessOperationObservation, UnifiedSdkWriteAttemptError> {
        use UnifiedSdkWriteAttemptError as Error;
        if !self.commit_dispatched {
            return Err(Error::Unknown);
        }
        let operation = self.operation.as_ref().ok_or(Error::Unknown)?;
        self.ledger
            .observe_with_postcondition(operation, self.postcondition_reader)
            .await
            .map_err(|_| Error::Unknown)
    }
}
