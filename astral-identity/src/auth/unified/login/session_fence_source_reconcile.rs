//! Independent proof that one fenced refresh source transaction committed.
//!
//! The receipt deliberately contains no access or refresh token. It proves
//! only the atomic source/audit/barrier transaction and says nothing about
//! publication, node APPLIED, current token usability, or an HTTP response.

use std::time::Duration;

use astral_db::{
    unified_rollback_source::RollbackSourceWriter,
    unified_rollback_witness::{
        RecoveredWitnessOperation, ReservedWitnessIntent, WitnessKeySetObservation,
        WitnessOperationObservation,
    },
    unified_session_barrier::{lock_combined_recovery_fences, ActiveSessionBarrierPhase},
    unified_session_operation::{verify_session_writer_in_tx, SessionOperationWriter},
};
use astral_mq::unified_session_barrier::{SessionBarrierNoticePhase, UnifiedSessionBarrierNotice};
use astral_mq::unified_session_fence::SessionFenceKind as InvalidationKind;
use astral_types::unified_authorization::{AuthorizationId, SessionFenceKind};
use sha2::{Digest, Sha256};
use sqlx::{Connection, Row};

use super::{
    database_time,
    invalidation_proof::{verify_invalidation_proof, ProofTime},
    refresh::Rotation,
    session_fence_prepare::refresh_fence_request_digest_from_claims,
    session_fence_publish::{verify_published_notice, PublishedNoticeObservation},
    session_fence_reconcile::{
        RefreshFencePrepareReceipt, RefreshFenceReconcileAuthorities, RefreshFenceReconcileRequest,
    },
    UnifiedLoginError, UnifiedLoginService,
};
use crate::auth::unified::rotation_store::SessionInvalidationRecord;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RefreshFencedSourceReconcileError {
    #[error("the original refresh source commit is not yet confirmed")]
    Pending,
    #[error("the committed refresh does not match its original authenticated request")]
    Conflict,
    #[error("the committed refresh outcome cannot be established")]
    Unknown,
}

/// Exact PREPARE receipt and original refresh credential. The credential is
/// consumed only for verification and is never copied into the result.
pub struct RefreshFencedSourceReconcileRequest<'a> {
    pub prepare: &'a RefreshFencePrepareReceipt,
    pub refresh_token: &'a str,
}

/// Privately constructed evidence that source rotation, invalidation audit,
/// source outbox, and the session barrier committed together.
pub struct CommittedFencedRefreshSource {
    operation: AuthorizationId,
    plan_digest: [u8; 32],
    source_version: u64,
    source_epoch: u64,
    source_recorded_at: i64,
    prepare_cluster_revision: u64,
    pub(super) publication: Option<PublishedNoticeObservation>,
}

/// Matching source and still-pending witness snapshot. This does not grant a
/// publication receipt, token delivery, or permission to release a node.
pub struct PendingWitnessRefreshObservation {
    operation: AuthorizationId,
    source_version: u64,
}

/// Matching finalized witness and source snapshot; not a service permit.
pub struct SettledWitnessRefreshObservation {
    operation: AuthorizationId,
    source_version: u64,
}

impl SettledWitnessRefreshObservation {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation
    }
    pub fn source_version(&self) -> u64 {
        self.source_version
    }
}

#[derive(Clone, Copy)]
enum RefreshWitnessCheck<'a> {
    Pending(&'a RollbackSourceWriter, &'a ReservedWitnessIntent),
    Settled(
        &'a RollbackSourceWriter,
        &'a RecoveredWitnessOperation,
        &'a WitnessKeySetObservation,
    ),
}

impl PendingWitnessRefreshObservation {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation
    }
    pub fn source_version(&self) -> u64 {
        self.source_version
    }
}

impl CommittedFencedRefreshSource {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation
    }

    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }

    pub fn source_version(&self) -> u64 {
        self.source_version
    }

    pub fn source_epoch(&self) -> u64 {
        self.source_epoch
    }

    pub fn source_recorded_at(&self) -> i64 {
        self.source_recorded_at
    }

    pub fn prepare_cluster_revision(&self) -> u64 {
        self.prepare_cluster_revision
    }
}

impl UnifiedLoginService {
    /// Recover the original PREPARE after source commit and then
    /// independently reconcile its source. The historical token is not a
    /// current access credential; an external caller must separately authorize
    /// any endpoint exposing this read-only operation.
    pub async fn reconcile_fenced_refresh_source_by_operation(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFenceReconcileRequest<'_>,
        timeout: Duration,
    ) -> Result<CommittedFencedRefreshSource, RefreshFencedSourceReconcileError> {
        use RefreshFencedSourceReconcileError as Error;
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(Error::Conflict);
        }
        tokio::time::timeout(timeout, async {
            let token = request.refresh_token;
            let prepare = self
                .recover_committed_refresh_prepare(authorities, request)
                .await
                .map_err(|error| match error {
                    UnifiedLoginError::InvalidInput
                    | UnifiedLoginError::InvalidCredentials
                    | UnifiedLoginError::Conflict => Error::Conflict,
                    _ => Error::Unknown,
                })?;
            self.reconcile_fenced_refresh_source(
                authorities,
                RefreshFencedSourceReconcileRequest {
                    prepare: &prepare,
                    refresh_token: token,
                },
                timeout,
            )
            .await
        })
        .await
        .unwrap_or(Err(Error::Unknown))
    }

    /// Independently reread the original operation and prove the fenced source
    /// transaction committed. A missing or still-fenced operation never
    /// triggers a source retry. This method does not recreate or release tokens.
    pub async fn reconcile_fenced_refresh_source(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFencedSourceReconcileRequest<'_>,
        timeout: Duration,
    ) -> Result<CommittedFencedRefreshSource, RefreshFencedSourceReconcileError> {
        self.reconcile_fenced_refresh_source_inner(authorities, request, timeout, None)
            .await
    }

    /// Check the signed pending intent and the exact refresh source/audit in
    /// one source transaction. Fences remain held; a separate witness
    /// completion and recovery proof are required before any node can serve.
    pub async fn reconcile_pending_witnessed_fenced_refresh_source(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFencedSourceReconcileRequest<'_>,
        source: &RollbackSourceWriter,
        reservation: &ReservedWitnessIntent,
        timeout: Duration,
    ) -> Result<PendingWitnessRefreshObservation, RefreshFencedSourceReconcileError> {
        use RefreshFencedSourceReconcileError as Error;
        if !self.matches_refresh_witness(request.prepare, source, reservation) {
            return Err(Error::Conflict);
        }
        let observed = self
            .reconcile_fenced_refresh_source_inner(
                authorities,
                request,
                timeout,
                Some(RefreshWitnessCheck::Pending(source, reservation)),
            )
            .await?;
        Ok(PendingWitnessRefreshObservation {
            operation: observed.operation,
            source_version: observed.source_version,
        })
    }

    /// Check the finalized, possibly historical witness operation together
    /// with its current keyset and the exact source transaction. This does
    /// not authorize publication or release a node fence.
    pub async fn reconcile_settled_witnessed_fenced_refresh_source(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFencedSourceReconcileRequest<'_>,
        source: &RollbackSourceWriter,
        recovered: &RecoveredWitnessOperation,
        keys: &WitnessKeySetObservation,
        timeout: Duration,
    ) -> Result<SettledWitnessRefreshObservation, RefreshFencedSourceReconcileError> {
        use RefreshFencedSourceReconcileError as Error;
        if !self.matches_settled_refresh_witness(request.prepare, source, recovered, keys) {
            return Err(Error::Conflict);
        }
        let observed = self
            .reconcile_fenced_refresh_source_inner(
                authorities,
                request,
                timeout,
                Some(RefreshWitnessCheck::Settled(source, recovered, keys)),
            )
            .await?;
        Ok(SettledWitnessRefreshObservation {
            operation: observed.operation,
            source_version: observed.source_version,
        })
    }

    fn matches_settled_refresh_witness(
        &self,
        prepare: &RefreshFencePrepareReceipt,
        source: &RollbackSourceWriter,
        recovered: &RecoveredWitnessOperation,
        keys: &WitnessKeySetObservation,
    ) -> bool {
        let transition = &recovered.signed().transition;
        self.rollback_witness_pin == Some((*recovered.witness_fingerprint(), *recovered.root_key()))
            && recovered.witness_fingerprint() == keys.witness_fingerprint()
            && recovered.root_key() == keys.root_key()
            && recovered.head() == keys.head()
            && recovered.head().pending_operation.is_none()
            && recovered.observation() != WitnessOperationObservation::Pending
            && source.matches_witness(&self.authority.fingerprint(), recovered.root_key())
            && transition.source_authority() == &self.authority.fingerprint()
            && keys.keys().source_authority() == &self.authority.fingerprint()
            && keys.keys().commitment() == &keys.head().checkpoint.keyset_commitment
            && transition.operation_id() == prepare.signed_plan().material.operation_id()
            && prepare.refresh_witness_mutation_digest().ok().as_ref()
                == Some(transition.mutation_digest())
            && transition.previous().keyset_commitment == transition.next().keyset_commitment
    }

    async fn reconcile_fenced_refresh_source_inner(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFencedSourceReconcileRequest<'_>,
        timeout: Duration,
        witness: Option<RefreshWitnessCheck<'_>>,
    ) -> Result<CommittedFencedRefreshSource, RefreshFencedSourceReconcileError> {
        use RefreshFencedSourceReconcileError as Error;

        if timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || authorities.membership.database_fingerprint() != &self.authority.fingerprint()
            || !authorities
                .governance_fence
                .matches_membership(authorities.membership)
            || !authorities
                .session_fence
                .matches_membership(authorities.membership)
        {
            return Err(Error::Conflict);
        }

        let prepare = request.prepare;
        let plan = prepare.signed_plan();
        let admission = prepare.signed_admission();
        let operation = plan.material.operation_id();
        let plan_digest = plan.material.digest().map_err(|_| Error::Conflict)?;
        let context = prepare.notice().context().map_err(|_| Error::Conflict)?;
        if plan.material.kind() != SessionFenceKind::Refresh
            || plan.material.database_fingerprint() != &self.authority.fingerprint()
            || prepare.created_at() <= 0
            || prepare.notice().payload().operation_id != operation
            || prepare.notice().payload().plan_digest != plan_digest
            || prepare.notice().payload().transition_generation != 1
            || prepare.notice().payload().phase != SessionBarrierNoticePhase::Prepare
            || prepare.notice().payload().cluster_id != authorities.membership.cluster_id()
            || prepare.notice().payload().database_fingerprint
                != *authorities.membership.database_fingerprint()
            || prepare.notice().payload().membership_generation
                != authorities.membership.generation().get()
            || prepare.notice().payload().membership_digest != *authorities.membership.digest()
            || Sha256::digest(prepare.notice().encode().map_err(|_| Error::Conflict)?).as_slice()
                != prepare.wire_digest()
        {
            return Err(Error::Conflict);
        }
        authorities
            .session_fence
            .verify_plan(plan)
            .map_err(|_| Error::Conflict)?;
        authorities
            .session_fence
            .verify_admission(plan, admission)
            .map_err(|_| Error::Conflict)?;

        let admitted_at =
            u64::try_from(admission.material.issued_at).map_err(|_| Error::Conflict)?;
        let verified_refresh = self
            .refresh_verifier
            .verify_historical(request.refresh_token, admitted_at)
            .map_err(|_| Error::Conflict)?;
        let request_digest = refresh_fence_request_digest_from_claims(
            self.authority.fingerprint(),
            operation,
            verified_refresh.claims(),
            verified_refresh.token_digest(),
            &context,
        );
        if admission.material.request_digest != request_digest
            || verified_refresh.claims().user_id != plan.material.user_id()
            || verified_refresh.claims().session_id != plan.material.session_id()
            || verified_refresh.claims().family_id != plan.material.family_id()
            || verified_refresh.claims().session_version != plan.material.previous_session_version()
            || verified_refresh.claims().session_epoch != plan.material.previous_session_epoch()
        {
            return Err(Error::Conflict);
        }

        tokio::time::timeout(timeout, async {
            let mut connection = self
                .pool
                .acquire()
                .await
                .map_err(|_| Error::Unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *connection)
                .await
                .map_err(|_| Error::Unknown)?;
            let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
            let observed = async {
                self.authority
                    .verify_in_tx(&mut tx)
                    .await
                    .map_err(|_| Error::Unknown)?;

                // The complete signed inventory pins the current membership
                // and retains the barrier row while the source proof is read.
                let mut combined = lock_combined_recovery_fences(
                    &mut tx,
                    &self.authority,
                    authorities.membership,
                    authorities.governance_fence,
                    authorities.governance_admission,
                    authorities.session_fence,
                    timeout,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                let barrier = combined
                    .sessions()
                    .plans()
                    .iter()
                    .find(|item| item.signed_plan().material.operation_id() == operation)
                    .ok_or(Error::Unknown)?;
                if barrier.signed_plan() != plan
                    || barrier.signed_admission() != admission
                    || barrier.request_digest() != &request_digest
                    || prepare.notice().payload().cluster_revision
                        != barrier.cluster_revision().get()
                {
                    return Err(Error::Conflict);
                }
                if matches!(
                    barrier.phase(),
                    ActiveSessionBarrierPhase::Preparing | ActiveSessionBarrierPhase::Fenced
                ) {
                    return Err(Error::Pending);
                }
                let published = match (barrier.phase(), barrier.transition_generation().get()) {
                    (ActiveSessionBarrierPhase::Committed, 2) => false,
                    (ActiveSessionBarrierPhase::Published, 3) => true,
                    _ => return Err(Error::Unknown),
                };
                let prepare_cluster_revision = barrier.cluster_revision().get();
                let tx = combined.transaction();

                verify_session_writer_in_tx(
                    tx,
                    &self.authority,
                    operation,
                    plan.material.user_id(),
                    SessionOperationWriter::Refresh,
                )
                .await
                .map_err(|_| Error::Unknown)?;
                if UnifiedLoginService::switch_record_exists(tx, operation, false)
                    .await
                    .map_err(|_| Error::Unknown)?
                {
                    return Err(Error::Conflict);
                }
                let rotation = self
                    .load_rotation(tx, operation, false)
                    .await
                    .map_err(|_| Error::Unknown)?
                    .ok_or(Error::Unknown)?;
                verify_original_rotation(
                    &rotation,
                    plan,
                    &verified_refresh,
                    admission.material.issued_at,
                    admission.material.valid_until,
                    prepare.created_at(),
                )?;

                verify_prepare_outbox(
                    tx,
                    operation,
                    plan_digest,
                    prepare,
                )
                .await?;

                let observed_at = database_time(tx).await.map_err(|_| Error::Unknown)?;
                let invalidation = invalidation_record(&rotation)?;
                verify_invalidation_proof(
                    tx,
                    &invalidation,
                    &context,
                    ProofTime::Exact(rotation.issued_at),
                    observed_at,
                )
                .await
                .map_err(|_| Error::Unknown)?;

                let barrier_row = sqlx::query("SELECT plan_digest,request_digest,CAST(barrier_state AS CHAR) AS barrier_state,transition_generation,updated_at FROM unified_auth_sf_barrier WHERE operation_id=? AND cluster_id=?")
                    .bind(operation.as_bytes().as_slice())
                    .bind(authorities.membership.cluster_id().as_bytes().as_slice())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(|_| Error::Unknown)?
                    .ok_or(Error::Unknown)?;
                let stored_plan: Vec<u8> = barrier_row
                    .try_get("plan_digest")
                    .map_err(|_| Error::Unknown)?;
                let stored_request: Vec<u8> = barrier_row
                    .try_get("request_digest")
                    .map_err(|_| Error::Unknown)?;
                let state: String = barrier_row
                    .try_get("barrier_state")
                    .map_err(|_| Error::Unknown)?;
                let transition: u64 = barrier_row
                    .try_get("transition_generation")
                    .map_err(|_| Error::Unknown)?;
                let barrier_updated: i64 = barrier_row
                    .try_get("updated_at")
                    .map_err(|_| Error::Unknown)?;
                if stored_plan.as_slice() != plan_digest
                    || stored_request.as_slice() != request_digest
                    || (state.as_str(), transition) != if published { ("PUBLISHED", 3) } else { ("COMMITTED", 2) }
                    || barrier_updated < rotation.issued_at
                    || observed_at < barrier_updated
                {
                    return Err(Error::Unknown);
                }
                let publication = if published {
                    Some(verify_published_notice(tx, authorities.membership, prepare, rotation.issued_at, barrier_updated, observed_at)
                        .await.map_err(|_| Error::Unknown)?)
                } else { None };
                let final_time = database_time(tx).await.map_err(|_| Error::Unknown)?;
                if final_time < observed_at || final_time < barrier_updated {
                    return Err(Error::Unknown);
                }
                self.authority
                    .verify_in_tx(tx)
                    .await
                    .map_err(|_| Error::Unknown)?;

                if let Some(witness) = witness {
                    let (source, checkpoint, operation) = match witness {
                        RefreshWitnessCheck::Pending(source, reservation) => {
                            if !self.matches_refresh_witness(prepare, source, reservation) { return Err(Error::Unknown); }
                            (source, *reservation.signed().transition.next(), Some(operation))
                        }
                        RefreshWitnessCheck::Settled(source, recovered, keys) => {
                            if !self.matches_settled_refresh_witness(prepare, source, recovered, keys) { return Err(Error::Unknown); }
                            (source, keys.head().checkpoint, keys.head().committed_operation)
                        }
                    };
                    let marker = source.observe_in_transaction(tx).await.map_err(|_| Error::Unknown)?;
                    if marker.checkpoint != checkpoint || marker.operation_id != operation
                        || matches!(witness, RefreshWitnessCheck::Pending(_, reservation) if !reservation.is_live())
                    { return Err(Error::Unknown); }
                }

                Ok(CommittedFencedRefreshSource {
                    operation,
                    plan_digest,
                    source_version: rotation.version.get(),
                    source_epoch: rotation.epoch.get(),
                    source_recorded_at: rotation.issued_at,
                    prepare_cluster_revision,
                    publication,
                })
            }
            .await;
            tx.rollback().await.map_err(|_| Error::Unknown)?;
            observed
        })
        .await
        .unwrap_or(Err(Error::Unknown))
    }
}

pub(super) fn verify_original_rotation(
    rotation: &Rotation,
    plan: &astral_types::unified_authorization::SignedSessionFencePlan,
    previous: &astral_common::unified_gateway::HistoricalUnifiedRefresh,
    admission_issued_at: i64,
    admission_valid_until: i64,
    prepare_created_at: i64,
) -> Result<(), RefreshFencedSourceReconcileError> {
    use RefreshFencedSourceReconcileError as Error;
    let claims = previous.claims();
    let rotation_time = u64::try_from(rotation.issued_at).map_err(|_| Error::Unknown)?;
    if rotation.operation != plan.material.operation_id()
        || rotation.identity.user_id != plan.material.user_id()
        || rotation.identity.identity_card_id != plan.material.identity_card_id()
        || rotation.identity.user_card_id != plan.material.previous_user_card_id()
        || rotation.identity.tenant_id != plan.material.previous_tenant_id()
        || plan.material.previous_user_card_id() != plan.material.target_user_card_id()
        || plan.material.previous_tenant_id() != plan.material.target_tenant_id()
        || rotation.session != plan.material.session_id()
        || rotation.family != plan.material.family_id()
        || rotation.previous_refresh != claims.token_id
        || rotation.version != plan.material.session_version()
        || rotation.epoch != plan.material.session_epoch()
        || claims.user_id != rotation.identity.user_id
        || claims.session_id != rotation.session
        || claims.family_id != rotation.family
        || claims.session_version != plan.material.previous_session_version()
        || claims.session_epoch != plan.material.previous_session_epoch()
        || rotation.issued_at < admission_issued_at
        || rotation.issued_at < prepare_created_at
        || rotation.issued_at >= admission_valid_until
        || rotation.issued_at <= 0
        || rotation_time < claims.nbf
        || rotation_time >= claims.exp
        || rotation.access_expires <= rotation.issued_at
        || rotation.refresh_expires <= rotation.issued_at
        || rotation.previous_digest != *previous.token_digest()
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

pub(super) async fn verify_prepare_outbox(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    operation: AuthorizationId,
    plan_digest: [u8; 32],
    prepare: &RefreshFencePrepareReceipt,
) -> Result<(), RefreshFencedSourceReconcileError> {
    use RefreshFencedSourceReconcileError as Error;
    let row = sqlx::query("SELECT message_id,transition_generation,CAST(notice_kind AS CHAR) AS notice_kind,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256 FROM unified_auth_sf_outbox WHERE operation_id=? AND transition_generation=1 AND notice_kind='PREPARE'")
        .bind(operation.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Unknown)?;
    let message = row
        .try_get::<Vec<u8>, _>("message_id")
        .map_err(|_| Error::Unknown)?;
    let transition: u64 = row
        .try_get("transition_generation")
        .map_err(|_| Error::Unknown)?;
    let kind: String = row.try_get("notice_kind").map_err(|_| Error::Unknown)?;
    let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    let expected_wire = prepare.notice().encode().map_err(|_| Error::Conflict)?;
    let expected_message = prepare.notice().message_id();
    let actual_digest: [u8; 32] = Sha256::digest(&wire).into();
    let notice = UnifiedSessionBarrierNotice::decode(&wire).map_err(|_| Error::Unknown)?;
    if message.as_slice() != expected_message.as_bytes()
        || transition != 1
        || kind != "PREPARE"
        || wire != expected_wire
        || digest.as_slice() != actual_digest
        || actual_digest != *prepare.wire_digest()
        || notice.payload().plan_digest != plan_digest
        || notice.payload().operation_id != operation
    {
        return Err(Error::Unknown);
    }
    Ok(())
}

pub(super) fn invalidation_record(
    rotation: &Rotation,
) -> Result<SessionInvalidationRecord, RefreshFencedSourceReconcileError> {
    use RefreshFencedSourceReconcileError as Error;
    Ok(SessionInvalidationRecord {
        kind: InvalidationKind::SessionRefresh,
        operation_id: rotation.operation,
        user_id: rotation.identity.user_id,
        identity_card_id: rotation.identity.identity_card_id,
        session_id: rotation.session,
        family_id: rotation.family,
        user_card_id: rotation.identity.user_card_id,
        tenant_id: rotation.identity.tenant_id,
        previous_refresh_token_id: rotation.previous_refresh,
        new_access_token_id: Some(rotation.access_token),
        new_refresh_token_id: Some(rotation.refresh_token),
        previous_session_version: rotation
            .version
            .get()
            .checked_sub(1)
            .ok_or(Error::Unknown)?,
        session_version: rotation.version.get(),
        previous_session_epoch: rotation.epoch.get().checked_sub(1).ok_or(Error::Unknown)?,
        session_epoch: rotation.epoch.get(),
    })
}
