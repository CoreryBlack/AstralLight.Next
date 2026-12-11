//! Stage publication of one independently reconciled refresh source commit.
//!
//! The caller owns the transaction and must roll it back on any error or
//! cancellation. This is not broker delivery, node application, or success.

use std::time::Duration;

use astral_db::{
    unified_session_barrier::{lock_combined_recovery_fences, ActiveSessionBarrierPhase},
    unified_session_operation::{verify_session_writer_in_tx, SessionOperationWriter},
};
use astral_mq::unified_session_barrier::{SessionBarrierNoticePhase, UnifiedSessionBarrierNotice};
use astral_types::unified_authorization::{AuthorizationId, FenceMembership, SessionFenceKind};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use super::{
    database_time,
    invalidation_proof::{verify_invalidation_proof, ProofTime},
    session_fence_prepare::refresh_fence_request_digest_from_claims,
    session_fence_reconcile::{
        RefreshFencePrepareReceipt, RefreshFenceReconcileAuthorities, RefreshFenceReconcileRequest,
    },
    session_fence_source_reconcile::{
        invalidation_record, verify_original_rotation, verify_prepare_outbox,
        CommittedFencedRefreshSource,
    },
    UnifiedLoginService,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RefreshFencePublicationError {
    #[error("refresh publication does not match its committed source")]
    Conflict,
    #[error("refresh publication state or writer is unavailable")]
    Unknown,
}

/// Proof of the original operation and its separately observed source commit.
/// The credential is used only to match historical facts, never to issue tokens.
pub struct RefreshFencePublicationRequest<'a> {
    pub prepare: &'a RefreshFencePrepareReceipt,
    pub committed: &'a CommittedFencedRefreshSource,
    pub refresh_token: &'a str,
}

/// Staged writes only. No durable or node acknowledgement is implied.
pub struct UncommittedRefreshFencePublication {
    operation: AuthorizationId,
    message: AuthorizationId,
    plan_digest: [u8; 32],
    wire_digest: [u8; 32],
}

/// An independently reread source and exact durable PUBLISHED notice. Broker
/// delivery, node APPLIED and permission to respond are separate facts.
pub struct RefreshFencePublicationReceipt {
    operation: AuthorizationId,
    message: AuthorizationId,
    plan_digest: [u8; 32],
    wire_digest: [u8; 32],
    recorded_at: i64,
}

impl RefreshFencePublicationReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.message
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn wire_digest(&self) -> &[u8; 32] {
        &self.wire_digest
    }
    pub fn recorded_at(&self) -> i64 {
        self.recorded_at
    }
}

pub(super) struct PublishedNoticeObservation {
    pub(super) message: AuthorizationId,
    pub(super) wire_digest: [u8; 32],
    pub(super) recorded_at: i64,
}

/// Compare the canonical publication to its durable outbox row while the
/// owning barrier remains locked. This does not prove broker or node delivery.
pub(super) async fn verify_published_notice(
    tx: &mut Transaction<'_, MySql>,
    membership: &FenceMembership,
    prepare: &RefreshFencePrepareReceipt,
    source_recorded_at: i64,
    barrier_updated: i64,
    observed_at: i64,
) -> Result<PublishedNoticeObservation, RefreshFencePublicationError> {
    use RefreshFencePublicationError as Error;
    let plan = prepare.signed_plan();
    let operation = plan.material.operation_id();
    let context = prepare.notice().context().map_err(|_| Error::Conflict)?;
    if barrier_updated <= 0 || observed_at < barrier_updated {
        return Err(Error::Unknown);
    }
    let row = sqlx::query("SELECT message_id,LEFT(wire_bytes,8193) AS wire_bytes,wire_sha256,CAST(delivery_state AS CHAR) AS delivery_state,created_at,delivered_at FROM unified_auth_sf_outbox WHERE operation_id=? AND transition_generation=3 AND notice_kind='PUBLISHED'")
        .bind(operation.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
        .ok_or(Error::Unknown)?;
    let message: Vec<u8> = row.try_get("message_id").map_err(|_| Error::Unknown)?;
    let wire: Vec<u8> = row.try_get("wire_bytes").map_err(|_| Error::Unknown)?;
    let digest: Vec<u8> = row.try_get("wire_sha256").map_err(|_| Error::Unknown)?;
    let state: String = row.try_get("delivery_state").map_err(|_| Error::Unknown)?;
    let created: i64 = row.try_get("created_at").map_err(|_| Error::Unknown)?;
    let delivered: Option<i64> = row.try_get("delivered_at").map_err(|_| Error::Unknown)?;
    if source_recorded_at <= 0 || created < source_recorded_at || created > barrier_updated {
        return Err(Error::Unknown);
    }
    let expected = UnifiedSessionBarrierNotice::new(
        &plan.material,
        membership,
        prepare.notice().payload().cluster_revision,
        SessionBarrierNoticePhase::Published,
        3,
        &context,
        created,
    )
    .map_err(|_| Error::Unknown)?;
    let expected_wire = expected.encode().map_err(|_| Error::Unknown)?;
    let expected_digest: [u8; 32] = Sha256::digest(&expected_wire).into();
    let valid_delivery = match (state.as_str(), delivered) {
        ("PENDING" | "SENDING" | "IN_DOUBT" | "QUARANTINED", None) => true,
        ("DELIVERED", Some(at)) => at >= created && at <= observed_at,
        _ => false,
    };
    if message.as_slice() != expected.message_id().as_bytes()
        || wire != expected_wire
        || digest.as_slice() != expected_digest
        || !valid_delivery
    {
        return Err(Error::Unknown);
    }
    Ok(PublishedNoticeObservation {
        message: expected.message_id(),
        wire_digest: expected_digest,
        recorded_at: created,
    })
}

impl UncommittedRefreshFencePublication {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.message
    }
    pub fn plan_digest(&self) -> &[u8; 32] {
        &self.plan_digest
    }
    pub fn wire_digest(&self) -> &[u8; 32] {
        &self.wire_digest
    }
}

impl UnifiedLoginService {
    /// Recover the original source and PUBLISHED notice from a new connection.
    /// Unknown or missing facts never cause a retry of either transaction.
    pub async fn reconcile_refresh_fence_publication(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFenceReconcileRequest<'_>,
        timeout: Duration,
    ) -> Result<RefreshFencePublicationReceipt, RefreshFencePublicationError> {
        use RefreshFencePublicationError as Error;
        let source = self
            .reconcile_fenced_refresh_source_by_operation(authorities, request, timeout)
            .await
            .map_err(|_| Error::Unknown)?;
        let notice = source.publication.as_ref().ok_or(Error::Unknown)?;
        Ok(RefreshFencePublicationReceipt {
            operation: source.operation_id(),
            message: notice.message,
            plan_digest: *source.plan_digest(),
            wire_digest: notice.wire_digest,
            recorded_at: notice.recorded_at,
        })
    }

    /// Stage PUBLISHED and its exact outbox message in the same source writer
    /// transaction. Source rows are reread without taking locks in reverse
    /// order; the complete barrier and membership remain locked throughout.
    pub async fn stage_refresh_fence_publication(
        &self,
        tx: &mut Transaction<'_, MySql>,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFencePublicationRequest<'_>,
        timeout: Duration,
    ) -> Result<UncommittedRefreshFencePublication, RefreshFencePublicationError> {
        use RefreshFencePublicationError as Error;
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
        let plan = request.prepare.signed_plan();
        let admission = request.prepare.signed_admission();
        let operation = plan.material.operation_id();
        let digest = plan.material.digest().map_err(|_| Error::Conflict)?;
        if plan.material.kind() != SessionFenceKind::Refresh
            || request.committed.operation_id() != operation
            || request.committed.plan_digest() != &digest
            || request.committed.source_version() != plan.material.session_version().get()
            || request.committed.source_epoch() != plan.material.session_epoch().get()
        {
            return Err(Error::Conflict);
        }
        let admitted_at =
            u64::try_from(admission.material.issued_at).map_err(|_| Error::Conflict)?;
        let historical = self
            .refresh_verifier
            .verify_historical(request.refresh_token, admitted_at)
            .map_err(|_| Error::Conflict)?;
        let context = request
            .prepare
            .notice()
            .context()
            .map_err(|_| Error::Conflict)?;
        let request_digest = refresh_fence_request_digest_from_claims(
            self.authority.fingerprint(),
            operation,
            historical.claims(),
            historical.token_digest(),
            &context,
        );
        if admission.material.request_digest != request_digest {
            return Err(Error::Conflict);
        }
        tokio::time::timeout(timeout, async {
            let mut combined = lock_combined_recovery_fences(
                tx, &self.authority, authorities.membership, authorities.governance_fence,
                authorities.governance_admission, authorities.session_fence, timeout,
            ).await.map_err(|_| Error::Unknown)?;
            let item = combined.sessions().plans().iter()
                .find(|item| item.signed_plan().material.operation_id() == operation).ok_or(Error::Unknown)?;
            if item.phase() != ActiveSessionBarrierPhase::Committed || item.transition_generation().get() != 2
                || item.signed_plan() != plan || item.signed_admission() != admission
                || item.request_digest() != &request_digest
                || item.cluster_revision().get() != request.committed.prepare_cluster_revision()
            { return Err(Error::Conflict); }
            let cluster_revision = item.cluster_revision();
            let session_revision = combined.sessions().state().session_revision();
            let count = combined.sessions().state().active_barriers();
            if session_revision.get() >= u64::MAX - 1 || count == 0 { return Err(Error::Unknown); }
            let tx = combined.transaction();
            verify_session_writer_in_tx(tx, &self.authority, operation, plan.material.user_id(), SessionOperationWriter::Refresh)
                .await.map_err(|_| Error::Unknown)?;
            if UnifiedLoginService::switch_record_exists(tx, operation, false).await.map_err(|_| Error::Unknown)?
            { return Err(Error::Conflict); }
            let rotation = self.load_rotation(tx, operation, false).await.map_err(|_| Error::Unknown)?
                .ok_or(Error::Unknown)?;
            verify_original_rotation(&rotation, plan, &historical, admission.material.issued_at,
                admission.material.valid_until, request.prepare.created_at()).map_err(|_| Error::Conflict)?;
            if rotation.issued_at != request.committed.source_recorded_at() { return Err(Error::Conflict); }
            verify_prepare_outbox(tx, operation, digest, request.prepare).await.map_err(|_| Error::Unknown)?;
            let now = database_time(tx).await.map_err(|_| Error::Unknown)?;
            let invalidation = invalidation_record(&rotation).map_err(|_| Error::Unknown)?;
            verify_invalidation_proof(tx, &invalidation, &context, ProofTime::Exact(rotation.issued_at), now)
                .await.map_err(|_| Error::Unknown)?;
            let row = sqlx::query("SELECT updated_at FROM unified_auth_sf_barrier WHERE operation_id=? AND cluster_id=?")
                .bind(operation.as_bytes().as_slice()).bind(authorities.membership.cluster_id().as_bytes().as_slice())
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Unknown)?;
            let previous_updated: i64 = row.try_get("updated_at").map_err(|_| Error::Unknown)?;
            if previous_updated < rotation.issued_at || now < previous_updated || now <= 0 { return Err(Error::Unknown); }
            let notice = UnifiedSessionBarrierNotice::new(&plan.material, authorities.membership,
                cluster_revision.get(), SessionBarrierNoticePhase::Published, 3, &context, now)
                .map_err(|_| Error::Unknown)?;
            let wire = notice.encode().map_err(|_| Error::Unknown)?;
            let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
            let changed = sqlx::query("UPDATE unified_auth_sf_barrier SET barrier_state='PUBLISHED',transition_generation=3,updated_at=? WHERE operation_id=? AND cluster_id=? AND plan_digest=? AND request_digest=? AND barrier_state='COMMITTED' AND transition_generation=2")
                .bind(now).bind(operation.as_bytes().as_slice()).bind(authorities.membership.cluster_id().as_bytes().as_slice())
                .bind(digest.as_slice()).bind(request_digest.as_slice()).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 { return Err(Error::Unknown); }
            let changed = sqlx::query("UPDATE unified_auth_sf_cluster_state SET revision=revision+1 WHERE cluster_id=? AND revision=? AND barrier_count=?")
                .bind(authorities.membership.cluster_id().as_bytes().as_slice()).bind(session_revision.get()).bind(count)
                .execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
            if changed.rows_affected() != 1 { return Err(Error::Unknown); }
            sqlx::query("INSERT INTO unified_auth_sf_outbox (message_id,operation_id,transition_generation,notice_kind,wire_bytes,wire_sha256,delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,created_at,delivered_at) VALUES (?,?,3,'PUBLISHED',?,?,'PENDING',NULL,NULL,0,NULL,0,?,NULL)")
                .bind(notice.message_id().as_bytes().as_slice()).bind(operation.as_bytes().as_slice())
                .bind(&wire).bind(wire_digest.as_slice()).bind(now).execute(&mut **tx).await.map_err(|_| Error::Unknown)?;
            let final_time = database_time(tx).await.map_err(|_| Error::Unknown)?;
            if final_time < now { return Err(Error::Unknown); }
            self.authority.verify_in_tx(tx).await.map_err(|_| Error::Unknown)?;
            Ok(UncommittedRefreshFencePublication { operation, message: notice.message_id(), plan_digest: digest, wire_digest })
        }).await.unwrap_or(Err(Error::Unknown))
    }
}
