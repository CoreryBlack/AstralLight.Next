//! Independent recovery of a persisted refresh-fence PREPARE.
//!
//! This is read-only with respect to business state. The live PREPARE path
//! requires current source and credentials. A separate private path recovers
//! only a COMMITTED or PUBLISHED operation as input to source reconciliation.
use astral_db::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier,
    unified_governance_fence::{GovernanceFenceVerifier, SessionFenceVerifier},
    unified_session_barrier::{lock_combined_recovery_fences, ActiveSessionBarrierPhase},
    unified_session_candidate::lock_refresh_session_candidate,
};
use astral_mq::unified_session_barrier::{SessionBarrierNoticePhase, UnifiedSessionBarrierNotice};
use astral_types::unified_authorization::{
    AuthorizationId, FenceMembership, FenceScope, SessionFenceKind, SignedSessionFenceAdmission,
    SignedSessionFencePlan,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, Row};

use super::{
    database_time, decode_id,
    refresh::next,
    session_fence_prepare::{
        refresh_fence_request_digest, refresh_fence_request_digest_from_claims,
    },
    unknown, UnifiedLoginError, UnifiedLoginService,
};

#[derive(Clone, Copy)]
pub struct RefreshFenceReconcileAuthorities<'a> {
    pub membership: &'a FenceMembership,
    pub governance_fence: &'a GovernanceFenceVerifier,
    pub governance_admission: &'a UnifiedGovernanceAdmissionVerifier,
    pub session_fence: &'a SessionFenceVerifier,
}

/// The original authenticated refresh credential is sensitive; never log it.
pub struct RefreshFenceReconcileRequest<'a> {
    pub operation_id: AuthorizationId,
    pub refresh_token: &'a str,
}

/// A separately reread durable PREPARE and its original canonical notice.
/// This does not prove node drain, source mutation, or authorization to commit.
pub struct RefreshFencePrepareReceipt {
    signed_plan: SignedSessionFencePlan,
    signed_admission: SignedSessionFenceAdmission,
    notice: UnifiedSessionBarrierNotice,
    wire_digest: [u8; 32],
    created_at: i64,
}

impl RefreshFencePrepareReceipt {
    pub fn signed_plan(&self) -> &SignedSessionFencePlan {
        &self.signed_plan
    }
    pub fn signed_admission(&self) -> &SignedSessionFenceAdmission {
        &self.signed_admission
    }
    pub fn notice(&self) -> &UnifiedSessionBarrierNotice {
        &self.notice
    }
    pub fn wire_digest(&self) -> &[u8; 32] {
        &self.wire_digest
    }
    /// Canonical witness intent for this exact authenticated refresh plan.
    /// This commits to the planned source transition, not a committed result.
    pub fn refresh_witness_mutation_digest(&self) -> Result<[u8; 32], UnifiedLoginError> {
        if self.signed_plan.material.kind() != SessionFenceKind::Refresh {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let admission = self
            .signed_admission
            .material
            .signature_message(&self.signed_plan.material)
            .map_err(|_| UnifiedLoginError::InvalidInput)?;
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-session-refresh/witness-mutation/1\0");
        hash.update(
            self.signed_plan
                .material
                .digest()
                .map_err(|_| UnifiedLoginError::InvalidInput)?,
        );
        hash.update(self.signed_plan.signature);
        hash.update(admission);
        hash.update(self.signed_admission.signature);
        hash.update(self.wire_digest);
        Ok(hash.finalize().into())
    }
    pub fn created_at(&self) -> i64 {
        self.created_at
    }
    pub(super) fn new(
        signed_plan: SignedSessionFencePlan,
        signed_admission: SignedSessionFenceAdmission,
        notice: UnifiedSessionBarrierNotice,
        wire_digest: [u8; 32],
        created_at: i64,
    ) -> Self {
        Self {
            signed_plan,
            signed_admission,
            notice,
            wire_digest,
            created_at,
        }
    }
}

impl UnifiedLoginService {
    /// Rebuild the original PREPARE only after source commit.
    /// This is private to source reconciliation: the returned value must not
    /// be exposed as authority to start or repeat a source mutation.
    /// Reread a PREPARE written for any lifecycle kind. This verifies only
    /// the canonical durable barrier/outbox and exact authenticated request;
    /// source mutation, node drain and publication remain separate proofs.
    pub async fn reconcile_lifecycle_fence_prepare(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFenceReconcileRequest<'_>,
        expected_context: &astral_mq::unified_session_fence::SessionFenceContext,
    ) -> Result<RefreshFencePrepareReceipt, UnifiedLoginError> {
        if request.operation_id.as_bytes() == &[0; 16]
            || authorities.membership.database_fingerprint() != &self.authority.fingerprint()
            || !authorities
                .governance_fence
                .matches_membership(authorities.membership)
            || !authorities
                .session_fence
                .matches_membership(authorities.membership)
        {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let refresh = self
            .refresh_verifier
            .verify(request.refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        let request_digest = refresh_fence_request_digest(
            self.authority.fingerprint(),
            request.operation_id,
            &refresh,
            expected_context,
        );
        tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *connection)
                .await
                .map_err(unknown)?;
            let mut tx = connection.begin().await.map_err(unknown)?;
            let observed = async {
                let mut combined = lock_combined_recovery_fences(
                    &mut tx,
                    &self.authority,
                    authorities.membership,
                    authorities.governance_fence,
                    authorities.governance_admission,
                    authorities.session_fence,
                    self.timeout,
                )
                .await
                .map_err(|_| UnifiedLoginError::Unknown)?;
                let item = combined
                    .sessions()
                    .plans()
                    .iter()
                    .find(|item| {
                        item.signed_plan().material.operation_id() == request.operation_id
                    })
                    .ok_or(UnifiedLoginError::Unknown)?;
                if !matches!(
                    item.phase(),
                    ActiveSessionBarrierPhase::Preparing
                        | ActiveSessionBarrierPhase::Fenced
                        | ActiveSessionBarrierPhase::Committed
                        | ActiveSessionBarrierPhase::Published
                ) {
                    return Err(UnifiedLoginError::Unknown);
                }
                let plan = item.signed_plan().clone();
                let admission = item.signed_admission().clone();
                let revision = item.cluster_revision();
                if item.request_digest() != &request_digest
                    || admission.material.request_digest != request_digest
                    || self.revoked.contains(plan.material.session_id())
                {
                    return Err(UnifiedLoginError::Conflict);
                }
                let tx = combined.transaction();
                let row = sqlx::query("SELECT o.message_id,LEFT(o.wire_bytes,8193) AS wire_bytes,o.wire_sha256,o.created_at,b.created_at AS barrier_created FROM unified_auth_sf_outbox o JOIN unified_auth_sf_barrier b ON b.operation_id=o.operation_id WHERE o.operation_id=? AND o.transition_generation=1 AND o.notice_kind='PREPARE' FOR UPDATE")
                    .bind(request.operation_id.as_bytes().as_slice())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(unknown)?
                    .ok_or(UnifiedLoginError::Unknown)?;
                let message = decode_id(row.try_get("message_id").map_err(unknown)?)?;
                let wire: Vec<u8> = row.try_get("wire_bytes").map_err(unknown)?;
                let stored_digest: Vec<u8> = row.try_get("wire_sha256").map_err(unknown)?;
                let created_at: i64 = row.try_get("created_at").map_err(unknown)?;
                let barrier_created: i64 = row.try_get("barrier_created").map_err(unknown)?;
                let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
                let notice = UnifiedSessionBarrierNotice::decode(&wire)
                    .map_err(|_| UnifiedLoginError::Unknown)?;
                let context = notice
                    .context()
                    .map_err(|_| UnifiedLoginError::Unknown)?;
                let expected = UnifiedSessionBarrierNotice::new(
                    &plan.material,
                    authorities.membership,
                    revision.get(),
                    SessionBarrierNoticePhase::Prepare,
                    1,
                    &context,
                    created_at,
                )
                .map_err(|_| UnifiedLoginError::Unknown)?;
                if context != *expected_context
                    || created_at != barrier_created
                    || created_at <= 0
                    || created_at > database_time(tx).await?
                    || stored_digest.as_slice() != wire_digest
                    || notice.message_id() != message
                    || expected.encode().map_err(|_| UnifiedLoginError::Unknown)? != wire
                {
                    return Err(UnifiedLoginError::Unknown);
                }
                self.refresh_verifier
                    .verify(request.refresh_token)
                    .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
                self.authority
                    .verify_in_tx(tx)
                    .await
                    .map_err(unknown)?;
                Ok(RefreshFencePrepareReceipt::new(
                    plan,
                    admission,
                    notice,
                    wire_digest,
                    created_at,
                ))
            }
            .await;
            tx.rollback().await.map_err(unknown)?;
            observed
        })
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown))
    }

    pub(super) async fn recover_committed_refresh_prepare(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFenceReconcileRequest<'_>,
    ) -> Result<RefreshFencePrepareReceipt, UnifiedLoginError> {
        if request.operation_id.as_bytes() == &[0; 16]
            || authorities.membership.database_fingerprint() != &self.authority.fingerprint()
            || !authorities
                .governance_fence
                .matches_membership(authorities.membership)
            || !authorities
                .session_fence
                .matches_membership(authorities.membership)
        {
            return Err(UnifiedLoginError::InvalidInput);
        }
        tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *connection).await.map_err(unknown)?;
            let mut tx = connection.begin().await.map_err(unknown)?;
            let observed = async {
                let mut combined = lock_combined_recovery_fences(
                    &mut tx, &self.authority, authorities.membership,
                    authorities.governance_fence, authorities.governance_admission,
                    authorities.session_fence, self.timeout,
                ).await.map_err(|_| UnifiedLoginError::Unknown)?;
                let item = combined.sessions().plans().iter()
                    .find(|item| item.signed_plan().material.operation_id() == request.operation_id)
                    .ok_or(UnifiedLoginError::Unknown)?;
                if !matches!((item.phase(), item.transition_generation().get()),
                    (ActiveSessionBarrierPhase::Committed, 2) | (ActiveSessionBarrierPhase::Published, 3))
                    || item.signed_plan().material.kind() != SessionFenceKind::Refresh
                { return Err(UnifiedLoginError::Unknown); }
                let plan = item.signed_plan().clone();
                let admission = item.signed_admission().clone();
                let revision = item.cluster_revision();
                let stored_request = *item.request_digest();
                let tx = combined.transaction();
                let row = sqlx::query("SELECT o.message_id,LEFT(o.wire_bytes,8193) AS wire_bytes,o.wire_sha256,o.created_at,b.created_at AS barrier_created FROM unified_auth_sf_outbox o JOIN unified_auth_sf_barrier b ON b.operation_id=o.operation_id WHERE o.operation_id=? AND o.transition_generation=1 AND o.notice_kind='PREPARE'")
                    .bind(request.operation_id.as_bytes().as_slice())
                    .fetch_optional(&mut **tx).await.map_err(unknown)?
                    .ok_or(UnifiedLoginError::Unknown)?;
                let message = decode_id(row.try_get("message_id").map_err(unknown)?)?;
                let wire: Vec<u8> = row.try_get("wire_bytes").map_err(unknown)?;
                let stored_digest: Vec<u8> = row.try_get("wire_sha256").map_err(unknown)?;
                let created_at: i64 = row.try_get("created_at").map_err(unknown)?;
                let barrier_created: i64 = row.try_get("barrier_created").map_err(unknown)?;
                let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
                let notice = UnifiedSessionBarrierNotice::decode(&wire).map_err(|_| UnifiedLoginError::Unknown)?;
                let context = notice.context().map_err(|_| UnifiedLoginError::Unknown)?;
                let admitted_at = u64::try_from(admission.material.issued_at)
                    .map_err(|_| UnifiedLoginError::Unknown)?;
                let historical = self.refresh_verifier.verify_historical(request.refresh_token, admitted_at)
                    .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
                let request_digest = refresh_fence_request_digest_from_claims(
                    self.authority.fingerprint(), request.operation_id, historical.claims(),
                    historical.token_digest(), &context,
                );
                if stored_request != request_digest || admission.material.request_digest != request_digest {
                    return Err(UnifiedLoginError::Conflict);
                }
                let expected = UnifiedSessionBarrierNotice::new(&plan.material, authorities.membership,
                    revision.get(), SessionBarrierNoticePhase::Prepare, 1, &context, created_at)
                    .map_err(|_| UnifiedLoginError::Unknown)?;
                let now = database_time(tx).await?;
                if created_at != barrier_created || created_at <= 0 || created_at > now
                    || stored_digest.as_slice() != wire_digest || notice.message_id() != message
                    || expected.encode().map_err(|_| UnifiedLoginError::Unknown)? != wire
                { return Err(UnifiedLoginError::Unknown); }
                self.authority.verify_in_tx(tx).await.map_err(unknown)?;
                Ok(RefreshFencePrepareReceipt { signed_plan: plan, signed_admission: admission, notice, wire_digest, created_at })
            }.await;
            tx.rollback().await.map_err(unknown)?;
            observed
        }).await.unwrap_or(Err(UnifiedLoginError::Unknown))
    }

    /// The caller supplies only the original operation and credential. The
    /// trusted context is recovered from the original outbox bytes and
    /// reconstructed, never accepted from a replacement request.
    pub async fn reconcile_refresh_fence_prepare(
        &self,
        authorities: RefreshFenceReconcileAuthorities<'_>,
        request: RefreshFenceReconcileRequest<'_>,
    ) -> Result<RefreshFencePrepareReceipt, UnifiedLoginError> {
        if request.operation_id.as_bytes() == &[0; 16]
            || authorities.membership.database_fingerprint() != &self.authority.fingerprint()
            || !authorities
                .governance_fence
                .matches_membership(authorities.membership)
            || !authorities
                .session_fence
                .matches_membership(authorities.membership)
        {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let refresh = self
            .refresh_verifier
            .verify(request.refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        if self.revoked.contains(refresh.claims().session_id) {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        tokio::time::timeout(self.timeout, async {
            let mut connection = self.pool.acquire().await.map_err(unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED").execute(&mut *connection).await.map_err(unknown)?;
            let mut tx = connection.begin().await.map_err(unknown)?;
            let observed = async {
                // Match governance/session writers: source and identity rows
                // are held before the shared membership/barrier locks.
                self.prelock_refresh_source(&mut tx, &refresh).await?;
                let mut combined = lock_combined_recovery_fences(&mut tx, &self.authority,
                    authorities.membership, authorities.governance_fence, authorities.governance_admission,
                    authorities.session_fence, self.timeout).await.map_err(|_| UnifiedLoginError::Unknown)?;
                let item = combined.sessions().plans().iter()
                    .find(|item| item.signed_plan().material.operation_id() == request.operation_id)
                    .ok_or(UnifiedLoginError::Unknown)?;
                if !matches!(item.phase(), ActiveSessionBarrierPhase::Preparing | ActiveSessionBarrierPhase::Fenced)
                    || item.signed_plan().material.kind() != SessionFenceKind::Refresh
                { return Err(UnifiedLoginError::Unknown); }
                let plan = item.signed_plan().clone();
                let admission = item.signed_admission().clone();
                let barrier_revision = item.cluster_revision();
                let stored_request_digest = *item.request_digest();
                let source = lock_refresh_session_candidate(combined.transaction(), &self.authority, &refresh, self.timeout)
                    .await.map_err(|_| UnifiedLoginError::Unknown)?;
                let identity = source.source().identity;
                let source_valid_until = source.source().valid_until;
                let checked_at = source.checked_at();
                if plan.material.user_id() != identity.user_id
                    || plan.material.identity_card_id() != identity.identity_card_id
                    || plan.material.session_id() != source.source().session_id
                    || plan.material.family_id() != source.source().family_id
                    || plan.material.previous_user_card_id() != identity.user_card_id
                    || plan.material.previous_tenant_id() != identity.tenant_id
                    || plan.material.previous_session_version() != source.source().session_version
                    || plan.material.previous_session_epoch() != source.source().session_epoch
                    || plan.material.session_version() != next(source.source().session_version.get())?
                    || plan.material.session_epoch() != next(source.source().session_epoch.get())?
                    || admission.material.source_facts_digest != source.source().source_facts_hash
                    || admission.material.valid_until > source_valid_until
                { return Err(UnifiedLoginError::Conflict); }
                if combined.governance().iter().any(|item| item.plan().scopes().items().iter().any(|scope| {
                    matches!(scope, FenceScope::Card { tenant, card } if *tenant == identity.tenant_id && *card == identity.user_card_id)
                })) { return Err(UnifiedLoginError::Conflict); }
                let cap = self.lock_refresh_identity(combined.transaction(), identity, checked_at).await?;
                let tx = combined.transaction();
                let now = database_time(tx).await?;
                if now < checked_at || now >= admission.material.valid_until
                    || admission.material.valid_until > cap || self.revoked.contains(plan.material.session_id())
                { return Err(UnifiedLoginError::Unknown); }
                let row = sqlx::query("SELECT o.message_id,LEFT(o.wire_bytes,8193) AS wire_bytes,o.wire_sha256,o.created_at,b.created_at AS barrier_created FROM unified_auth_sf_outbox o JOIN unified_auth_sf_barrier b ON b.operation_id=o.operation_id WHERE o.operation_id=? AND o.transition_generation=1 AND o.notice_kind='PREPARE' FOR UPDATE")
                    .bind(request.operation_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?
                    .ok_or(UnifiedLoginError::Unknown)?;
                let message = decode_id(row.try_get("message_id").map_err(unknown)?)?;
                let wire: Vec<u8> = row.try_get("wire_bytes").map_err(unknown)?;
                let stored_digest: Vec<u8> = row.try_get("wire_sha256").map_err(unknown)?;
                let created_at: i64 = row.try_get("created_at").map_err(unknown)?;
                let barrier_created: i64 = row.try_get("barrier_created").map_err(unknown)?;
                let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
                let notice = UnifiedSessionBarrierNotice::decode(&wire).map_err(|_| UnifiedLoginError::Unknown)?;
                let context = notice.context().map_err(|_| UnifiedLoginError::Unknown)?;
                let request_digest = refresh_fence_request_digest(self.authority.fingerprint(), request.operation_id, &refresh, &context);
                if stored_request_digest != request_digest || admission.material.request_digest != request_digest {
                    return Err(UnifiedLoginError::Conflict);
                }
                let expected = UnifiedSessionBarrierNotice::new(&plan.material, authorities.membership,
                    barrier_revision.get(), SessionBarrierNoticePhase::Prepare, 1, &context, created_at)
                    .map_err(|_| UnifiedLoginError::Unknown)?;
                if created_at != barrier_created || created_at <= 0 || created_at > now
                    || stored_digest.as_slice() != wire_digest || notice.message_id() != message
                    || expected.encode().map_err(|_| UnifiedLoginError::Unknown)? != wire
                { return Err(UnifiedLoginError::Unknown); }
                let final_time = database_time(tx).await?;
                if final_time < now || final_time >= admission.material.valid_until
                    || self.revoked.contains(plan.material.session_id())
                { return Err(UnifiedLoginError::Unknown); }
                self.refresh_verifier.verify(request.refresh_token).map_err(|_| UnifiedLoginError::Unknown)?;
                self.authority.verify_in_tx(tx).await.map_err(unknown)?;
                Ok(RefreshFencePrepareReceipt { signed_plan: plan, signed_admission: admission, notice, wire_digest, created_at })
            }.await;
            tx.rollback().await.map_err(unknown)?;
            observed
        }).await.unwrap_or(Err(UnifiedLoginError::Unknown))
    }
}
