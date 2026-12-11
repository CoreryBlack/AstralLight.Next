//! Transactional PREPARE for an authenticated refresh session operation.
//!
//! This component only stages deny-only fences and a notification. It is not
//! wired into production, does not wait for nodes, mutate session source, or
//! prove that all writers participate. The caller owns commit and must
//! independently reconcile any unknown outcome before retrying.
use super::{database_time, refresh::next, unknown, UnifiedLoginError, UnifiedLoginService};
use astral_common::unified_gateway::VerifiedUnifiedRefresh;
use astral_db::{
    unified_governance_fence::SessionFenceVerifier,
    unified_session_barrier::{
        lock_unaffected_session_writer, LockedCombinedRecoveryFences, SessionWriterGuardError,
        SessionWriterScopeSet,
    },
    unified_session_candidate::lock_refresh_session_candidate,
};
use astral_mq::{
    unified_session_barrier::{SessionBarrierNoticePhase, UnifiedSessionBarrierNotice},
    unified_session_fence::SessionFenceContext,
};
use astral_types::unified_authorization::{
    session_fence_plan_signature_message, AuthorizationId, CandidateIdentity, FenceScope,
    SessionFenceAdmissionMaterial, SessionFenceKind, SessionFenceMaterial,
    SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use sqlx::{MySql, Transaction};
use std::num::NonZeroU64;

pub(super) fn refresh_fence_request_digest(
    database_fingerprint: [u8; 32],
    operation: AuthorizationId,
    refresh: &VerifiedUnifiedRefresh,
    context: &SessionFenceContext,
) -> [u8; 32] {
    refresh_fence_request_digest_from_claims(
        database_fingerprint,
        operation,
        refresh.claims(),
        refresh.token_digest(),
        context,
    )
}

pub(super) fn refresh_fence_request_digest_from_claims(
    database_fingerprint: [u8; 32],
    operation: AuthorizationId,
    claims: &astral_common::unified_gateway::UnifiedRefreshClaims,
    token_digest: &[u8; 32],
    context: &SessionFenceContext,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-refresh-fence-request/2\0");
    hash.update(database_fingerprint);
    hash.update(operation.as_bytes());
    hash.update(claims.user_id.as_bytes());
    hash.update(claims.session_id.as_bytes());
    hash.update(claims.family_id.as_bytes());
    hash.update(claims.token_id.as_bytes());
    hash.update(token_digest);
    for value in [context.origin_region(), context.trace_id()] {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hash.finalize().into()
}

/// The deployment supplies this distinct, pinned Identity signing key.
/// Key bytes are never formatted or included in diagnostic output.
pub struct UnifiedSessionFenceSigner {
    key: SigningKey,
}

impl UnifiedSessionFenceSigner {
    pub fn new(seed: [u8; 32]) -> Result<Self, UnifiedLoginError> {
        if seed == [0; 32] {
            return Err(UnifiedLoginError::InvalidInput);
        }
        Ok(Self {
            key: SigningKey::from_bytes(&seed),
        })
    }
    pub fn verification_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
}

pub(super) struct RefreshFencePrepareAuthorities<'a> {
    pub verifier: &'a SessionFenceVerifier,
    pub signer: &'a UnifiedSessionFenceSigner,
}

/// Refresh token is sensitive and must never be logged or persisted.
#[derive(Clone, Copy)]
pub struct RefreshFencePrepareRequest<'a> {
    pub operation_id: AuthorizationId,
    pub refresh_token: &'a str,
    pub context: &'a SessionFenceContext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RefreshFencePrepareError {
    #[error("the affected session scope is fenced; wait for recovery or completion")]
    Pending,
    #[error(transparent)]
    Login(#[from] UnifiedLoginError),
}

/// Source facts are meaningful only while the caller retains the transaction
/// that acquired them. This private value is not an authorization proof.
pub(super) struct PrelockedRefreshSource {
    pub identity: CandidateIdentity,
    pub session: AuthorizationId,
    pub family: AuthorizationId,
    pub credential: AuthorizationId,
    pub credential_generation: NonZeroU64,
    pub version: NonZeroU64,
    pub epoch: NonZeroU64,
    pub source_digest: [u8; 32],
    pub valid_until: i64,
    pub checked_at: i64,
}

/// Returned before COMMIT; none of these values is a durable receipt.
pub(super) struct UncommittedRefreshFencePrepare {
    signed_plan: SignedSessionFencePlan,
    signed_admission: SignedSessionFenceAdmission,
    message_id: AuthorizationId,
    wire_digest: [u8; 32],
}

impl UncommittedRefreshFencePrepare {
    pub fn signed_plan(&self) -> &SignedSessionFencePlan {
        &self.signed_plan
    }
    pub fn signed_admission(&self) -> &SignedSessionFenceAdmission {
        &self.signed_admission
    }
    pub fn message_id(&self) -> AuthorizationId {
        self.message_id
    }
    pub fn wire_digest(&self) -> &[u8; 32] {
        &self.wire_digest
    }
}

impl UnifiedLoginService {
    /// Acquire source rows before membership. All held locks survive until the
    /// transaction ends; callers must not acquire membership first.
    pub(super) async fn prelock_refresh_source(
        &self,
        tx: &mut Transaction<'_, MySql>,
        refresh: &VerifiedUnifiedRefresh,
    ) -> Result<PrelockedRefreshSource, UnifiedLoginError> {
        let source = lock_refresh_session_candidate(tx, &self.authority, refresh, self.timeout)
            .await
            .map_err(|_| UnifiedLoginError::Unknown)?;
        let identity = source.source().identity;
        let session = source.source().session_id;
        let family = source.source().family_id;
        let credential = source.credential_id();
        let credential_generation = source.credential_generation();
        let version = source.source().session_version;
        let epoch = source.source().session_epoch;
        let source_digest = source.source().source_facts_hash;
        let valid_until = source.source().valid_until;
        let checked_at = source.checked_at();
        let identity_cap = self.lock_refresh_identity(tx, identity, checked_at).await?;
        let now = database_time(tx).await?;
        if now < checked_at
            || now >= valid_until.min(identity_cap)
            || self.revoked.contains(refresh.claims().session_id)
        {
            return Err(UnifiedLoginError::InvalidCredentials);
        }
        Ok(PrelockedRefreshSource {
            identity,
            session,
            family,
            credential,
            credential_generation,
            version,
            epoch,
            source_digest,
            valid_until: valid_until.min(identity_cap),
            checked_at: now,
        })
    }
    /// Locks the exact JWT-bound refresh source and current identity, checks
    /// both fence families, then stages signed PREPARING, scopes, every pinned
    /// member and canonical outbox bytes in the caller's transaction. The
    /// transaction must be rolled back on error or cancellation. All source
    /// writers must later use this protocol before this path can be enabled.
    pub(super) async fn stage_refresh_fence_prepare(
        &self,
        mut combined: LockedCombinedRecoveryFences<'_, '_>,
        authorities: RefreshFencePrepareAuthorities<'_>,
        request: RefreshFencePrepareRequest<'_>,
    ) -> Result<UncommittedRefreshFencePrepare, RefreshFencePrepareError> {
        if request.operation_id.as_bytes() == &[0; 16]
            || !authorities
                .verifier
                .matches_identity_key(&authorities.signer.verification_key())
        {
            return Err(UnifiedLoginError::InvalidInput.into());
        }
        let verified = self
            .refresh_verifier
            .verify(request.refresh_token)
            .map_err(|_| UnifiedLoginError::InvalidCredentials)?;
        if self.revoked.contains(verified.claims().session_id) {
            return Err(UnifiedLoginError::InvalidCredentials.into());
        }
        tokio::time::timeout(self.timeout, async {
            let membership = combined.sessions().state().membership().membership().clone();
            if !authorities.verifier.matches_membership(&membership)
                || membership.database_fingerprint() != &self.authority.fingerprint()
            { return Err(UnifiedLoginError::Conflict.into()); }
            if combined.sessions().plans().iter().any(|item| item.signed_plan().material.operation_id() == request.operation_id) {
                return Err(UnifiedLoginError::Conflict.into());
            }
            let cluster_revision = combined.sessions().state().membership().cluster_revision();
            let session_revision = combined.sessions().state().session_revision();
            let active_count = combined.sessions().state().active_barriers();
            if active_count >= 4096 || session_revision.get() >= u64::MAX - 1 {
                return Err(UnifiedLoginError::Unknown.into());
            }
            let source = lock_refresh_session_candidate(combined.transaction(), &self.authority, &verified, self.timeout)
                .await.map_err(|_| UnifiedLoginError::Unknown)?;
            let identity = source.source().identity;
            let session = source.source().session_id;
            let family = source.source().family_id;
            let credential = source.credential_id();
            let version = source.source().session_version;
            let epoch = source.source().session_epoch;
            let source_digest = source.source().source_facts_hash;
            let source_valid_until = source.source().valid_until;
            let observed_at = source.observed_at();
            let checked_at = source.checked_at();
            if combined.governance().iter().any(|item| item.plan().scopes().items().iter().any(|scope| {
                matches!(scope, FenceScope::Card { tenant, card } if *tenant == identity.tenant_id && *card == identity.user_card_id)
            })) { return Err(RefreshFencePrepareError::Pending); }
            let identity_cap = self.lock_refresh_identity(combined.transaction(), identity, checked_at).await?;
            let scopes = SessionWriterScopeSet::for_session(session, family, credential)
                .map_err(|_| UnifiedLoginError::Unknown)?;
            let mut guard = lock_unaffected_session_writer(combined.into_session_snapshot(), &self.authority, &scopes, self.timeout)
                .await.map_err(|error| match error {
                    SessionWriterGuardError::Blocked => RefreshFencePrepareError::Pending,
                    _ => RefreshFencePrepareError::Login(UnifiedLoginError::Unknown),
                })?;
            let tx = guard.transaction();
            let existing = sqlx::query("SELECT operation_id FROM unified_auth_session_operation_key WHERE operation_id=? FOR UPDATE")
                .bind(request.operation_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await.map_err(unknown)?;
            if existing.is_some() { return Err(UnifiedLoginError::Conflict.into()); }
            let now = database_time(tx).await?;
            let valid_until = source_valid_until.min(identity_cap);
            if now < checked_at || now >= valid_until || self.revoked.contains(session) {
                return Err(UnifiedLoginError::InvalidCredentials.into());
            }
            self.refresh_verifier.verify(request.refresh_token).map_err(|_| UnifiedLoginError::InvalidCredentials)?;
            let plan = SessionFenceMaterial::prepare(
                request.operation_id, self.authority.fingerprint(), SessionFenceKind::Refresh,
                identity.user_id, identity.identity_card_id, session, family, identity.user_card_id,
                identity.tenant_id, identity.user_card_id, identity.tenant_id, version, next(version.get())?,
                epoch, next(epoch.get())?, None, None, None, vec![],
            ).map_err(|_| UnifiedLoginError::Unknown)?;
            let request_digest = refresh_fence_request_digest(self.authority.fingerprint(), request.operation_id, &verified, request.context);
            let plan_signature = authorities.signer.key.sign(&session_fence_plan_signature_message(&plan).map_err(|_| UnifiedLoginError::Unknown)?).to_bytes();
            let signed_plan = SignedSessionFencePlan { material: plan, signature: plan_signature };
            let admission_material = SessionFenceAdmissionMaterial {
                operation_id: request.operation_id, plan_digest: signed_plan.material.digest().map_err(|_| UnifiedLoginError::Unknown)?,
                request_digest, source_facts_digest: source_digest, observed_at, issued_at: now, valid_until,
            };
            let admission_signature = authorities.signer.key.sign(&admission_material.signature_message(&signed_plan.material).map_err(|_| UnifiedLoginError::Unknown)?).to_bytes();
            let signed_admission = SignedSessionFenceAdmission { material: admission_material, signature: admission_signature };
            authorities.verifier.verify_admission(&signed_plan, &signed_admission).map_err(|_| UnifiedLoginError::Unknown)?;
            let notice = UnifiedSessionBarrierNotice::new(&signed_plan.material, &membership, cluster_revision.get(),
                SessionBarrierNoticePhase::Prepare, 1, request.context, now).map_err(|_| UnifiedLoginError::Unknown)?;
            let wire = notice.encode().map_err(|_| UnifiedLoginError::Unknown)?;
            let wire_digest: [u8; 32] = Sha256::digest(&wire).into();
            let plan_wire = signed_plan.encode().map_err(|_| UnifiedLoginError::Unknown)?;
            let admission_wire = signed_admission.encode(&signed_plan.material).map_err(|_| UnifiedLoginError::Unknown)?;
            let updated = sqlx::query("UPDATE unified_auth_sf_cluster_state SET barrier_count=barrier_count+1,revision=revision+1 WHERE cluster_id=? AND barrier_count=? AND revision=? AND barrier_count<4096")
                .bind(membership.cluster_id().as_bytes().as_slice()).bind(active_count).bind(session_revision.get())
                .execute(&mut **tx).await.map_err(unknown)?;
            if updated.rows_affected() != 1 { return Err(UnifiedLoginError::Unknown.into()); }
            sqlx::query("INSERT INTO unified_auth_sf_barrier (operation_id,cluster_id,plan_digest,signed_plan,signed_admission,request_digest,membership_generation,membership_digest,cluster_revision,expected_nodes,scope_count,barrier_state,transition_generation,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,1,'PREPARING',1,?,?)")
                .bind(request.operation_id.as_bytes().as_slice()).bind(membership.cluster_id().as_bytes().as_slice())
                .bind(signed_plan.material.digest().map_err(|_| UnifiedLoginError::Unknown)?.as_slice())
                .bind(&plan_wire).bind(&admission_wire).bind(request_digest.as_slice()).bind(membership.generation().get())
                .bind(membership.digest().as_slice()).bind(cluster_revision.get()).bind(membership.members().len() as u16)
                .bind(now).bind(now).execute(&mut **tx).await.map_err(unknown)?;
            sqlx::query("INSERT INTO unified_auth_sf_scope (operation_id,scope_ordinal,scope_kind,aggregate_id,session_family_id) VALUES (?,0,'SESSION',?,?)")
                .bind(request.operation_id.as_bytes().as_slice()).bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice())
                .execute(&mut **tx).await.map_err(unknown)?;
            for member in membership.members() {
                sqlx::query("INSERT INTO unified_auth_sf_participant (cluster_id,operation_id,node_id,participant_state,row_generation,updated_at) VALUES (?,?,?,'WAITING',1,?)")
                    .bind(membership.cluster_id().as_bytes().as_slice()).bind(request.operation_id.as_bytes().as_slice())
                    .bind(member.node_id().as_bytes().as_slice()).bind(now).execute(&mut **tx).await.map_err(unknown)?;
            }
            sqlx::query("INSERT INTO unified_auth_sf_outbox (message_id,operation_id,transition_generation,notice_kind,wire_bytes,wire_sha256,delivery_state,lease_owner,lease_token,lease_generation,lease_until,attempt_count,created_at,delivered_at) VALUES (?,?,1,'PREPARE',?,?,'PENDING',NULL,NULL,0,NULL,0,?,NULL)")
                .bind(notice.message_id().as_bytes().as_slice()).bind(request.operation_id.as_bytes().as_slice())
                .bind(&wire).bind(wire_digest.as_slice()).bind(now).execute(&mut **tx).await.map_err(unknown)?;
            let final_time = database_time(tx).await?;
            if final_time < now || final_time >= valid_until || self.revoked.contains(session) {
                return Err(UnifiedLoginError::InvalidCredentials.into());
            }
            self.refresh_verifier.verify(request.refresh_token).map_err(|_| UnifiedLoginError::InvalidCredentials)?;
            self.authority.verify_in_tx(tx).await.map_err(unknown)?;
            Ok(UncommittedRefreshFencePrepare { signed_plan, signed_admission, message_id: notice.message_id(), wire_digest })
        }).await.unwrap_or(Err(UnifiedLoginError::Unknown.into()))
    }
}
