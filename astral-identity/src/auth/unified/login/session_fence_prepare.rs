//! Transactional PREPARE for an authenticated refresh session operation.
//!
//! This component only stages deny-only fences and a notification. It is not
//! wired into production, does not wait for nodes, mutate session source, or
//! prove that all writers participate. The caller owns commit and must
//! independently reconcile any unknown outcome before retrying.
use super::{
    database_time,
    refresh::next,
    session_fence_lifecycle::{LifecycleFencePrepareRequest, LockedLifecycleFenceState},
    UnifiedLoginError, UnifiedLoginService,
};
use astral_common::unified_gateway::VerifiedUnifiedRefresh;
use astral_db::{
    unified_governance_fence::SessionFenceVerifier,
    unified_session_barrier::{
        lock_unaffected_session_writer, LockedCombinedRecoveryFences, SessionWriterGuardError,
        SessionWriterScopeSet,
    },
    unified_session_candidate::lock_refresh_session_candidate,
};
use astral_mq::unified_session_fence::SessionFenceContext;
use astral_types::unified_authorization::{
    AuthorizationId, CandidateIdentity, FenceScope, SessionFenceKind, SessionFenceMaterial,
    SignedSessionFenceAdmission, SignedSessionFencePlan,
};
use ed25519_dalek::SigningKey;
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
    pub(super) key: SigningKey,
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
    pub(super) fn new(
        signed_plan: SignedSessionFencePlan,
        signed_admission: SignedSessionFenceAdmission,
        message_id: AuthorizationId,
        wire_digest: [u8; 32],
    ) -> Self {
        Self {
            signed_plan,
            signed_admission,
            message_id,
            wire_digest,
        }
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
            let request_digest = refresh_fence_request_digest(
                self.authority.fingerprint(),
                request.operation_id,
                &verified,
                request.context,
            );
            let valid_until = source_valid_until.min(identity_cap);
            let plan = SessionFenceMaterial::prepare(
                request.operation_id,
                self.authority.fingerprint(),
                SessionFenceKind::Refresh,
                identity.user_id,
                identity.identity_card_id,
                session,
                family,
                identity.user_card_id,
                identity.tenant_id,
                identity.user_card_id,
                identity.tenant_id,
                version,
                next(version.get())?,
                epoch,
                next(epoch.get())?,
                None,
                None,
                None,
                vec![],
            )
            .map_err(|_| UnifiedLoginError::InvalidInput)?;
            let scopes = SessionWriterScopeSet::for_session(session, family, credential)
                .map_err(|_| UnifiedLoginError::Unknown)?;
            let lifecycle_state = LockedLifecycleFenceState {
                membership: membership.clone(),
                cluster_revision,
                session_revision,
                active_count,
            };
            let guard = lock_unaffected_session_writer(combined.into_session_snapshot(), &self.authority, &scopes, self.timeout)
                .await.map_err(|error| match error {
                    SessionWriterGuardError::Blocked => RefreshFencePrepareError::Pending,
                    _ => RefreshFencePrepareError::Login(UnifiedLoginError::Unknown),
                })?;
            self.stage_lifecycle_fence_prepare(
                guard,
                lifecycle_state,
                authorities,
                LifecycleFencePrepareRequest {
                    operation_id: request.operation_id,
                    material: plan,
                    source_digest,
                    request_digest,
                    context: request.context,
                    checked_at,
                    observed_at,
                    valid_until,
                },
            )
            .await
        }).await.unwrap_or(Err(UnifiedLoginError::Unknown.into()))
    }
}
