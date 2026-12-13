//! Prepare access tokens for the unified dual-card identity contract.
//!
//! Token preparation is not proof of authentication or durable registration.
//! The login service delivers bytes only after a committed session is reread.

use std::io::Read;

use astral_common::config::JwtTokenProfile;
use astral_common::unified_gateway::{
    UnifiedAccessClaims, UnifiedRefreshClaims, UNIFIED_ACCESS_TYP, UNIFIED_REFRESH_TYP,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use policy_engine::unified_rules::CandidateSessionBinding;
use sha2::{Digest, Sha256};

#[path = "unified/credential_fence.rs"]
mod credential_fence;
#[path = "unified/credential_revocation_digest.rs"]
mod credential_revocation_digest;
#[path = "unified/fence_consumer.rs"]
mod fence_consumer;
#[path = "unified/fence_relay.rs"]
mod fence_relay;
#[path = "unified/login.rs"]
mod login;
#[path = "unified/rotation.rs"]
mod rotation;
#[path = "unified/rotation_store.rs"]
mod rotation_store;
#[cfg(feature = "test-support")]
pub use credential_fence::CredentialFenceWorker;
#[cfg(not(feature = "test-support"))]
pub(crate) use credential_fence::CredentialFenceWorker;
pub use fence_consumer::{RevokedSessionSet, SessionFenceConsumerWorker};
pub use fence_relay::{
    apply_session_fence_delivery, consume_session_fence_broker_delivery,
    inspect_session_fence_inbox, list_expired_session_fence_inbox, recover_session_fence_inbox,
    ExpiredSessionFenceInbox, SessionFenceApplyError, SessionFenceInboxAttempt,
    SessionFenceInboxObservation, SessionFenceInboxOutcome, SessionFenceInvalidator,
};
pub use fence_relay::{
    dispatch_session_fence, expire_session_fence_attempt, list_expired_session_fences,
    list_pending_session_fences, reconcile_session_fence_attempt, resume_session_fence,
    ExpiredSessionFence, PendingSessionFence, SessionFenceAttempt, SessionFenceDelivery,
    SessionFenceRelayError, SessionFenceRelayRunner, SessionFenceRelayTick,
};
pub(crate) use fence_relay::{relay_enabled_from_env, SessionFenceRelayWorker};
#[path = "unified/session_barrier_authority.rs"]
pub(crate) mod session_barrier_authority;
pub use login::{
    CommittedFencedRefreshSource, IssuedUnifiedSession, PendingWitnessRefreshObservation,
    PreparedWitnessedRefreshCommit, RefreshFenceCoordinatorAuthorities, RefreshFencePrepareError,
    RefreshFencePrepareReceipt, RefreshFencePrepareRequest, RefreshFencePublicationError,
    RefreshFencePublicationReceipt, RefreshFencePublicationRequest,
    RefreshFenceReconcileAuthorities, RefreshFenceReconcileRequest, RefreshFencedSourceError,
    RefreshFencedSourceReconcileError, RefreshFencedSourceReconcileRequest,
    RefreshFencedSourceRequest, SessionBarrierRelayAuthorities, SessionBarrierRelayError,
    SessionBarrierRelayState, SessionBarrierRelayTick, SessionBarrierRelayWorker,
    SessionNoticeDeliveryAttempt, SessionNoticeDeliveryError, SessionNoticeDeliveryObservation,
    SessionNoticeDeliveryProof, SessionNoticeDeliveryState, SettledWitnessRefreshObservation,
    UncommittedFencedRefreshSource, UncommittedRefreshFencePublication, UnifiedCardOption,
    UnifiedCardOptions, UnifiedLoginError, UnifiedLoginService, UnifiedSessionFenceSigner,
    WitnessedRefreshCommitOptions,
};
pub use rotation::{
    prepare_session_rotation, PreparedSessionRotation, SessionRotationCheckError,
    SessionRotationIntent,
};
pub use rotation_store::{
    commit_session_rotation, reconcile_session_rotation, SessionRotationCommitError,
    SessionRotationReceipt,
};
pub use session_barrier_authority::SessionBarrierAuthorityPins;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedIssueError {
    #[error("unified access signing profile is invalid or unavailable")]
    InvalidProfile,
    #[error("unified access session or identity is invalid")]
    InvalidContext,
    #[error("unified access-token time overflows")]
    InvalidTime,
    #[error("unified access-token signing failed")]
    SigningFailed,
}

/// Key material is loaded once; it is never formatted or included in errors.
pub struct UnifiedAccessIssuer {
    key: EncodingKey,
    algorithm: Algorithm,
    kid: String,
    issuer: String,
    audience: String,
    lifetime: u64,
    key_fingerprint: [u8; 32],
}

/// A local token candidate, not proof of committed session or authorization.
pub struct PreparedUnifiedAccess {
    token: String,
    claims: UnifiedAccessClaims,
}

/// A signed refresh candidate, kept private until a durable session commit.
pub struct PreparedUnifiedRefresh {
    token: String,
    claims: UnifiedRefreshClaims,
}

impl PreparedUnifiedRefresh {
    pub fn claims(&self) -> &UnifiedRefreshClaims {
        &self.claims
    }
}

/// Refresh uses a distinct configured key/profile and never carries a card.
pub struct UnifiedRefreshIssuer {
    core: UnifiedAccessIssuer,
}

impl PreparedUnifiedAccess {
    pub fn claims(&self) -> &UnifiedAccessClaims {
        &self.claims
    }
}

fn nonzero(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

impl UnifiedAccessIssuer {
    pub fn new(profile: &JwtTokenProfile) -> Result<Self, UnifiedIssueError> {
        if profile.kid.is_empty()
            || profile.kid.len() > 128
            || profile.kid.trim() != profile.kid
            || profile.issuer.is_empty()
            || profile.issuer.len() > 512
            || profile.issuer.trim() != profile.issuer
            || profile.audience.is_empty()
            || profile.audience.len() > 512
            || profile.audience.trim() != profile.audience
            || profile.expiry_seconds <= 0
        {
            return Err(UnifiedIssueError::InvalidProfile);
        }
        let (key, algorithm) = match profile.algorithm.as_str() {
            "HS256" if (32..=1024).contains(&profile.secret.len()) => (
                EncodingKey::from_secret(profile.secret.as_bytes()),
                Algorithm::HS256,
            ),
            "RS256" => {
                let path = profile
                    .rsa_private_key_path
                    .as_deref()
                    .ok_or(UnifiedIssueError::InvalidProfile)?;
                let file =
                    std::fs::File::open(path).map_err(|_| UnifiedIssueError::InvalidProfile)?;
                let mut pem = Vec::new();
                file.take(65_537)
                    .read_to_end(&mut pem)
                    .map_err(|_| UnifiedIssueError::InvalidProfile)?;
                if pem.len() > 65_536 {
                    return Err(UnifiedIssueError::InvalidProfile);
                }
                (
                    EncodingKey::from_rsa_pem(&pem)
                        .map_err(|_| UnifiedIssueError::InvalidProfile)?,
                    Algorithm::RS256,
                )
            }
            _ => return Err(UnifiedIssueError::InvalidProfile),
        };
        // RS256 (PKCS#1 v1.5) and HS256 signatures are deterministic; signing
        // one fixed domain-separated probe identifies equivalent key material,
        // including RSA keys represented by different PEM encodings. The
        // fingerprint is only compared in memory and is never logged.
        let mut probe_header = Header::new(algorithm);
        probe_header.typ = Some("astral-unified-key-separation-probe".into());
        let probe = encode(&probe_header, &"astrallight/unified-key-separation/1", &key)
            .map_err(|_| UnifiedIssueError::InvalidProfile)?;
        let key_fingerprint = Sha256::digest(probe.as_bytes()).into();
        Ok(Self {
            key,
            algorithm,
            kid: profile.kid.clone(),
            issuer: profile.issuer.clone(),
            audience: profile.audience.clone(),
            lifetime: u64::try_from(profile.expiry_seconds)
                .map_err(|_| UnifiedIssueError::InvalidProfile)?,
            key_fingerprint,
        })
    }

    /// Prepare locally only. The caller must not expose the token until the
    /// session owner proves current credentials and the exact token registration
    /// is durably committed. The preparation itself is not that proof.
    pub fn prepare(
        &self,
        identity: CandidateIdentity,
        session: CandidateSessionBinding,
    ) -> Result<PreparedUnifiedAccess, UnifiedIssueError> {
        self.prepare_at(identity, session, jsonwebtoken::get_current_timestamp())
    }

    /// Deterministic preparation for a session owner that has already bound
    /// issuance time and identifiers to the same durable operation. It does
    /// not itself authenticate a user or authorize credential delivery.
    fn prepare_at(
        &self,
        identity: CandidateIdentity,
        session: CandidateSessionBinding,
        now: u64,
    ) -> Result<PreparedUnifiedAccess, UnifiedIssueError> {
        self.prepare_capped(identity, session, now, u64::MAX)
    }

    fn prepare_capped(
        &self,
        identity: CandidateIdentity,
        session: CandidateSessionBinding,
        now: u64,
        maximum_expiry: u64,
    ) -> Result<PreparedUnifiedAccess, UnifiedIssueError> {
        if [
            identity.user_id,
            identity.identity_card_id,
            identity.user_card_id,
            identity.tenant_id,
            session.session_id,
            session.token_id,
            session.family_id,
        ]
        .into_iter()
        .any(|id| !nonzero(id))
            || session.generation.get() == u64::MAX
            || session.epoch.get() == u64::MAX
        {
            return Err(UnifiedIssueError::InvalidContext);
        }
        if now == 0 {
            return Err(UnifiedIssueError::InvalidTime);
        }
        let exp = now
            .checked_add(self.lifetime)
            .ok_or(UnifiedIssueError::InvalidTime)?
            .min(maximum_expiry);
        if exp <= now || exp > (i64::MAX / 1_000) as u64 {
            return Err(UnifiedIssueError::InvalidTime);
        }
        let claims = UnifiedAccessClaims {
            claims_version: 1,
            issuer: self.issuer.clone(),
            audience: self.audience.clone(),
            user_id: identity.user_id,
            token_id: session.token_id,
            session_id: session.session_id,
            family_id: session.family_id,
            identity_card_id: identity.identity_card_id,
            user_card_id: identity.user_card_id,
            user_card_tenant_id: identity.tenant_id,
            session_version: session.generation,
            session_epoch: session.epoch,
            token_use: "ACCESS".into(),
            principal_kind: "PLATFORM_USER".into(),
            iat: now,
            nbf: now,
            exp,
        };
        let mut header = Header::new(self.algorithm);
        header.typ = Some(UNIFIED_ACCESS_TYP.into());
        header.kid = Some(self.kid.clone());
        let token =
            encode(&header, &claims, &self.key).map_err(|_| UnifiedIssueError::SigningFailed)?;
        Ok(PreparedUnifiedAccess { token, claims })
    }
}

impl UnifiedRefreshIssuer {
    pub fn new(profile: &JwtTokenProfile) -> Result<Self, UnifiedIssueError> {
        Ok(Self {
            core: UnifiedAccessIssuer::new(profile)?,
        })
    }

    pub fn prepare(
        &self,
        user_id: AuthorizationId,
        session: CandidateSessionBinding,
        refresh_token_id: AuthorizationId,
    ) -> Result<PreparedUnifiedRefresh, UnifiedIssueError> {
        self.prepare_at(
            user_id,
            session,
            refresh_token_id,
            jsonwebtoken::get_current_timestamp(),
        )
    }

    fn prepare_at(
        &self,
        user_id: AuthorizationId,
        session: CandidateSessionBinding,
        refresh_token_id: AuthorizationId,
        now: u64,
    ) -> Result<PreparedUnifiedRefresh, UnifiedIssueError> {
        self.prepare_capped(user_id, session, refresh_token_id, now, u64::MAX)
    }

    fn prepare_capped(
        &self,
        user_id: AuthorizationId,
        session: CandidateSessionBinding,
        refresh_token_id: AuthorizationId,
        now: u64,
        maximum_expiry: u64,
    ) -> Result<PreparedUnifiedRefresh, UnifiedIssueError> {
        if [
            user_id,
            session.session_id,
            session.token_id,
            session.family_id,
            refresh_token_id,
        ]
        .into_iter()
        .any(|id| !nonzero(id))
            || refresh_token_id == session.token_id
            || session.generation.get() == u64::MAX
            || session.epoch.get() == u64::MAX
        {
            return Err(UnifiedIssueError::InvalidContext);
        }
        if now == 0 {
            return Err(UnifiedIssueError::InvalidTime);
        }
        let exp = now
            .checked_add(self.core.lifetime)
            .ok_or(UnifiedIssueError::InvalidTime)?
            .min(maximum_expiry);
        if exp <= now || exp > (i64::MAX / 1_000) as u64 {
            return Err(UnifiedIssueError::InvalidTime);
        }
        let claims = UnifiedRefreshClaims {
            claims_version: 1,
            issuer: self.core.issuer.clone(),
            audience: self.core.audience.clone(),
            user_id,
            token_id: refresh_token_id,
            session_id: session.session_id,
            family_id: session.family_id,
            session_version: session.generation,
            session_epoch: session.epoch,
            token_use: "REFRESH".into(),
            principal_kind: "PLATFORM_USER".into(),
            iat: now,
            nbf: now,
            exp,
        };
        let mut header = Header::new(self.core.algorithm);
        header.typ = Some(UNIFIED_REFRESH_TYP.into());
        header.kid = Some(self.core.kid.clone());
        let token = encode(&header, &claims, &self.core.key)
            .map_err(|_| UnifiedIssueError::SigningFailed)?;
        Ok(PreparedUnifiedRefresh { token, claims })
    }
}

#[cfg(test)]
#[path = "unified/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "unified/flow_tests.rs"]
mod flow_tests;
