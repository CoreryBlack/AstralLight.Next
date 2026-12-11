//! Refresh-token candidate verification. It deliberately carries no card scope.

use std::num::NonZeroU64;

use astral_types::unified_authorization::AuthorizationId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::JwtTokenProfile;

use super::{no_zero_id, UnifiedAccessVerifier, UnifiedTokenError, CLAIMS_VERSION};

pub const UNIFIED_REFRESH_TYP: &str = "astral-unified-refresh+jwt";

/// Card selection must be reloaded from the session owner, never from refresh.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedRefreshClaims {
    pub claims_version: u32,
    #[serde(rename = "iss")]
    pub issuer: String,
    #[serde(rename = "aud")]
    pub audience: String,
    #[serde(rename = "sub")]
    pub user_id: AuthorizationId,
    #[serde(rename = "jti")]
    pub token_id: AuthorizationId,
    #[serde(rename = "sid")]
    pub session_id: AuthorizationId,
    pub family_id: AuthorizationId,
    pub session_version: NonZeroU64,
    pub session_epoch: NonZeroU64,
    pub token_use: String,
    pub principal_kind: String,
    pub iat: u64,
    pub nbf: u64,
    pub exp: u64,
}

/// Verified cryptography only, not durable registration or current session.
pub struct VerifiedUnifiedRefresh {
    claims: UnifiedRefreshClaims,
    token_digest: [u8; 32],
}

/// Signature and claims verified for a past instant. This is not a current
/// credential and cannot be passed to a session or authorization reader.
pub struct HistoricalUnifiedRefresh {
    claims: UnifiedRefreshClaims,
    token_digest: [u8; 32],
}

impl HistoricalUnifiedRefresh {
    pub fn claims(&self) -> &UnifiedRefreshClaims {
        &self.claims
    }

    pub fn token_digest(&self) -> &[u8; 32] {
        &self.token_digest
    }
}

impl VerifiedUnifiedRefresh {
    pub fn claims(&self) -> &UnifiedRefreshClaims {
        &self.claims
    }

    /// Credential verifier for the session owner; do not log or expose it.
    pub fn token_digest(&self) -> &[u8; 32] {
        &self.token_digest
    }
}

/// A distinct configured profile and JOSE type prevent access/refresh mixing.
pub struct UnifiedRefreshVerifier {
    core: UnifiedAccessVerifier,
}

impl UnifiedRefreshVerifier {
    pub fn new(profile: &JwtTokenProfile) -> Result<Self, UnifiedTokenError> {
        Ok(Self {
            core: UnifiedAccessVerifier::new(profile)?,
        })
    }

    pub fn verify(&self, token: &str) -> Result<VerifiedUnifiedRefresh, UnifiedTokenError> {
        let claims: UnifiedRefreshClaims = self.core.decode_claims(token, UNIFIED_REFRESH_TYP)?;
        if !Self::valid_claims(&claims)
            || !self.core.valid_lifetime(claims.iat, claims.nbf, claims.exp)
        {
            return Err(UnifiedTokenError::InvalidClaims);
        }
        Ok(VerifiedUnifiedRefresh {
            claims,
            token_digest: Sha256::digest(token.as_bytes()).into(),
        })
    }

    /// Verify only that this exact signed credential was valid at `at`.
    /// Callers must establish that time independently, e.g. from a signed
    /// admission and committed database facts. This does not authorize access,
    /// issue tokens, or prove that an operation was committed.
    pub fn verify_historical(
        &self,
        token: &str,
        at: u64,
    ) -> Result<HistoricalUnifiedRefresh, UnifiedTokenError> {
        let claims: UnifiedRefreshClaims =
            self.core
                .decode_claims_with_time_validation(token, UNIFIED_REFRESH_TYP, false)?;
        if !Self::valid_claims(&claims)
            || at == 0
            || at > jsonwebtoken::get_current_timestamp()
            || claims.iat > claims.nbf
            || claims.nbf > at
            || at >= claims.exp
            || claims.exp > (i64::MAX / 1_000) as u64
            || claims
                .exp
                .checked_sub(claims.iat)
                .is_none_or(|duration| duration == 0 || duration > self.core.max_lifetime)
        {
            return Err(UnifiedTokenError::InvalidClaims);
        }
        Ok(HistoricalUnifiedRefresh {
            claims,
            token_digest: Sha256::digest(token.as_bytes()).into(),
        })
    }

    fn valid_claims(claims: &UnifiedRefreshClaims) -> bool {
        !(claims.claims_version != CLAIMS_VERSION
            || claims.token_use != "REFRESH"
            || claims.principal_kind != "PLATFORM_USER"
            || [
                claims.user_id,
                claims.token_id,
                claims.session_id,
                claims.family_id,
            ]
            .into_iter()
            .any(|id| !no_zero_id(id))
            || claims.session_version.get() == u64::MAX
            || claims.session_epoch.get() == u64::MAX)
    }
}
