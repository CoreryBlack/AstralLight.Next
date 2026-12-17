//! Strict access-token parsing for the candidate unified dual-card contract.
//!
//! Gateway verifies these tokens for the initial self-context route. A valid
//! JWT does not establish current session or authorization; the receiving
//! service must independently verify both.

use std::{io::Read, num::NonZeroU64};

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod refresh;
pub use refresh::{
    HistoricalUnifiedRefresh, UnifiedRefreshClaims, UnifiedRefreshVerifier, VerifiedUnifiedRefresh,
    UNIFIED_REFRESH_TYP,
};

use crate::config::JwtTokenProfile;
use policy_engine::unified_rules::{CandidateSessionBinding, CandidateTokenSession};

pub const UNIFIED_ACCESS_TYP: &str = "astral-unified-access+jwt";
const CLAIMS_VERSION: u32 = 1;
const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// New access tokens contain both physical cards and an explicit session fence.
/// Unknown fields are rejected, including old roles/domain/template claims.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnifiedAccessClaims {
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
    pub identity_card_id: AuthorizationId,
    pub user_card_id: AuthorizationId,
    pub user_card_tenant_id: AuthorizationId,
    pub session_version: NonZeroU64,
    pub session_epoch: NonZeroU64,
    pub token_use: String,
    pub principal_kind: String,
    pub iat: u64,
    pub nbf: u64,
    pub exp: u64,
}

/// Only signature, token profile and claim syntax have been checked.
#[derive(Clone)]
pub struct VerifiedUnifiedAccess {
    claims: UnifiedAccessClaims,
    token_digest: [u8; 32],
}

impl VerifiedUnifiedAccess {
    pub fn claims(&self) -> &UnifiedAccessClaims {
        &self.claims
    }

    pub fn candidate_identity(&self) -> CandidateIdentity {
        CandidateIdentity {
            user_id: self.claims.user_id,
            identity_card_id: self.claims.identity_card_id,
            user_card_id: self.claims.user_card_id,
            tenant_id: self.claims.user_card_tenant_id,
        }
    }

    pub fn candidate_token_session(&self) -> CandidateTokenSession {
        CandidateTokenSession {
            binding: CandidateSessionBinding {
                session_id: self.claims.session_id,
                token_id: self.claims.token_id,
                family_id: self.claims.family_id,
                generation: self.claims.session_version,
                epoch: self.claims.session_epoch,
            },
            // Verified tokens are bounded to a timestamp representable in ms.
            token_expires_at: self.claims.exp as i64,
            token_digest: self.token_digest,
        }
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedTokenError {
    #[error("token profile is invalid or unavailable")]
    InvalidProfile,
    #[error("token header is invalid")]
    InvalidHeader,
    #[error("token signature or registered claims are invalid")]
    InvalidToken,
    #[error("token identity, purpose or lifetime is invalid")]
    InvalidClaims,
}

fn no_zero_id(id: AuthorizationId) -> bool {
    id.as_bytes() != &[0; 16]
}

fn key_and_algorithm(
    profile: &JwtTokenProfile,
) -> Result<(DecodingKey, Algorithm), UnifiedTokenError> {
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
        return Err(UnifiedTokenError::InvalidProfile);
    }
    match profile.algorithm.as_str() {
        "HS256" if (32..=1024).contains(&profile.secret.len()) => Ok((
            DecodingKey::from_secret(profile.secret.as_bytes()),
            Algorithm::HS256,
        )),
        "RS256" => {
            let path = profile
                .rsa_public_key_path
                .as_deref()
                .ok_or(UnifiedTokenError::InvalidProfile)?;
            let file = std::fs::File::open(path).map_err(|_| UnifiedTokenError::InvalidProfile)?;
            let mut pem = Vec::new();
            file.take(65_537)
                .read_to_end(&mut pem)
                .map_err(|_| UnifiedTokenError::InvalidProfile)?;
            if pem.len() > 65_536 {
                return Err(UnifiedTokenError::InvalidProfile);
            }
            let key =
                DecodingKey::from_rsa_pem(&pem).map_err(|_| UnifiedTokenError::InvalidProfile)?;
            Ok((key, Algorithm::RS256))
        }
        _ => Err(UnifiedTokenError::InvalidProfile),
    }
}

/// Build once from configuration; token verification does no per-request key IO.
pub struct UnifiedAccessVerifier {
    key: DecodingKey,
    algorithm: Algorithm,
    kid: String,
    validation: Validation,
    max_lifetime: u64,
}

impl UnifiedAccessVerifier {
    pub fn new(profile: &JwtTokenProfile) -> Result<Self, UnifiedTokenError> {
        let (key, algorithm) = key_and_algorithm(profile)?;
        // Only the validation parameters are shared. Every token is still
        // decoded, signature checked and validated against the current time.
        let mut validation = Validation::new(algorithm);
        validation.algorithms = vec![algorithm];
        validation.leeway = 0;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["iss", "aud", "sub", "exp", "nbf"]);
        validation.set_issuer(&[profile.issuer.as_str()]);
        validation.set_audience(&[profile.audience.as_str()]);
        Ok(Self {
            key,
            algorithm,
            kid: profile.kid.clone(),
            validation,
            max_lifetime: u64::try_from(profile.expiry_seconds)
                .map_err(|_| UnifiedTokenError::InvalidProfile)?,
        })
    }

    fn decode_claims<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        expected_type: &str,
    ) -> Result<T, UnifiedTokenError> {
        self.decode_claims_with_time_validation(token, expected_type, true)
    }

    // A signature-checked historical credential is only evidence for an
    // already authorized operation. The caller must check an authenticated
    // historical time; it must never turn this into current authorization.
    fn decode_claims_with_time_validation<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        expected_type: &str,
        validate_current_time: bool,
    ) -> Result<T, UnifiedTokenError> {
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(UnifiedTokenError::InvalidToken);
        }
        let header = decode_header(token).map_err(|_| UnifiedTokenError::InvalidHeader)?;
        if header.typ.as_deref() != Some(expected_type)
            || header.kid.as_deref() != Some(self.kid.as_str())
            || header.alg != self.algorithm
            || header.cty.is_some()
            || header.jku.is_some()
            || header.jwk.is_some()
            || header.x5u.is_some()
            || header.x5c.is_some()
            || header.x5t.is_some()
            || header.x5t_s256.is_some()
            || header.crit.is_some()
            || header.enc.is_some()
            || header.zip.is_some()
            || header.url.is_some()
            || header.nonce.is_some()
            || !header.extras.is_empty()
        {
            return Err(UnifiedTokenError::InvalidHeader);
        }
        let mut historical;
        let validation = if validate_current_time {
            &self.validation
        } else {
            historical = self.validation.clone();
            historical.validate_exp = false;
            historical.validate_nbf = false;
            &historical
        };
        Ok(decode::<T>(token, &self.key, validation)
            .map_err(|_| UnifiedTokenError::InvalidToken)?
            .claims)
    }

    fn valid_lifetime(&self, issued_at: u64, not_before: u64, expires_at: u64) -> bool {
        let now = jsonwebtoken::get_current_timestamp();
        issued_at <= now
            && expires_at > now
            && expires_at <= (i64::MAX / 1_000) as u64
            && not_before >= issued_at
            && not_before < expires_at
            && expires_at
                .checked_sub(issued_at)
                .is_some_and(|duration| duration != 0 && duration <= self.max_lifetime)
    }

    /// Verify only the new access edition, with no old-token or refresh fallback.
    /// A valid result remains a candidate until the authoritative session read
    /// and complete PolicyEngine admission process have succeeded.
    pub fn verify(&self, token: &str) -> Result<VerifiedUnifiedAccess, UnifiedTokenError> {
        let claims: UnifiedAccessClaims = self.decode_claims(token, UNIFIED_ACCESS_TYP)?;
        if claims.claims_version != CLAIMS_VERSION
            || claims.token_use != "ACCESS"
            || claims.principal_kind != "PLATFORM_USER"
            || [
                claims.user_id,
                claims.token_id,
                claims.session_id,
                claims.family_id,
                claims.identity_card_id,
                claims.user_card_id,
                claims.user_card_tenant_id,
            ]
            .into_iter()
            .any(|id| !no_zero_id(id))
            || claims.session_version.get() == u64::MAX
            || claims.session_epoch.get() == u64::MAX
            || !self.valid_lifetime(claims.iat, claims.nbf, claims.exp)
        {
            return Err(UnifiedTokenError::InvalidClaims);
        }
        Ok(VerifiedUnifiedAccess {
            claims,
            token_digest: Sha256::digest(token.as_bytes()).into(),
        })
    }
}

#[cfg(test)]
mod tests;
