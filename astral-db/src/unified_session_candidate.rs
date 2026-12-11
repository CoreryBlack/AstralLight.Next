//! Bounded read-only capture of unified session, token and family candidates.
//!
//! These rows are not session authority or an admission. They are read from an
//! offline candidate schema, separately from authorization candidates, and do
//! not prove owner coverage, database topology or a final cross-owner fence.

use std::{num::NonZeroU64, time::Duration};

use astral_common::middleware::constant_time_eq;
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::unified_rules::{CandidateSessionDependency, CandidateTokenSession};
use sha2::{Digest, Sha256};
use sqlx::{mysql::MySqlRow, Connection, MySql, MySqlPool, Row, Transaction};

use crate::unified_candidate::CaptureCoverage;

mod access_lock;
mod actor_lock;
mod credential_families;
pub(crate) mod identity_lock;
mod refresh;
mod switch;
mod target;
mod transaction;
pub use access_lock::{
    lock_access_session_candidate, LockedAccessSessionCandidate, LockedCurrentActorIdentity,
};
pub use credential_families::{
    lock_credential_family_inventory, CredentialFamilyInventory, CredentialFamilyInventoryError,
};
pub use refresh::{capture_refresh_candidate, RefreshSessionCandidate, RefreshSessionCapture};
pub use switch::{SessionSwitchCandidate, SessionSwitchError};
pub use target::LockedTargetCardCandidate;
pub use transaction::{
    lock_refresh_session_candidate, lock_session_switch_candidate, LockedRefreshSessionCandidate,
    LockedSessionSwitchCandidate,
};

const MAX_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateLifecycle {
    Active,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionCandidateRow {
    pub session_id: AuthorizationId,
    pub identity: CandidateIdentity,
    pub family_id: AuthorizationId,
    pub credential_id: AuthorizationId,
    pub credential_generation: NonZeroU64,
    pub version: NonZeroU64,
    pub epoch: NonZeroU64,
    pub state: CandidateLifecycle,
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialCandidateRow {
    pub credential_id: AuthorizationId,
    pub user_id: AuthorizationId,
    pub generation: NonZeroU64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyCandidateRow {
    pub family_id: AuthorizationId,
    pub user_id: AuthorizationId,
    pub generation: NonZeroU64,
    pub state: CandidateLifecycle,
    pub expires_at: i64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct TokenCandidateRow {
    pub token_id: AuthorizationId,
    pub session_id: AuthorizationId,
    pub family_id: AuthorizationId,
    pub generation: NonZeroU64,
    pub state: CandidateLifecycle,
    pub expires_at: i64,
    /// Sensitive verifier for the exact access token; do not log it.
    pub token_digest: [u8; 32],
}

pub struct SessionCandidateCapture {
    pub identity: CandidateIdentity,
    pub token: CandidateTokenSession,
    pub session: Option<SessionCandidateRow>,
    pub credential: Option<CredentialCandidateRow>,
    pub family: Option<FamilyCandidateRow>,
    pub token_row: Option<TokenCandidateRow>,
    pub coverage: CaptureCoverage,
}

#[derive(Debug)]
pub struct SessionDependencyCandidate {
    pub identity: CandidateIdentity,
    pub dependency: CandidateSessionDependency,
    pub coverage: CaptureCoverage,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionCandidateError {
    #[error("candidate session capture budget is invalid")]
    InvalidBudget,
    #[error("candidate session capture timed out")]
    Timeout,
    #[error("candidate session fact is missing")]
    Missing,
    #[error("candidate session fact is invalid or mismatched")]
    Invalid,
    #[error("candidate session, token or family is inactive")]
    Inactive,
    #[error("candidate session authority is unavailable")]
    AuthorityUnavailable,
    #[error("candidate session database read failed")]
    Database(#[from] sqlx::Error),
}

fn id(bytes: Vec<u8>) -> Result<AuthorizationId, SessionCandidateError> {
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| SessionCandidateError::Invalid)?;
    Ok(AuthorizationId::from_bytes(bytes))
}

fn generation(value: u64) -> Result<NonZeroU64, SessionCandidateError> {
    if value == u64::MAX {
        return Err(SessionCandidateError::Invalid);
    }
    NonZeroU64::new(value).ok_or(SessionCandidateError::Invalid)
}

fn lifecycle(value: &[u8]) -> Result<CandidateLifecycle, SessionCandidateError> {
    match value {
        b"ACTIVE" => Ok(CandidateLifecycle::Active),
        b"REVOKED" => Ok(CandidateLifecycle::Revoked),
        _ => Err(SessionCandidateError::Invalid),
    }
}

fn decode_session(row: MySqlRow) -> Result<SessionCandidateRow, SessionCandidateError> {
    Ok(SessionCandidateRow {
        session_id: id(row.try_get("session_id")?)?,
        identity: CandidateIdentity {
            user_id: id(row.try_get("user_id")?)?,
            identity_card_id: id(row.try_get("identity_card_id")?)?,
            user_card_id: id(row.try_get("user_card_id")?)?,
            tenant_id: id(row.try_get("tenant_id")?)?,
        },
        family_id: id(row.try_get("family_id")?)?,
        credential_id: id(row.try_get("credential_id")?)?,
        credential_generation: generation(row.try_get("credential_generation")?)?,
        version: generation(row.try_get("session_version")?)?,
        epoch: generation(row.try_get("session_epoch")?)?,
        state: lifecycle(&row.try_get::<Vec<u8>, _>("session_state")?)?,
        expires_at: row.try_get("expires_at")?,
    })
}

async fn load_credential(
    tx: &mut Transaction<'_, MySql>,
    session: Option<&SessionCandidateRow>,
    locking: bool,
) -> Result<Option<CredentialCandidateRow>, SessionCandidateError> {
    let Some(session) = session else {
        return Ok(None);
    };
    let suffix = if locking { " FOR UPDATE" } else { "" };
    // MFA assurance is not yet represented in the unified session. A
    // credential requiring it must remain unavailable until that proof exists.
    let query = format!(
        "SELECT LEFT(credential_id,17) AS credential_id, LEFT(user_id,17) AS user_id, generation \
         FROM unified_auth_credential WHERE credential_id=? AND user_id=? \
         AND credential_state='ACTIVE' AND mfa_required=0 AND generation=?{suffix}"
    );
    sqlx::query(&query)
        .bind(session.credential_id.as_bytes().as_slice())
        .bind(session.identity.user_id.as_bytes().as_slice())
        .bind(session.credential_generation.get())
        .fetch_optional(&mut **tx)
        .await?
        .map(|row| {
            Ok(CredentialCandidateRow {
                credential_id: id(row.try_get("credential_id")?)?,
                user_id: id(row.try_get("user_id")?)?,
                generation: generation(row.try_get("generation")?)?,
            })
        })
        .transpose()
}

fn decode_family(row: MySqlRow) -> Result<FamilyCandidateRow, SessionCandidateError> {
    Ok(FamilyCandidateRow {
        family_id: id(row.try_get("family_id")?)?,
        user_id: id(row.try_get("user_id")?)?,
        generation: generation(row.try_get("generation")?)?,
        state: lifecycle(&row.try_get::<Vec<u8>, _>("family_state")?)?,
        expires_at: row.try_get("expires_at")?,
    })
}

/// Capture only the exact signed session/token/family identities in a bounded
/// read-only snapshot. It never retries or treats a missing row as absence proof.
pub async fn capture_session_candidate(
    pool: &MySqlPool,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
    timeout: Duration,
) -> Result<SessionCandidateCapture, SessionCandidateError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(SessionCandidateError::InvalidBudget);
    }
    tokio::time::timeout(timeout, capture_inner(pool, identity, token))
        .await
        .map_err(|_| SessionCandidateError::Timeout)?
}

async fn capture_inner(
    pool: &MySqlPool,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
) -> Result<SessionCandidateCapture, SessionCandidateError> {
    let mut connection = pool.acquire().await?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await?;
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await?;
    let capture = capture_session_candidate_in_tx(&mut tx, identity, token).await?;
    tx.rollback().await?;
    Ok(capture)
}

/// Capture in the caller's consistent snapshot; the caller owns the deadline,
/// database authority checks, transaction lifetime and final freshness gate.
pub(crate) async fn capture_session_candidate_in_tx(
    tx: &mut Transaction<'_, MySql>,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
) -> Result<SessionCandidateCapture, SessionCandidateError> {
    load_access_rows(tx, identity, token, false).await
}

async fn load_access_rows(
    tx: &mut Transaction<'_, MySql>,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
    locking: bool,
) -> Result<SessionCandidateCapture, SessionCandidateError> {
    // Only this fixed suffix is selected; every request value remains bound.
    // Family before session matches the existing refresh/rotation lock order.
    let suffix = if locking { " FOR UPDATE" } else { "" };
    let family_sql = format!(
        "SELECT LEFT(family_id,17) AS family_id, LEFT(user_id,17) AS user_id, generation, \
         LEFT(family_state,17) AS family_state, expires_at FROM unified_auth_session_family \
         WHERE family_id=? AND user_id=?{suffix}",
    );
    let family = sqlx::query(&family_sql)
        .bind(token.binding.family_id.as_bytes().as_slice())
        .bind(identity.user_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await?
        .map(decode_family)
        .transpose()?;

    let session_sql = format!(
        "SELECT LEFT(session_id,17) AS session_id, LEFT(user_id,17) AS user_id, \
         LEFT(identity_card_id,17) AS identity_card_id, LEFT(user_card_id,17) AS user_card_id, \
         LEFT(tenant_id,17) AS tenant_id, LEFT(family_id,17) AS family_id, \
         LEFT(credential_id,17) AS credential_id, credential_generation, \
         session_version, session_epoch, LEFT(session_state,17) AS session_state, expires_at \
         FROM unified_auth_session WHERE session_id=? AND user_id=? AND identity_card_id=? \
         AND user_card_id=? AND tenant_id=? AND family_id=?{suffix}",
    );
    let session = sqlx::query(&session_sql)
        .bind(token.binding.session_id.as_bytes().as_slice())
        .bind(identity.user_id.as_bytes().as_slice())
        .bind(identity.identity_card_id.as_bytes().as_slice())
        .bind(identity.user_card_id.as_bytes().as_slice())
        .bind(identity.tenant_id.as_bytes().as_slice())
        .bind(token.binding.family_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await?
        .map(decode_session)
        .transpose()?;
    let credential = load_credential(tx, session.as_ref(), locking).await?;

    let token_sql = format!(
        "SELECT LEFT(token_id,17) AS token_id, LEFT(session_id,17) AS session_id, \
         LEFT(family_id,17) AS family_id, LEFT(token_digest,33) AS token_digest, \
         generation, LEFT(token_state,17) AS token_state, expires_at \
         FROM unified_auth_access_token WHERE token_id=? AND session_id=? AND family_id=?{suffix}",
    );
    let token_row = sqlx::query(&token_sql)
        .bind(token.binding.token_id.as_bytes().as_slice())
        .bind(token.binding.session_id.as_bytes().as_slice())
        .bind(token.binding.family_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await?
        .map(|row| {
            let digest: Vec<u8> = row.try_get("token_digest")?;
            Ok::<_, SessionCandidateError>(TokenCandidateRow {
                token_id: id(row.try_get("token_id")?)?,
                session_id: id(row.try_get("session_id")?)?,
                family_id: id(row.try_get("family_id")?)?,
                generation: generation(row.try_get("generation")?)?,
                state: lifecycle(&row.try_get::<Vec<u8>, _>("token_state")?)?,
                expires_at: row.try_get("expires_at")?,
                token_digest: digest
                    .try_into()
                    .map_err(|_| SessionCandidateError::Invalid)?,
            })
        })
        .transpose()?;
    Ok(SessionCandidateCapture {
        identity,
        token,
        session,
        credential,
        family,
        token_row,
        coverage: CaptureCoverage::Unknown,
    })
}

impl SessionCandidateCapture {
    /// Check exact relationships and all three expiry boundaries. This does not
    /// establish that the rows or the supplied time came from their authorities.
    pub fn dependency_candidate(
        &self,
        observed_at: i64,
    ) -> Result<SessionDependencyCandidate, SessionCandidateError> {
        let (Some(session), Some(credential), Some(family), Some(token_row)) = (
            &self.session,
            &self.credential,
            &self.family,
            &self.token_row,
        ) else {
            return Err(SessionCandidateError::Missing);
        };
        let binding = self.token.binding;
        if [
            self.identity.user_id,
            self.identity.identity_card_id,
            self.identity.user_card_id,
            self.identity.tenant_id,
            binding.session_id,
            binding.token_id,
            binding.family_id,
            session.credential_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || session.identity != self.identity
            || session.session_id != binding.session_id
            || session.family_id != binding.family_id
            || credential.credential_id != session.credential_id
            || credential.user_id != self.identity.user_id
            || credential.generation != session.credential_generation
            || session.version != binding.generation
            || session.epoch != binding.epoch
            || family.family_id != binding.family_id
            || family.user_id != self.identity.user_id
            || token_row.token_id != binding.token_id
            || token_row.session_id != binding.session_id
            || token_row.family_id != binding.family_id
            || token_row.expires_at != self.token.token_expires_at
            || !constant_time_eq(&token_row.token_digest, &self.token.token_digest)
            || [
                session.version,
                session.epoch,
                session.credential_generation,
                family.generation,
                token_row.generation,
            ]
            .into_iter()
            .any(|value| value.get() == u64::MAX)
            || observed_at <= 0
            || [session.expires_at, family.expires_at, token_row.expires_at]
                .into_iter()
                .any(|value| value <= 0)
        {
            return Err(SessionCandidateError::Invalid);
        }
        if [session.state, family.state, token_row.state]
            .into_iter()
            .any(|state| state != CandidateLifecycle::Active)
        {
            return Err(SessionCandidateError::Inactive);
        }
        let valid_until = session
            .expires_at
            .min(family.expires_at)
            .min(token_row.expires_at);
        if observed_at >= valid_until {
            return Err(SessionCandidateError::Inactive);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-authorization/session-facts/2\0");
        for id in [
            self.identity.user_id,
            self.identity.identity_card_id,
            self.identity.user_card_id,
            self.identity.tenant_id,
            binding.session_id,
            binding.token_id,
            binding.family_id,
            session.credential_id,
        ] {
            hash.update(id.as_bytes());
        }
        for value in [
            session.version.get(),
            session.epoch.get(),
            session.credential_generation.get(),
            family.generation.get(),
            token_row.generation.get(),
        ] {
            hash.update(value.to_be_bytes());
        }
        for value in [session.expires_at, family.expires_at, token_row.expires_at] {
            hash.update(value.to_be_bytes());
        }
        hash.update(token_row.token_digest);
        Ok(SessionDependencyCandidate {
            identity: self.identity,
            dependency: CandidateSessionDependency {
                token: self.token,
                source_facts_hash: hash.finalize().into(),
                valid_until,
            },
            coverage: self.coverage,
        })
    }
}

#[cfg(test)]
mod tests;
