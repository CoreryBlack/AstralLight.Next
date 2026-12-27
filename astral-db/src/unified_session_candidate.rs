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
use sqlx::{mysql::MySqlRow, MySql, MySqlPool, Row, Transaction};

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
    lock_access_session_candidate, lock_current_access_actor, LockedAccessSessionCandidate,
    LockedCurrentActorIdentity,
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

#[derive(Clone, Copy, Debug)]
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

/// All credentials inherit the user's current factor. An orphaned requirement
/// or a family issued before a factor change never constitutes assurance.
pub async fn family_has_assurance(
    tx: &mut Transaction<'_, MySql>,
    family: AuthorizationId,
    credential: AuthorizationId,
    user: AuthorizationId,
    generation: NonZeroU64,
    locking: bool,
) -> Result<bool, sqlx::Error> {
    let suffix = if locking { " FOR UPDATE" } else { "" };
    let sql = format!(
        "SELECT 1 FROM unified_auth_credential k
        LEFT JOIN unified_auth_user_mfa m ON m.user_id=k.user_id
        LEFT JOIN unified_auth_mfa_attempt a ON a.user_id=k.user_id AND a.family_id=?
        AND a.credential_id=k.credential_id AND a.credential_generation=k.generation
        AND a.factor_generation=m.generation AND a.outcome IN ('TOTP','RECOVERY')
        WHERE k.credential_id=? AND k.user_id=? AND k.generation=? AND k.credential_state='ACTIVE'
        AND ((m.user_id IS NULL AND k.mfa_required=0) OR a.operation_id IS NOT NULL){suffix}"
    );
    Ok(sqlx::query(&sql)
        .bind(family.as_bytes().as_slice())
        .bind(credential.as_bytes().as_slice())
        .bind(user.as_bytes().as_slice())
        .bind(generation.get())
        .fetch_optional(&mut **tx)
        .await?
        .is_some())
}

async fn load_credential(
    tx: &mut Transaction<'_, MySql>,
    session: Option<&SessionCandidateRow>,
    locking: bool,
) -> Result<Option<CredentialCandidateRow>, SessionCandidateError> {
    let Some(session) = session else {
        return Ok(None);
    };
    let valid = family_has_assurance(
        tx,
        session.family_id,
        session.credential_id,
        session.identity.user_id,
        session.credential_generation,
        locking,
    )
    .await?;
    Ok(valid.then_some(CredentialCandidateRow {
        credential_id: session.credential_id,
        user_id: session.identity.user_id,
        generation: session.credential_generation,
    }))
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
    let mut connection = crate::UnifiedConnection::acquire(pool).await?;
    let mut tx = connection.snapshot().await?;
    let capture = capture_session_candidate_in_tx(&mut tx, identity, token).await?;
    tx.rollback().await?;
    connection.release();
    Ok(capture)
}

/// Capture in the caller's consistent snapshot; the caller owns the deadline,
/// database authority checks, transaction lifetime and final freshness gate.
pub(crate) async fn capture_session_candidate_in_tx(
    tx: &mut Transaction<'_, MySql>,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
) -> Result<SessionCandidateCapture, SessionCandidateError> {
    // The three lookups are independently optional. A one-row seed keeps a
    // missing family from masking a mismatched session or token. The locking
    // path below deliberately keeps its explicit row-lock acquisition order.
    let row = sqlx::query(
        "SELECT LEFT(f.family_id,17) AS fid, LEFT(f.user_id,17) AS fuser,
         f.generation AS fg, LEFT(f.family_state,17) AS fs, f.expires_at AS fe,
         LEFT(s.session_id,17) AS session_id, LEFT(s.user_id,17) AS user_id,
         LEFT(s.identity_card_id,17) AS identity_card_id, LEFT(s.user_card_id,17) AS user_card_id,
         LEFT(s.tenant_id,17) AS tenant_id, LEFT(s.family_id,17) AS family_id,
         LEFT(s.credential_id,17) AS credential_id, s.credential_generation,
         s.session_version, s.session_epoch, LEFT(s.session_state,17) AS session_state, s.expires_at,
         LEFT(t.token_id,17) AS token_id, LEFT(t.session_id,17) AS sid,
         LEFT(t.family_id,17) AS tfid, LEFT(t.token_digest,33) AS token_digest,
         t.generation, LEFT(t.token_state,17) AS token_state, t.expires_at AS te
         FROM (SELECT 1) seed
         LEFT JOIN unified_auth_session_family f ON f.family_id=? AND f.user_id=?
         LEFT JOIN unified_auth_session s ON s.session_id=? AND s.user_id=? AND s.identity_card_id=?
             AND s.user_card_id=? AND s.tenant_id=? AND s.family_id=?
         LEFT JOIN unified_auth_access_token t ON t.token_id=? AND t.session_id=? AND t.family_id=?"
    )
    .bind(token.binding.family_id.as_bytes().as_slice())
    .bind(identity.user_id.as_bytes().as_slice())
    .bind(token.binding.session_id.as_bytes().as_slice())
    .bind(identity.user_id.as_bytes().as_slice())
    .bind(identity.identity_card_id.as_bytes().as_slice())
    .bind(identity.user_card_id.as_bytes().as_slice())
    .bind(identity.tenant_id.as_bytes().as_slice())
    .bind(token.binding.family_id.as_bytes().as_slice())
    .bind(token.binding.token_id.as_bytes().as_slice())
    .bind(token.binding.session_id.as_bytes().as_slice())
    .bind(token.binding.family_id.as_bytes().as_slice())
    .fetch_one(&mut **tx).await?;
    let family = if let Some(fid) = row.try_get::<Option<Vec<u8>>, _>("fid")? {
        Some(FamilyCandidateRow {
            family_id: id(fid)?,
            user_id: id(row.try_get("fuser")?)?,
            generation: generation(row.try_get("fg")?)?,
            state: lifecycle(&row.try_get::<Vec<u8>, _>("fs")?)?,
            expires_at: row.try_get("fe")?,
        })
    } else {
        None
    };
    let token_row = if row.try_get::<Option<Vec<u8>>, _>("token_id")?.is_some() {
        Some(decode_access_token(&row)?)
    } else {
        None
    };
    let session = if row.try_get::<Option<Vec<u8>>, _>("session_id")?.is_some() {
        Some(decode_session(row)?)
    } else {
        None
    };
    let credential = load_credential(tx, session.as_ref(), false).await?;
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

macro_rules! session_statements {
    () => { "SELECT family_id,user_id,generation,LEFT(family_state,17) AS family_state,expires_at
         FROM unified_auth_session_family WHERE family_id=@al_f AND user_id=@al_u FOR UPDATE;
         SELECT session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,
         credential_id,credential_generation,session_version,session_epoch,
         LEFT(session_state,17) AS session_state,expires_at FROM unified_auth_session
         WHERE session_id=@al_s AND user_id=@al_u AND identity_card_id=@al_i
         AND user_card_id=@al_c AND tenant_id=@al_t AND family_id=@al_f FOR UPDATE;
         SELECT k.credential_id FROM unified_auth_session s
         STRAIGHT_JOIN unified_auth_credential k ON k.credential_id=s.credential_id
         AND k.user_id=s.user_id AND k.generation=s.credential_generation
         LEFT JOIN unified_auth_user_mfa m ON m.user_id=k.user_id
         LEFT JOIN unified_auth_mfa_attempt a ON a.user_id=k.user_id AND a.family_id=s.family_id
         AND a.credential_id=k.credential_id AND a.credential_generation=k.generation
         AND a.factor_generation=m.generation AND a.outcome IN ('TOTP','RECOVERY')
         WHERE s.session_id=@al_s AND s.user_id=@al_u AND s.family_id=@al_f
         AND s.identity_card_id=@al_i AND s.user_card_id=@al_c AND s.tenant_id=@al_t
         AND k.credential_state='ACTIVE'
         AND ((m.user_id IS NULL AND k.mfa_required=0) OR a.operation_id IS NOT NULL)
         LIMIT 1 FOR UPDATE;
         SELECT token_id,session_id AS sid,family_id AS tfid,LEFT(token_digest,33) AS token_digest,
         generation,LEFT(token_state,17) AS token_state,expires_at AS te
         FROM unified_auth_access_token WHERE token_id=@al_a AND session_id=@al_s AND family_id=@al_f FOR UPDATE;" };
}

async fn lock_access_rows(
    tx: &mut Transaction<'_, MySql>,
    authority: &crate::UnifiedDatabaseAuthority,
    identity: CandidateIdentity,
    token: CandidateTokenSession,
    include_actor: bool,
) -> Result<(SessionCandidateCapture, Vec<MySqlRow>), SessionCandidateError> {
    use sqlx::Executor;
    // Bind opaque IDs once. Separate statements retain the lock order even
    // when MySQL changes its join plan. Never read variables across batches.
    sqlx::query("SET @al_f=?,@al_u=?,@al_s=?,@al_i=?,@al_c=?,@al_t=?,@al_a=?")
        .bind(token.binding.family_id.as_bytes().as_slice())
        .bind(identity.user_id.as_bytes().as_slice())
        .bind(token.binding.session_id.as_bytes().as_slice())
        .bind(identity.identity_card_id.as_bytes().as_slice())
        .bind(identity.user_card_id.as_bytes().as_slice())
        .bind(identity.tenant_id.as_bytes().as_slice())
        .bind(token.binding.token_id.as_bytes().as_slice())
        .execute(&mut **tx)
        .await?;
    macro_rules! batch {
        ($extra:expr) => {
            concat!(
                session_statements!(),
                $extra,
                "SET @al_f=NULL,@al_u=NULL,@al_s=NULL,@al_i=NULL,@al_c=NULL,@al_t=NULL,@al_a=NULL;",
                crate::unified_authority::endpoint_select!()
            )
        };
    }
    let sql = if include_actor {
        batch!(identity_lock::identity_statements!())
    } else {
        batch!("")
    };
    let mut rows = tx.fetch_all(sql).await?;
    let endpoint = rows
        .pop()
        .ok_or(SessionCandidateError::AuthorityUnavailable)?;
    authority
        .check_endpoint_row(&endpoint)
        .map_err(|_| SessionCandidateError::AuthorityUnavailable)?;
    if rows.len() != if include_actor { 8 } else { 4 } {
        return Err(SessionCandidateError::Missing);
    }
    let actor_rows = rows.split_off(4);
    let [f, s, k, t]: [MySqlRow; 4] = rows
        .try_into()
        .map_err(|_| SessionCandidateError::Missing)?;
    let family = Some(decode_family(f)?);
    let session = decode_session(s)?;
    let credential = Some(CredentialCandidateRow {
        credential_id: id(k.try_get("credential_id")?)?,
        user_id: session.identity.user_id,
        generation: session.credential_generation,
    });
    let session = Some(session);
    let token_row = Some(decode_access_token(&t)?);
    Ok((
        SessionCandidateCapture {
            identity,
            token,
            session,
            credential,
            family,
            token_row,
            coverage: CaptureCoverage::Unknown,
        },
        actor_rows,
    ))
}

fn decode_access_token(row: &MySqlRow) -> Result<TokenCandidateRow, SessionCandidateError> {
    let digest: Vec<u8> = row.try_get("token_digest")?;
    Ok::<_, SessionCandidateError>(TokenCandidateRow {
        token_id: id(row.try_get("token_id")?)?,
        session_id: id(row.try_get("sid")?)?,
        family_id: id(row.try_get("tfid")?)?,
        generation: generation(row.try_get("generation")?)?,
        state: lifecycle(&row.try_get::<Vec<u8>, _>("token_state")?)?,
        expires_at: row.try_get("te")?,
        token_digest: digest
            .try_into()
            .map_err(|_| SessionCandidateError::Invalid)?,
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
