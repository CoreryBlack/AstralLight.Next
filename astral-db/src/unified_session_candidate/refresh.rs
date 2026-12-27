//! Refresh/session reads. Raw refresh credentials are not stored.

use std::{num::NonZeroU64, time::Duration};

use astral_common::{middleware::constant_time_eq, unified_gateway::VerifiedUnifiedRefresh};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

use crate::unified_candidate::CaptureCoverage;

use super::{
    decode_family, decode_session, generation, id, lifecycle, load_credential, CandidateLifecycle,
    CredentialCandidateRow, FamilyCandidateRow, SessionCandidateError, SessionCandidateRow,
    MAX_TIMEOUT,
};

struct ExpectedRefresh {
    user_id: AuthorizationId,
    session_id: AuthorizationId,
    family_id: AuthorizationId,
    token_id: AuthorizationId,
    session_version: NonZeroU64,
    session_epoch: NonZeroU64,
    expires_at: i64,
    token_digest: [u8; 32],
}

struct RefreshRow {
    token_id: AuthorizationId,
    session_id: AuthorizationId,
    family_id: AuthorizationId,
    generation: NonZeroU64,
    state: CandidateLifecycle,
    expires_at: i64,
    token_digest: [u8; 32],
}

/// Rows read in one source snapshot; a valid signature is not session proof.
pub struct RefreshSessionCapture {
    expected: ExpectedRefresh,
    session: Option<SessionCandidateRow>,
    credential: Option<CredentialCandidateRow>,
    family: Option<FamilyCandidateRow>,
    refresh: Option<RefreshRow>,
    coverage: CaptureCoverage,
}

/// Refresh/session observation; never log the source digest as a credential.
pub struct RefreshSessionCandidate {
    pub identity: CandidateIdentity,
    pub session_id: AuthorizationId,
    pub family_id: AuthorizationId,
    pub refresh_token_id: AuthorizationId,
    pub session_version: NonZeroU64,
    pub session_epoch: NonZeroU64,
    pub refresh_generation: NonZeroU64,
    pub valid_until: i64,
    pub source_facts_hash: [u8; 32],
    pub coverage: CaptureCoverage,
}

/// Read the session and card selection from the database, not refresh claims.
/// Missing rows, timeouts and incomplete provenance never prove absence.
pub async fn capture_refresh_candidate(
    pool: &MySqlPool,
    refresh: &VerifiedUnifiedRefresh,
    timeout: Duration,
) -> Result<RefreshSessionCapture, SessionCandidateError> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(SessionCandidateError::InvalidBudget);
    }
    let expected = expected_refresh(refresh)?;
    tokio::time::timeout(timeout, capture_inner(pool, expected))
        .await
        .map_err(|_| SessionCandidateError::Timeout)?
}

fn expected_refresh(
    refresh: &VerifiedUnifiedRefresh,
) -> Result<ExpectedRefresh, SessionCandidateError> {
    let claims = refresh.claims();
    Ok(ExpectedRefresh {
        user_id: claims.user_id,
        session_id: claims.session_id,
        family_id: claims.family_id,
        token_id: claims.token_id,
        session_version: claims.session_version,
        session_epoch: claims.session_epoch,
        expires_at: i64::try_from(claims.exp).map_err(|_| SessionCandidateError::Invalid)?,
        token_digest: *refresh.token_digest(),
    })
}

/// Lock and recheck the exact verified refresh, family and session in one
/// caller-owned transaction. Locks are acquired in family → session → credential → refresh
/// order and remain held until that transaction ends. Missing, revoked,
/// expired at `observed_at` or mismatched facts fail closed; on any error the
/// caller must roll back. The caller must bound the transaction, use the
/// authoritative DB and recheck against trusted current time before commit.
///
/// This observation is still not a card-switch admission, mutation receipt or
/// complete writer-coverage proof. Other writers must follow the same lock
/// order and fencing rules before it can participate in the production chain.
pub(super) async fn lock_refresh_candidate(
    tx: &mut Transaction<'_, MySql>,
    refresh: &VerifiedUnifiedRefresh,
    observed_at: i64,
) -> Result<(RefreshSessionCandidate, AuthorizationId, NonZeroU64), SessionCandidateError> {
    let capture = load_rows(tx, expected_refresh(refresh)?, true).await?;
    let source = capture.candidate(observed_at)?;
    // load_rows locked this session and candidate checked the credential's
    // owner, generation and state. Keep those exact fields together.
    let session = capture.session.ok_or(SessionCandidateError::Missing)?;
    Ok((source, session.credential_id, session.credential_generation))
}

async fn capture_inner(
    pool: &MySqlPool,
    expected: ExpectedRefresh,
) -> Result<RefreshSessionCapture, SessionCandidateError> {
    let mut connection = pool.acquire().await?;
    connection.close_on_drop();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *connection)
        .await?;
    let mut tx = connection
        .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        .await?;
    let capture = load_rows(&mut tx, expected, false).await?;
    tx.rollback().await?;
    Ok(capture)
}

async fn load_rows(
    tx: &mut Transaction<'_, MySql>,
    expected: ExpectedRefresh,
    locking: bool,
) -> Result<RefreshSessionCapture, SessionCandidateError> {
    // Only a fixed SQL suffix is selected; caller input is always bound.
    let suffix = if locking { " FOR UPDATE" } else { "" };
    let family_sql = format!(
        "SELECT LEFT(family_id,17) AS family_id, LEFT(user_id,17) AS user_id, generation, \
         LEFT(family_state,17) AS family_state, expires_at FROM unified_auth_session_family \
         WHERE family_id=? AND user_id=?{suffix}"
    );
    let family = sqlx::query(&family_sql)
        .bind(expected.family_id.as_bytes().as_slice())
        .bind(expected.user_id.as_bytes().as_slice())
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
         FROM unified_auth_session WHERE session_id=? AND user_id=? AND family_id=?{suffix}"
    );
    let session = sqlx::query(&session_sql)
        .bind(expected.session_id.as_bytes().as_slice())
        .bind(expected.user_id.as_bytes().as_slice())
        .bind(expected.family_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await?
        .map(decode_session)
        .transpose()?;
    let credential = load_credential(tx, session.as_ref(), locking).await?;
    let refresh_sql = format!(
        "SELECT LEFT(token_id,17) AS token_id, LEFT(session_id,17) AS session_id, \
         LEFT(family_id,17) AS family_id, LEFT(token_digest,33) AS token_digest, generation, \
         LEFT(token_state,17) AS token_state, expires_at FROM unified_auth_refresh_token \
         WHERE token_id=? AND session_id=? AND family_id=?{suffix}"
    );
    let refresh = sqlx::query(&refresh_sql)
        .bind(expected.token_id.as_bytes().as_slice())
        .bind(expected.session_id.as_bytes().as_slice())
        .bind(expected.family_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await?
        .map(|row| {
            let digest: Vec<u8> = row.try_get("token_digest")?;
            Ok::<_, SessionCandidateError>(RefreshRow {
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
    Ok(RefreshSessionCapture {
        expected,
        session,
        credential,
        family,
        refresh,
        coverage: CaptureCoverage::Unknown,
    })
}

impl RefreshSessionCapture {
    /// Validate exact session, family, stored credential and expiry candidates.
    /// The caller still has to prove durable source authority and freshness.
    pub fn candidate(
        &self,
        observed_at: i64,
    ) -> Result<RefreshSessionCandidate, SessionCandidateError> {
        let (Some(session), Some(credential), Some(family), Some(refresh)) =
            (&self.session, &self.credential, &self.family, &self.refresh)
        else {
            return Err(SessionCandidateError::Missing);
        };
        let expected = &self.expected;
        if [
            expected.user_id,
            expected.session_id,
            expected.family_id,
            expected.token_id,
            session.credential_id,
            session.identity.identity_card_id,
            session.identity.user_card_id,
            session.identity.tenant_id,
        ]
        .into_iter()
        .any(|id| id.as_bytes() == &[0; 16])
            || session.identity.user_id != expected.user_id
            || session.session_id != expected.session_id
            || session.family_id != expected.family_id
            || credential.credential_id != session.credential_id
            || credential.user_id != expected.user_id
            || credential.generation != session.credential_generation
            || session.version != expected.session_version
            || session.epoch != expected.session_epoch
            || family.user_id != expected.user_id
            || family.family_id != expected.family_id
            || refresh.token_id != expected.token_id
            || refresh.session_id != expected.session_id
            || refresh.family_id != expected.family_id
            || refresh.expires_at != expected.expires_at
            || !constant_time_eq(&refresh.token_digest, &expected.token_digest)
            || [
                session.version,
                session.epoch,
                session.credential_generation,
                family.generation,
                refresh.generation,
            ]
            .into_iter()
            .any(|value| value.get() == u64::MAX)
            || observed_at <= 0
            || [session.expires_at, family.expires_at, refresh.expires_at]
                .into_iter()
                .any(|value| value <= 0)
        {
            return Err(SessionCandidateError::Invalid);
        }
        if [session.state, family.state, refresh.state]
            .into_iter()
            .any(|state| state != CandidateLifecycle::Active)
        {
            return Err(SessionCandidateError::Inactive);
        }
        let valid_until = session
            .expires_at
            .min(family.expires_at)
            .min(refresh.expires_at);
        if observed_at >= valid_until {
            return Err(SessionCandidateError::Inactive);
        }
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-identity/refresh-session-facts/2\0");
        for id in [
            expected.user_id,
            expected.session_id,
            expected.family_id,
            expected.token_id,
            session.identity.identity_card_id,
            session.identity.user_card_id,
            session.identity.tenant_id,
            session.credential_id,
        ] {
            hash.update(id.as_bytes());
        }
        for value in [
            session.version.get(),
            session.epoch.get(),
            session.credential_generation.get(),
            family.generation.get(),
            refresh.generation.get(),
        ] {
            hash.update(value.to_be_bytes());
        }
        for value in [session.expires_at, family.expires_at, refresh.expires_at] {
            hash.update(value.to_be_bytes());
        }
        hash.update(refresh.token_digest);
        Ok(RefreshSessionCandidate {
            identity: session.identity,
            session_id: expected.session_id,
            family_id: expected.family_id,
            refresh_token_id: expected.token_id,
            session_version: session.version,
            session_epoch: session.epoch,
            refresh_generation: refresh.generation,
            valid_until,
            source_facts_hash: hash.finalize().into(),
            coverage: self.coverage,
        })
    }
}

#[cfg(test)]
mod tests;
