//! Candidate lifecycle facts only. Never stores password hashes or tokens.
//!
//! Token digests are sensitive inputs. The mirror stores only a domain-bound
//! SHA-256 commitment to them; this is not a token verifier or exact-byte
//! equality proof for the original sensitive field. Login names and password
//! hashes remain with the separate identity owner and are not captured here.

use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{MySql, Row, Transaction};

use super::{capture_util::CaptureBudget, CandidateContentRow, ContentFamily, ContentMirrorLimits};
use crate::UnifiedDatabaseAuthority;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SessionContentCaptureError {
    #[error("invalid session-content capture request")]
    Invalid,
    #[error("session-content capture exceeded its bounds")]
    Capacity,
    #[error("session-content capture failed or contains malformed facts")]
    Unknown,
}
pub struct SessionContentCapture {
    families: Vec<(ContentFamily, Vec<CandidateContentRow>)>,
    row_count: usize,
    byte_count: usize,
    writer_fingerprint: [u8; 32],
}
impl SessionContentCapture {
    pub fn families(&self) -> &[(ContentFamily, Vec<CandidateContentRow>)] {
        &self.families
    }
    pub fn into_families(self) -> Vec<(ContentFamily, Vec<CandidateContentRow>)> {
        self.families
    }
    pub fn row_count(&self) -> usize {
        self.row_count
    }
    pub fn byte_count(&self) -> usize {
        self.byte_count
    }
    pub fn writer_fingerprint(&self) -> &[u8; 32] {
        &self.writer_fingerprint
    }
}
fn id(value: Vec<u8>) -> Result<[u8; 16], SessionContentCaptureError> {
    let value: [u8; 16] = value
        .try_into()
        .map_err(|_| SessionContentCaptureError::Unknown)?;
    if value == [0; 16] {
        return Err(SessionContentCaptureError::Unknown);
    }
    Ok(value)
}
fn generation(value: u64) -> Result<u64, SessionContentCaptureError> {
    if value == 0 || value == u64::MAX {
        return Err(SessionContentCaptureError::Unknown);
    }
    Ok(value)
}
fn lifecycle(value: &[u8], allow_disabled: bool) -> Result<u8, SessionContentCaptureError> {
    match value {
        b"ACTIVE" => Ok(1),
        b"REVOKED" => Ok(2),
        b"DISABLED" if allow_disabled => Ok(3),
        _ => Err(SessionContentCaptureError::Unknown),
    }
}
fn expiry(value: i64) -> Result<i64, SessionContentCaptureError> {
    if value <= 0 {
        return Err(SessionContentCaptureError::Unknown);
    }
    Ok(value)
}
fn token_commitment(
    family: ContentFamily,
    mut digest: Vec<u8>,
) -> Result<[u8; 32], SessionContentCaptureError> {
    if digest.len() != 32 || digest.iter().all(|byte| *byte == 0) {
        digest.fill(0);
        return Err(SessionContentCaptureError::Unknown);
    }
    let mut hash = Sha256::new();
    hash.update(b"astrallight/content-mirror/token-digest-commitment/1\0");
    hash.update([family as u8]);
    hash.update(&digest);
    digest.fill(0);
    Ok(hash.finalize().into())
}

/// Must use the caller's consistent writer transaction with all other families;
/// on any failure or cancellation roll back and discard the connection. This
/// is partial candidate material, not an identity, session or admission proof.
pub async fn capture_session_content_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<SessionContentCapture, SessionContentCaptureError> {
    use SessionContentCaptureError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, capture(tx, authority, limits))
        .await
        .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_session_content_capture_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_session_content_capture_total", "outcome" => if result.is_ok() { "captured" } else { "unavailable" }).increment(1);
    result
}

async fn capture(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
) -> Result<SessionContentCapture, SessionContentCaptureError> {
    use SessionContentCaptureError as Error;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut budget = CaptureBudget::new(limits);
    let mut credentials = Vec::new();
    {
        // Do not select login_name or password_hash.
        let mut rows = sqlx::query("SELECT LEFT(credential_id,17) AS credential_id,LEFT(user_id,17) AS user_id,LEFT(credential_state,17) AS credential_state,generation,mfa_required FROM unified_auth_credential ORDER BY credential_id LIMIT ?")
            .bind(budget.sql_limit()).fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let key = id(row.try_get("credential_id").map_err(|_| Error::Unknown)?)?;
            let user = id(row.try_get("user_id").map_err(|_| Error::Unknown)?)?;
            let state: Vec<u8> = row
                .try_get("credential_state")
                .map_err(|_| Error::Unknown)?;
            let generation = generation(row.try_get("generation").map_err(|_| Error::Unknown)?)?;
            let mfa: i8 = row.try_get("mfa_required").map_err(|_| Error::Unknown)?;
            if !matches!(mfa, 0 | 1) {
                return Err(Error::Unknown);
            }
            let mut value = vec![1, ContentFamily::CredentialStates as u8];
            value.extend_from_slice(&user);
            value.push(lifecycle(&state, true)?);
            value.extend_from_slice(&generation.to_be_bytes());
            value.push(mfa as u8);
            credentials.push(
                budget
                    .add(key.to_vec(), value)
                    .map_err(|_| Error::Capacity)?,
            );
        }
    }
    let mut families = Vec::new();
    {
        let mut rows = sqlx::query("SELECT LEFT(family_id,17) AS family_id,LEFT(user_id,17) AS user_id,generation,LEFT(family_state,17) AS family_state,expires_at FROM unified_auth_session_family ORDER BY family_id LIMIT ?")
            .bind(budget.sql_limit()).fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let key = id(row.try_get("family_id").map_err(|_| Error::Unknown)?)?;
            let user = id(row.try_get("user_id").map_err(|_| Error::Unknown)?)?;
            let generation = generation(row.try_get("generation").map_err(|_| Error::Unknown)?)?;
            let state: Vec<u8> = row.try_get("family_state").map_err(|_| Error::Unknown)?;
            let until = expiry(row.try_get("expires_at").map_err(|_| Error::Unknown)?)?;
            let mut value = vec![1, ContentFamily::SessionFamilies as u8];
            value.extend_from_slice(&user);
            value.extend_from_slice(&generation.to_be_bytes());
            value.push(lifecycle(&state, false)?);
            value.extend_from_slice(&until.to_be_bytes());
            families.push(
                budget
                    .add(key.to_vec(), value)
                    .map_err(|_| Error::Capacity)?,
            );
        }
    }
    let mut sessions = Vec::new();
    {
        let mut rows = sqlx::query("SELECT LEFT(session_id,17) AS session_id,LEFT(user_id,17) AS user_id,LEFT(identity_card_id,17) AS identity_card_id,LEFT(user_card_id,17) AS user_card_id,LEFT(tenant_id,17) AS tenant_id,LEFT(family_id,17) AS family_id,LEFT(credential_id,17) AS credential_id,credential_generation,session_version,session_epoch,LEFT(session_state,17) AS session_state,expires_at FROM unified_auth_session ORDER BY session_id LIMIT ?")
            .bind(budget.sql_limit()).fetch(&mut **tx);
        while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
            let key = id(row.try_get("session_id").map_err(|_| Error::Unknown)?)?;
            let mut value = vec![1, ContentFamily::Sessions as u8];
            for column in [
                "user_id",
                "identity_card_id",
                "user_card_id",
                "tenant_id",
                "family_id",
                "credential_id",
            ] {
                value.extend_from_slice(&id(row.try_get(column).map_err(|_| Error::Unknown)?)?);
            }
            for column in ["credential_generation", "session_version", "session_epoch"] {
                value.extend_from_slice(
                    &generation(row.try_get(column).map_err(|_| Error::Unknown)?)?.to_be_bytes(),
                );
            }
            let state: Vec<u8> = row.try_get("session_state").map_err(|_| Error::Unknown)?;
            value.push(lifecycle(&state, false)?);
            value.extend_from_slice(
                &expiry(row.try_get("expires_at").map_err(|_| Error::Unknown)?)?.to_be_bytes(),
            );
            sessions.push(
                budget
                    .add(key.to_vec(), value)
                    .map_err(|_| Error::Capacity)?,
            );
        }
    }
    const ACCESS: &str = "SELECT LEFT(token_id,17) AS token_id,LEFT(session_id,17) AS session_id,LEFT(family_id,17) AS family_id,LEFT(token_digest,33) AS token_digest,generation,LEFT(token_state,17) AS token_state,expires_at FROM unified_auth_access_token ORDER BY token_id LIMIT ?";
    const REFRESH: &str = "SELECT LEFT(token_id,17) AS token_id,LEFT(session_id,17) AS session_id,LEFT(family_id,17) AS family_id,LEFT(token_digest,33) AS token_digest,generation,LEFT(token_state,17) AS token_state,expires_at FROM unified_auth_refresh_token ORDER BY token_id LIMIT ?";
    let access = token_rows(tx, &mut budget, ContentFamily::AccessTokenStates, ACCESS).await?;
    let refresh = token_rows(tx, &mut budget, ContentFamily::RefreshTokenStates, REFRESH).await?;
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    Ok(SessionContentCapture {
        families: vec![
            (ContentFamily::CredentialStates, credentials),
            (ContentFamily::SessionFamilies, families),
            (ContentFamily::Sessions, sessions),
            (ContentFamily::AccessTokenStates, access),
            (ContentFamily::RefreshTokenStates, refresh),
        ],
        row_count: budget.rows,
        byte_count: budget.bytes,
        writer_fingerprint: authority.fingerprint(),
    })
}

async fn token_rows(
    tx: &mut Transaction<'_, MySql>,
    budget: &mut CaptureBudget,
    family: ContentFamily,
    sql: &'static str,
) -> Result<Vec<CandidateContentRow>, SessionContentCaptureError> {
    use SessionContentCaptureError as Error;
    if !matches!(
        family,
        ContentFamily::AccessTokenStates | ContentFamily::RefreshTokenStates
    ) {
        return Err(Error::Invalid);
    }
    let mut result = Vec::new();
    let mut rows = sqlx::query(sql).bind(budget.sql_limit()).fetch(&mut **tx);
    while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
        let key = id(row.try_get("token_id").map_err(|_| Error::Unknown)?)?;
        let session = id(row.try_get("session_id").map_err(|_| Error::Unknown)?)?;
        let token_family = id(row.try_get("family_id").map_err(|_| Error::Unknown)?)?;
        let commitment = token_commitment(
            family,
            row.try_get("token_digest").map_err(|_| Error::Unknown)?,
        )?;
        let generation = generation(row.try_get("generation").map_err(|_| Error::Unknown)?)?;
        let state: Vec<u8> = row.try_get("token_state").map_err(|_| Error::Unknown)?;
        let until = expiry(row.try_get("expires_at").map_err(|_| Error::Unknown)?)?;
        let mut value = vec![1, family as u8];
        value.extend_from_slice(&session);
        value.extend_from_slice(&token_family);
        value.extend_from_slice(&commitment);
        value.extend_from_slice(&generation.to_be_bytes());
        value.push(lifecycle(&state, false)?);
        value.extend_from_slice(&until.to_be_bytes());
        result.push(
            budget
                .add(key.to_vec(), value)
                .map_err(|_| Error::Capacity)?,
        );
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commitments_and_lifecycle_are_domain_separated_and_fail_closed() {
        let digest = vec![1; 32];
        let access = token_commitment(ContentFamily::AccessTokenStates, digest.clone()).unwrap();
        assert_ne!(
            access,
            token_commitment(ContentFamily::RefreshTokenStates, digest).unwrap()
        );
        assert_eq!(
            token_commitment(ContentFamily::AccessTokenStates, vec![0; 32]),
            Err(SessionContentCaptureError::Unknown)
        );
        assert_eq!(generation(0), Err(SessionContentCaptureError::Unknown));
        assert_eq!(
            lifecycle(b"DISABLED", false),
            Err(SessionContentCaptureError::Unknown)
        );
        assert_eq!(expiry(0), Err(SessionContentCaptureError::Unknown));
    }
}
