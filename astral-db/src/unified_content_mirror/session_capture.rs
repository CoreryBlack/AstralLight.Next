//! Candidate lifecycle facts only. Never stores password hashes or tokens.
//!
//! Token digests are sensitive inputs. The mirror stores only a domain-bound
//! SHA-256 commitment to them; this is not a token verifier or exact-byte
//! equality proof for the original sensitive field. Login names and password
//! hashes remain with the separate identity owner and are not captured here.

use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};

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

/// Exact facts needed to fill one newly issued access-token cache key. This
/// remains a candidate update; request authorization still reads and verifies
/// current database state through its normal owner.
pub struct SessionCacheMissCapture {
    pub(super) token_id: [u8; 16],
    pub(super) rows: Vec<CandidateContentRow>,
    pub(super) writer_fingerprint: [u8; 32],
}

impl SessionCacheMissCapture {
    pub fn token_id(&self) -> &[u8; 16] {
        &self.token_id
    }
    pub fn rows(&self) -> &[CandidateContentRow] {
        &self.rows
    }
    pub fn writer_fingerprint(&self) -> &[u8; 32] {
        &self.writer_fingerprint
    }
}

/// Read one active token and its exact session, family and credential rows.
/// The query uses the caller's fixed writer and one repeatable-read snapshot.
pub async fn capture_session_cache_miss(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    token_id: astral_types::unified_authorization::AuthorizationId,
    limits: ContentMirrorLimits,
    timeout: Duration,
) -> Result<SessionCacheMissCapture, SessionContentCaptureError> {
    use SessionContentCaptureError as Error;
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| Error::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| Error::Unknown)?;
        authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        let observed_at = crate::unified_authority::database_time(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let row = sqlx::query(
            "SELECT LEFT(t.token_id,17) AS token_id,LEFT(t.session_id,17) AS session_id,LEFT(t.family_id,17) AS family_id,LEFT(t.token_digest,33) AS token_digest,t.generation AS token_generation,t.token_state,t.expires_at AS token_expires_at,LEFT(s.user_id,17) AS session_user_id,LEFT(s.identity_card_id,17) AS identity_card_id,LEFT(s.user_card_id,17) AS user_card_id,LEFT(s.tenant_id,17) AS tenant_id,LEFT(s.credential_id,17) AS credential_id,s.credential_generation,s.session_version,s.session_epoch,s.session_state,s.expires_at AS session_expires_at,LEFT(f.user_id,17) AS family_user_id,f.generation AS family_generation,f.family_state,f.expires_at AS family_expires_at,LEFT(c.user_id,17) AS credential_user_id,c.credential_state,c.generation AS credential_generation_current,c.mfa_required FROM unified_auth_access_token t JOIN unified_auth_session s ON s.session_id=t.session_id AND s.family_id=t.family_id JOIN unified_auth_session_family f ON f.family_id=s.family_id AND f.user_id=s.user_id JOIN unified_auth_credential c ON c.credential_id=s.credential_id AND c.user_id=s.user_id JOIN memory_identity_card i ON i.identity_card_id=s.identity_card_id AND i.user_id=s.user_id JOIN memory_user_card uc ON uc.user_card_id=s.user_card_id AND uc.user_id=s.user_id AND uc.tenant_id=s.tenant_id WHERE t.token_id=? AND t.token_state='ACTIVE' AND t.expires_at>? AND s.session_state='ACTIVE' AND s.expires_at>? AND f.family_state='ACTIVE' AND f.expires_at>? AND c.credential_state='ACTIVE'",
        )
        .bind(token_id.as_bytes().as_slice())
        .bind(observed_at)
        .bind(observed_at)
        .bind(observed_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Unknown)?;

        let mut budget = CaptureBudget::new(limits);
        let token: [u8; 16] = id(row.try_get("token_id").map_err(|_| Error::Unknown)?)?;
        let session: [u8; 16] = id(row.try_get("session_id").map_err(|_| Error::Unknown)?)?;
        let family: [u8; 16] = id(row.try_get("family_id").map_err(|_| Error::Unknown)?)?;
        let user: [u8; 16] = id(row.try_get("session_user_id").map_err(|_| Error::Unknown)?)?;
        let identity: [u8; 16] = id(row.try_get("identity_card_id").map_err(|_| Error::Unknown)?)?;
        let user_card: [u8; 16] = id(row.try_get("user_card_id").map_err(|_| Error::Unknown)?)?;
        let tenant: [u8; 16] = id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)?;
        let credential: [u8; 16] = id(row.try_get("credential_id").map_err(|_| Error::Unknown)?)?;
        let family_user: [u8; 16] = id(row.try_get("family_user_id").map_err(|_| Error::Unknown)?)?;
        let credential_user: [u8; 16] = id(row.try_get("credential_user_id").map_err(|_| Error::Unknown)?)?;
        if token != *token_id.as_bytes() || family_user != user || credential_user != user {
            return Err(Error::Unknown);
        }

        use astral_types::unified_authorization::AuthorizationId;
        let version=std::num::NonZeroU64::new(row.try_get("credential_generation").map_err(|_|Error::Unknown)?).ok_or(Error::Unknown)?;
        if !crate::unified_session_candidate::family_has_assurance(&mut tx,AuthorizationId::from_bytes(family),AuthorizationId::from_bytes(credential),AuthorizationId::from_bytes(user),version,false).await.map_err(|_|Error::Unknown)?{
            return Err(Error::Unknown);
        }
        let mut credential_value = vec![1, ContentFamily::CredentialStates as u8];
        credential_value.extend_from_slice(&user);
        credential_value.push(lifecycle(
            row.try_get("credential_state").map_err(|_| Error::Unknown)?,
            true,
        )?);
        credential_value.extend_from_slice(
            &generation(row.try_get("credential_generation_current").map_err(|_| Error::Unknown)?)?
                .to_be_bytes(),
        );
        let mfa: i8 = row.try_get("mfa_required").map_err(|_| Error::Unknown)?;
        if !matches!(mfa, 0 | 1) {
            return Err(Error::Unknown);
        }
        credential_value.push(mfa as u8);

        let mut family_value = vec![1, ContentFamily::SessionFamilies as u8];
        family_value.extend_from_slice(&user);
        family_value.extend_from_slice(
            &generation(row.try_get("family_generation").map_err(|_| Error::Unknown)?)?
                .to_be_bytes(),
        );
        family_value.push(lifecycle(
            row.try_get("family_state").map_err(|_| Error::Unknown)?,
            false,
        )?);
        family_value.extend_from_slice(
            &expiry(row.try_get("family_expires_at").map_err(|_| Error::Unknown)?)?
                .to_be_bytes(),
        );

        let mut session_value = vec![1, ContentFamily::Sessions as u8];
        for value in [user, identity, user_card, tenant, family, credential] {
            session_value.extend_from_slice(&value);
        }
        for column in ["credential_generation", "session_version", "session_epoch"] {
            session_value.extend_from_slice(
                &generation(row.try_get(column).map_err(|_| Error::Unknown)?)?.to_be_bytes(),
            );
        }
        session_value.push(lifecycle(
            row.try_get("session_state").map_err(|_| Error::Unknown)?,
            false,
        )?);
        session_value.extend_from_slice(
            &expiry(row.try_get("session_expires_at").map_err(|_| Error::Unknown)?)?
                .to_be_bytes(),
        );

        let mut token_value = vec![1, ContentFamily::AccessTokenStates as u8];
        token_value.extend_from_slice(&session);
        token_value.extend_from_slice(&family);
        token_value.extend_from_slice(&token_commitment(
            ContentFamily::AccessTokenStates,
            row.try_get("token_digest").map_err(|_| Error::Unknown)?,
        )?);
        token_value.extend_from_slice(
            &generation(row.try_get("token_generation").map_err(|_| Error::Unknown)?)?
                .to_be_bytes(),
        );
        token_value.push(lifecycle(
            row.try_get("token_state").map_err(|_| Error::Unknown)?,
            false,
        )?);
        token_value.extend_from_slice(
            &expiry(row.try_get("token_expires_at").map_err(|_| Error::Unknown)?)?
                .to_be_bytes(),
        );

        let rows = vec![
            budget
                .add(credential.to_vec(), credential_value)
                .map_err(|_| Error::Capacity)?,
            budget
                .add(family.to_vec(), family_value)
                .map_err(|_| Error::Capacity)?,
            budget
                .add(session.to_vec(), session_value)
                .map_err(|_| Error::Capacity)?,
            budget
                .add(token.to_vec(), token_value)
                .map_err(|_| Error::Capacity)?,
        ];
        authority.verify_in_tx(&mut tx).await.map_err(|_| Error::Unknown)?;
        if crate::unified_authority::database_time(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?
            < observed_at
        {
            return Err(Error::Unknown);
        }
        tx.commit().await.map_err(|_| Error::Unknown)?;
        Ok(SessionCacheMissCapture {
            token_id: token,
            rows,
            writer_fingerprint: authority.fingerprint(),
        })
    })
    .await
    .unwrap_or(Err(Error::Unknown))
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

/// Capture the rows covered by one signed session-fence plan. Session and
/// family identifiers come from the already verified plan. A family sweep is
/// bounded by the caller's capture limits and uses indexed lookups.
pub async fn capture_session_plan_content_in_transaction(
    tx: &mut Transaction<'_, MySql>,
    authority: &UnifiedDatabaseAuthority,
    limits: ContentMirrorLimits,
    plan: &astral_types::unified_authorization::SessionFenceMaterial,
) -> Result<SessionContentCapture, SessionContentCaptureError> {
    use SessionContentCaptureError as Error;
    if plan.validate().is_err() || plan.database_fingerprint() != &authority.fingerprint() {
        return Err(Error::Invalid);
    }
    authority
        .verify_in_tx(tx)
        .await
        .map_err(|_| Error::Unknown)?;
    let mut budget = CaptureBudget::new(limits);
    let mut family_ids = std::collections::BTreeSet::from([*plan.family_id().as_bytes()]);
    for scope in plan.scopes().map_err(|_| Error::Invalid)? {
        if scope.kind() == astral_types::unified_authorization::SessionFenceScopeKind::SessionFamily
        {
            family_ids.insert(*scope.id().as_bytes());
        }
    }
    if family_ids.is_empty()
        || family_ids.len() > astral_types::unified_authorization::MAX_CREDENTIAL_FENCE_FAMILIES
    {
        return Err(Error::Invalid);
    }

    let mut credentials = Vec::new();
    {
        let mut query = sqlx::QueryBuilder::<MySql>::new(
            "SELECT LEFT(credential_id,17) AS credential_id,LEFT(user_id,17) AS user_id,LEFT(credential_state,17) AS credential_state,generation,mfa_required FROM unified_auth_credential WHERE ",
        );
        let all_credentials =
            plan.kind() == astral_types::unified_authorization::SessionFenceKind::UserFactorChange;
        if all_credentials {
            query
                .push("user_id=")
                .push_bind(plan.user_id().as_bytes().to_vec())
                .push(" ORDER BY credential_id");
        } else if let Some(credential_id) = plan.credential_id() {
            query.push("credential_id=");
            query.push_bind(credential_id.as_bytes().to_vec());
        } else {
            query.push(
                "credential_id=(SELECT credential_id FROM unified_auth_session WHERE session_id=",
            );
            query
                .push_bind(plan.session_id().as_bytes().to_vec())
                .push(")");
        }
        query.push(" LIMIT ").push_bind(budget.sql_limit());
        let mut rows = query.build().fetch(&mut **tx);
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
        if credentials.is_empty() || (!all_credentials && credentials.len() != 1) {
            return Err(Error::Unknown);
        }
    }

    let mut families = Vec::new();
    {
        let mut query = sqlx::QueryBuilder::<MySql>::new(
            "SELECT LEFT(family_id,17) AS family_id,LEFT(user_id,17) AS user_id,generation,LEFT(family_state,17) AS family_state,expires_at FROM unified_auth_session_family WHERE family_id IN (",
        );
        {
            let mut separated = query.separated(",");
            for family_id in &family_ids {
                separated.push_bind(family_id.to_vec());
            }
        }
        query
            .push(") ORDER BY family_id LIMIT ")
            .push_bind(budget.sql_limit());
        let mut rows = query.build().fetch(&mut **tx);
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
        if families.len() != family_ids.len() {
            return Err(Error::Unknown);
        }
    }

    let mut sessions = Vec::new();
    {
        let mut query = sqlx::QueryBuilder::<MySql>::new(
            "SELECT LEFT(session_id,17) AS session_id,LEFT(user_id,17) AS user_id,LEFT(identity_card_id,17) AS identity_card_id,LEFT(user_card_id,17) AS user_card_id,LEFT(tenant_id,17) AS tenant_id,LEFT(family_id,17) AS family_id,LEFT(credential_id,17) AS credential_id,credential_generation,session_version,session_epoch,LEFT(session_state,17) AS session_state,expires_at FROM unified_auth_session WHERE session_id=",
        );
        query.push_bind(plan.session_id().as_bytes().to_vec());
        query.push(" OR family_id IN (");
        {
            let mut separated = query.separated(",");
            for family_id in &family_ids {
                separated.push_bind(family_id.to_vec());
            }
        }
        query
            .push(") ORDER BY session_id LIMIT ")
            .push_bind(budget.sql_limit());
        let mut rows = query.build().fetch(&mut **tx);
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
        if sessions
            .iter()
            .all(|row| row.key.as_slice() != plan.session_id().as_bytes())
        {
            return Err(Error::Unknown);
        }
    }

    let access = scoped_token_rows(
        tx,
        &mut budget,
        ContentFamily::AccessTokenStates,
        plan.session_id().as_bytes(),
        &family_ids,
    )
    .await?;
    let refresh = scoped_token_rows(
        tx,
        &mut budget,
        ContentFamily::RefreshTokenStates,
        plan.session_id().as_bytes(),
        &family_ids,
    )
    .await?;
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

async fn scoped_token_rows(
    tx: &mut Transaction<'_, MySql>,
    budget: &mut CaptureBudget,
    family: ContentFamily,
    session_id: &[u8],
    family_ids: &std::collections::BTreeSet<[u8; 16]>,
) -> Result<Vec<CandidateContentRow>, SessionContentCaptureError> {
    use SessionContentCaptureError as Error;
    let (table, index) = match family {
        ContentFamily::AccessTokenStates => (
            "unified_auth_access_token",
            "ix_unified_access_token_session",
        ),
        ContentFamily::RefreshTokenStates => {
            ("unified_auth_refresh_token", "ix_unified_refresh_session")
        }
        _ => return Err(Error::Invalid),
    };
    let mut query = sqlx::QueryBuilder::<MySql>::new(format!(
        "SELECT LEFT(t.token_id,17) AS token_id,LEFT(t.session_id,17) AS session_id,LEFT(t.family_id,17) AS family_id,LEFT(t.token_digest,33) AS token_digest,t.generation,LEFT(t.token_state,17) AS token_state,t.expires_at FROM {table} t FORCE INDEX ({index}) WHERE t.session_id="
    ));
    query.push_bind(session_id.to_vec());
    query.push(" OR t.session_id IN (SELECT s.session_id FROM unified_auth_session s WHERE s.family_id IN (");
    {
        let mut separated = query.separated(",");
        for family_id in family_ids {
            separated.push_bind(family_id.to_vec());
        }
    }
    query
        .push(")) ORDER BY t.token_id LIMIT ")
        .push_bind(budget.sql_limit());
    let mut rows = query.build().fetch(&mut **tx);
    let mut result = Vec::new();
    while let Some(row) = rows.try_next().await.map_err(|_| Error::Unknown)? {
        let key = id(row.try_get("token_id").map_err(|_| Error::Unknown)?)?;
        let session = id(row.try_get("session_id").map_err(|_| Error::Unknown)?)?;
        let token_family = id(row.try_get("family_id").map_err(|_| Error::Unknown)?)?;
        if session != *session_id && !family_ids.contains(&token_family) {
            return Err(Error::Unknown);
        }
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
