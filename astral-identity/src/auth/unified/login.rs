//! Durable issuance for one authenticated unified identity and selected card.

use std::{
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::UnifiedRefreshVerifier;
use astral_common::{
    config::JwtTokenProfile, middleware::constant_time_eq,
    password_hash::bounded_argon2id_password_hash,
};
use astral_db::{
    unified_session_operation::{
        claim_session_writer_in_tx, verify_session_writer_in_tx, SessionOperationClaim,
        SessionOperationError, SessionOperationWriter,
    },
    UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use policy_engine::unified_rules::CandidateSessionBinding;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySql, MySqlPool, Row, Transaction};
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::{
    PreparedUnifiedAccess, PreparedUnifiedRefresh, UnifiedAccessIssuer, UnifiedRefreshIssuer,
};

#[path = "login/card_options.rs"]
mod card_options;
#[path = "login/credential_revocation.rs"]
mod credential_revocation;
#[path = "login/factor.rs"]
mod factor;
#[path = "login/factor_change.rs"]
mod factor_change;
pub(crate) use factor::verify_self_factor;
pub(crate) use factor_change::FactorChange;
#[path = "login/generation.rs"]
mod generation;
#[path = "login/invalidation_proof.rs"]
mod invalidation_proof;
#[path = "login/live.rs"]
mod live;
#[path = "login/refresh.rs"]
mod refresh;
#[path = "login/revocation.rs"]
mod revocation;
#[path = "login/session_barrier_relay.rs"]
mod session_barrier_relay;
#[path = "login/session_fence_coordinator.rs"]
mod session_fence_coordinator;
#[path = "login/session_fence_delivery.rs"]
mod session_fence_delivery;
#[path = "login/session_fence_lifecycle.rs"]
mod session_fence_lifecycle;
#[path = "login/session_fence_prepare.rs"]
mod session_fence_prepare;
#[path = "login/session_fence_publish.rs"]
mod session_fence_publish;
#[path = "login/session_fence_reconcile.rs"]
mod session_fence_reconcile;
#[path = "login/session_fence_source.rs"]
mod session_fence_source;
#[path = "login/session_fence_source_reconcile.rs"]
mod session_fence_source_reconcile;
#[path = "login/session_fence_witnessed_commit.rs"]
mod session_fence_witnessed_commit;
#[path = "login/switch.rs"]
mod switch;
#[path = "login/switch_proof.rs"]
mod switch_proof;

pub use card_options::{UnifiedCardOption, UnifiedCardOptions};
pub use session_barrier_relay::{
    SessionBarrierRelayAuthorities, SessionBarrierRelayError, SessionBarrierRelayState,
    SessionBarrierRelayTick, SessionBarrierRelayWorker,
};
pub use session_fence_coordinator::RefreshFenceCoordinatorAuthorities;
pub use session_fence_delivery::{
    SessionNoticeDeliveryAttempt, SessionNoticeDeliveryError, SessionNoticeDeliveryObservation,
    SessionNoticeDeliveryProof, SessionNoticeDeliveryState,
};
pub use session_fence_prepare::{
    RefreshFencePrepareError, RefreshFencePrepareRequest, UnifiedSessionFenceSigner,
};
pub use session_fence_publish::{
    RefreshFencePublicationError, RefreshFencePublicationReceipt, RefreshFencePublicationRequest,
    UncommittedRefreshFencePublication,
};
pub use session_fence_reconcile::{
    RefreshFencePrepareReceipt, RefreshFenceReconcileAuthorities, RefreshFenceReconcileRequest,
};
pub use session_fence_source::{
    RefreshFencedSourceError, RefreshFencedSourceRequest, UncommittedFencedRefreshSource,
};
pub use session_fence_source_reconcile::{
    CommittedFencedRefreshSource, PendingWitnessRefreshObservation,
    RefreshFencedSourceReconcileError, RefreshFencedSourceReconcileRequest,
    SettledWitnessRefreshObservation,
};
pub use session_fence_witnessed_commit::{
    PreparedWitnessedRefreshCommit, WitnessedRefreshCommitOptions,
};

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedLoginError {
    #[error("invalid login input")]
    InvalidInput,
    #[error("invalid credentials or card")]
    InvalidCredentials,
    #[error("multi-factor authentication is required")]
    MfaRequired,
    #[error("login operation conflicts with a previous operation")]
    Conflict,
    #[error("login outcome is unknown; reconcile the same operation")]
    Unknown,
}

/// Returned only after the exact committed session and credential are reread.
/// Token bytes are sensitive and must not be logged or persisted by callers.
pub struct IssuedUnifiedSession {
    issuance: Option<policy_engine::unified_request_fence::LocalFenceObservation>,
    pub identity: CandidateIdentity,
    access: PreparedUnifiedAccess,
    refresh: PreparedUnifiedRefresh,
}

impl IssuedUnifiedSession {
    pub(crate) fn local_notice(&self) -> astral_common::unified_gateway::LocalSessionNotice {
        let c = &self.access.claims;
        astral_common::unified_gateway::LocalSessionNotice(
            self.identity,
            policy_engine::unified_rules::CandidateTokenSession {
                binding: CandidateSessionBinding {
                    session_id: c.session_id,
                    token_id: c.token_id,
                    family_id: c.family_id,
                    generation: c.session_version,
                    epoch: c.session_epoch,
                },
                token_expires_at: c.exp as i64,
                token_digest: digest(self.access_token()),
            },
            self.issuance.clone(),
        )
    }
    pub fn access_token(&self) -> &str {
        &self.access.token
    }
    pub fn refresh_token(&self) -> &str {
        &self.refresh.token
    }
    pub fn access_expires_at(&self) -> u64 {
        self.access.claims.exp
    }
    pub fn refresh_expires_at(&self) -> u64 {
        self.refresh.claims.exp
    }
}

/// Deployment-owned Identity service; database and signing profiles are fixed
/// at startup. Credential changes must increment generation transactionally.
/// Before exposing this service, callers must verify the identity security schema
/// against the pinned writer and prevent unauthorized DDL changes. Construction
/// alone does not perform the asynchronous schema verification.
pub struct UnifiedLoginService {
    issued: arc_swap::ArcSwap<live::Local>,
    relay_ready: Arc<tokio::sync::Notify>,
    rotation_work: Arc<tokio::sync::Notify>,
    credential_work: Arc<tokio::sync::Notify>,
    instance_id: AuthorizationId,
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    access: UnifiedAccessIssuer,
    refresh: UnifiedRefreshIssuer,
    refresh_verifier: UnifiedRefreshVerifier,
    dummy_hash: String,
    hashing: Arc<Semaphore>,
    timeout: Duration,
    revoked: Arc<crate::auth::unified::fence_consumer::RevokedSessionSet>,
    rollback_witness_pin: Option<([u8; 32], [u8; 32])>,
}

/// A cancellation during COMMIT must still wake the owner. The signal
/// conveys no outcome: the worker independently verifies each durable row.
struct CommitWake<'a>(Option<&'a tokio::sync::Notify>);

impl<'a> CommitWake<'a> {
    fn new(signal: &'a tokio::sync::Notify) -> Self {
        Self(Some(signal))
    }

    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CommitWake<'_> {
    fn drop(&mut self) {
        if let Some(signal) = self.0 {
            signal.notify_one();
        }
    }
}

#[cfg(test)]
#[test]
fn cancelled_commit_wakes_relay_but_replicated_notification_replaces_it() {
    use futures_util::FutureExt;
    let signal = tokio::sync::Notify::new();
    CommitWake::new(&signal).disarm();
    assert_eq!(signal.notified().now_or_never(), None);
    drop(CommitWake::new(&signal));
    assert_eq!(signal.notified().now_or_never(), Some(()));
    assert_eq!(signal.notified().now_or_never(), None);
}

impl UnifiedLoginService {
    pub(crate) fn rotation_work(&self) -> Arc<tokio::sync::Notify> {
        self.rotation_work.clone()
    }

    pub(super) fn credential_relay(
        &self,
    ) -> (
        MySqlPool,
        UnifiedDatabaseAuthority,
        Arc<tokio::sync::Notify>,
    ) {
        (
            self.pool.clone(),
            self.authority.clone(),
            self.credential_work.clone(),
        )
    }

    async fn commit_rotation(&self, tx: sqlx::Transaction<'_, sqlx::MySql>) -> sqlx::Result<()> {
        let _wake = CommitWake::new(&self.rotation_work);
        tx.commit().await
    }

    async fn commit_credential(&self, tx: sqlx::Transaction<'_, sqlx::MySql>) -> sqlx::Result<()> {
        let _wake = CommitWake::new(&self.credential_work);
        tx.commit().await
    }
}

struct Credential {
    id: AuthorizationId,
    user: AuthorizationId,
    login: Vec<u8>,
    generation: NonZeroU64,
    hash: String,
    active: bool,
    mfa_required: bool,
}

#[derive(Clone)]
struct Issue {
    operation: AuthorizationId,
    identity: CandidateIdentity,
    credential: AuthorizationId,
    credential_generation: NonZeroU64,
    session: AuthorizationId,
    family: AuthorizationId,
    access_token: AuthorizationId,
    refresh_token: AuthorizationId,
    issued_at: i64,
    access_expires: i64,
    refresh_expires: i64,
    access_digest: [u8; 32],
    refresh_digest: [u8; 32],
}

fn id() -> AuthorizationId {
    AuthorizationId::from_bytes(*Uuid::new_v4().as_bytes())
}
fn decode_id(value: Vec<u8>) -> Result<AuthorizationId, UnifiedLoginError> {
    let value: [u8; 16] = value.try_into().map_err(|_| UnifiedLoginError::Unknown)?;
    if value == [0; 16] {
        return Err(UnifiedLoginError::Unknown);
    }
    Ok(AuthorizationId::from_bytes(value))
}
fn decode_generation(value: u64) -> Result<NonZeroU64, UnifiedLoginError> {
    NonZeroU64::new(value)
        .filter(|value| value.get() != u64::MAX)
        .ok_or(UnifiedLoginError::Unknown)
}
fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}
fn unknown<T>(_: T) -> UnifiedLoginError {
    UnifiedLoginError::Unknown
}

fn operation_error(error: SessionOperationError) -> UnifiedLoginError {
    match error {
        SessionOperationError::Invalid => UnifiedLoginError::InvalidInput,
        SessionOperationError::Conflict => UnifiedLoginError::Conflict,
        SessionOperationError::Unknown => UnifiedLoginError::Unknown,
    }
}

async fn database_time(tx: &mut Transaction<'_, MySql>) -> Result<i64, UnifiedLoginError> {
    // Consume both results before trusting the sample. Never carry a pooled
    // session's timestamp override into issuance, expiry or readback checks.
    use sqlx::Executor;
    let rows = tx
        .fetch_all("SET timestamp=DEFAULT; SELECT CAST(UNIX_TIMESTAMP() AS SIGNED) AS writer_time")
        .await
        .map_err(unknown)?;
    let [row] = rows.as_slice() else {
        return Err(UnifiedLoginError::Unknown);
    };
    let now: i64 = row.try_get("writer_time").map_err(unknown)?;
    let local = i64::try_from(jsonwebtoken::get_current_timestamp()).map_err(unknown)?;
    if now <= 0 || now.abs_diff(local) > 30 {
        return Err(UnifiedLoginError::Unknown);
    }
    Ok(now)
}

async fn lock_authenticated_credential(
    tx: &mut Transaction<'_, MySql>,
    credential: &Credential,
) -> Result<(), UnifiedLoginError> {
    check_authenticated_credential(tx, credential, true).await
}

async fn has_other_active_tokens(
    tx: &mut Transaction<'_, MySql>,
    session: AuthorizationId,
    family: AuthorizationId,
    access: AuthorizationId,
    refresh: AuthorizationId,
) -> Result<bool, UnifiedLoginError> {
    let stray: i64 = sqlx::query_scalar("SELECT CAST(EXISTS(SELECT 1 FROM unified_auth_access_token WHERE session_id=? AND family_id=? AND token_state='ACTIVE' AND token_id<>?) OR EXISTS(SELECT 1 FROM unified_auth_refresh_token WHERE session_id=? AND family_id=? AND token_state='ACTIVE' AND token_id<>?) AS SIGNED)")
        .bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(access.as_bytes().as_slice())
        .bind(session.as_bytes().as_slice()).bind(family.as_bytes().as_slice()).bind(refresh.as_bytes().as_slice())
        .fetch_one(&mut **tx).await.map_err(unknown)?;
    Ok(stray != 0)
}

async fn check_authenticated_credential(
    tx: &mut Transaction<'_, MySql>,
    credential: &Credential,
    locking: bool,
) -> Result<(), UnifiedLoginError> {
    let sql = if locking {
        "SELECT LEFT(user_id,17) AS user_id, LEFT(login_name,256) AS login_name, LEFT(password_hash,1025) AS password_hash, LEFT(credential_state,17) AS credential_state, generation, IF(mfa_required=1 OR EXISTS(SELECT 1 FROM unified_auth_user_mfa m WHERE m.user_id=k.user_id),1,0) AS mfa_required FROM unified_auth_credential k WHERE credential_id=? FOR UPDATE"
    } else {
        "SELECT LEFT(user_id,17) AS user_id, LEFT(login_name,256) AS login_name, LEFT(password_hash,1025) AS password_hash, LEFT(credential_state,17) AS credential_state, generation, IF(mfa_required=1 OR EXISTS(SELECT 1 FROM unified_auth_user_mfa m WHERE m.user_id=k.user_id),1,0) AS mfa_required FROM unified_auth_credential k WHERE credential_id=?"
    };
    let row = sqlx::query(sql)
        .bind(credential.id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(unknown)?
        .ok_or(UnifiedLoginError::InvalidCredentials)?;
    let hash: Vec<u8> = row.try_get("password_hash").map_err(unknown)?;
    let login: Vec<u8> = row.try_get("login_name").map_err(unknown)?;
    let state: Vec<u8> = row.try_get("credential_state").map_err(unknown)?;
    let mfa: i64 = row.try_get("mfa_required").map_err(unknown)?;
    if decode_id(row.try_get("user_id").map_err(unknown)?)? != credential.user
        || decode_generation(row.try_get("generation").map_err(unknown)?)? != credential.generation
        || login != credential.login
        || !constant_time_eq(&hash, credential.hash.as_bytes())
        || state != b"ACTIVE"
        || mfa != i64::from(credential.mfa_required)
    {
        return Err(UnifiedLoginError::InvalidCredentials);
    }
    Ok(())
}

impl UnifiedLoginService {
    /// Recover only an already committed login; this never creates a key,
    /// session or token. An absent or changed record remains UNKNOWN.
    pub async fn reconcile_issue(
        &self,
        operation: AuthorizationId,
        login_name: &str,
        password: String,
        user_card: AuthorizationId,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        if operation.as_bytes() == &[0; 16]
            || user_card.as_bytes() == &[0; 16]
            || login_name.is_empty()
            || login_name.len() > 255
            || login_name.trim() != login_name
            || password.is_empty()
            || password.len() > 1024
        {
            return Err(UnifiedLoginError::InvalidInput);
        }
        if astral_generation::request_control().is_some() {
            return self
                .live_issue(operation, login_name.as_bytes(), password, user_card, true)
                .await;
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            let start = generation::Issuance::start()?;
            let credential = self.authenticate(login_name.as_bytes(), password).await?;
            let mut connection = self.pool.acquire().await.map_err(unknown)?;
            connection.close_on_drop();
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *connection)
                .await
                .map_err(unknown)?;
            let mut tx = connection
                .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
                .await
                .map_err(unknown)?;
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(unknown)?;
            verify_session_writer_in_tx(
                &mut tx,
                &self.authority,
                operation,
                credential.user,
                SessionOperationWriter::Login,
            )
            .await
            .map_err(operation_error)?;
            let issue = self
                .load_issue(&mut tx, operation, false)
                .await?
                .ok_or(UnifiedLoginError::Unknown)?;
            if issue.identity.user_id != credential.user
                || issue.identity.user_card_id != user_card
                || issue.credential != credential.id
                || issue.credential_generation != credential.generation
            {
                return Err(UnifiedLoginError::Conflict);
            }
            check_authenticated_credential(&mut tx, &credential, false)
                .await
                .map_err(unknown)?;
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(unknown)?;
            tx.rollback().await.map_err(unknown)?;
            drop(connection);
            let (access, refresh) = self.recreate(&issue)?;
            self.verify_issue(&issue, &credential).await?;
            if self.revoked.contains(issue.session) {
                return Err(UnifiedLoginError::InvalidCredentials);
            }
            let now = jsonwebtoken::get_current_timestamp();
            if access.claims.exp <= now || refresh.claims.exp <= now {
                return Err(UnifiedLoginError::Unknown);
            }
            Ok(IssuedUnifiedSession {
                issuance: start.map(|s| s.register(&issue)).transpose()?,
                identity: issue.identity,
                access,
                refresh,
            })
        })
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = if result.is_ok() {
            "verified"
        } else {
            "unavailable"
        };
        metrics::counter!("astral_unified_login_reconcile_total", "outcome" => outcome)
            .increment(1);
        metrics::histogram!("astral_unified_login_reconcile_seconds")
            .record(started.elapsed().as_secs_f64());
        result
    }

    pub fn new(
        pool: MySqlPool,
        authority: UnifiedDatabaseAuthority,
        access: &JwtTokenProfile,
        refresh: &JwtTokenProfile,
        timeout: Duration,
    ) -> Result<Self, UnifiedLoginError> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let access = UnifiedAccessIssuer::new(access).map_err(unknown)?;
        let refresh_verifier = UnifiedRefreshVerifier::new(refresh).map_err(unknown)?;
        let refresh = UnifiedRefreshIssuer::new(refresh).map_err(unknown)?;
        if constant_time_eq(&access.key_fingerprint, &refresh.core.key_fingerprint)
            || access.kid == refresh.core.kid
            || access.audience == refresh.core.audience
        {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let dummy_hash =
            crate::auth::hash_password(&Uuid::new_v4().to_string()).map_err(unknown)?;
        Ok(Self {
            issued: Default::default(),
            instance_id: id(),
            relay_ready: Default::default(),
            rotation_work: Default::default(),
            credential_work: Default::default(),
            pool,
            authority,
            access,
            refresh,
            refresh_verifier,
            dummy_hash,
            hashing: Arc::new(Semaphore::new(8)),
            timeout,
            revoked: Arc::new(crate::auth::unified::fence_consumer::RevokedSessionSet::new(4096)),
            rollback_witness_pin: None,
        })
    }

    /// Fix the independent witness identity and root before sharing the
    /// service. This is configuration only, not a runtime admission gate.
    pub fn with_rollback_witness_pin(
        mut self,
        witness: &UnifiedDatabaseAuthority,
        root: [u8; 32],
    ) -> Result<Self, UnifiedLoginError> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&root)
            .map_err(|_| UnifiedLoginError::InvalidInput)?;
        if key.is_weak()
            || witness.server_id() == self.authority.server_id()
            || self.rollback_witness_pin.is_some()
        {
            return Err(UnifiedLoginError::InvalidInput);
        }
        self.rollback_witness_pin = Some((witness.fingerprint(), root));
        Ok(self)
    }

    /// Shared deny-only accelerator fed by the node session-fence consumer.
    /// It never proves that a session is active or replaces the authority read.
    pub fn revoked_sessions(&self) -> Arc<crate::auth::unified::fence_consumer::RevokedSessionSet> {
        self.revoked.clone()
    }

    /// Verify a local credential and durably issue a session once per stable
    /// operation ID. On uncertainty retry only the same operation and inputs.
    pub async fn issue(
        &self,
        operation: AuthorizationId,
        login_name: &str,
        password: String,
        user_card: AuthorizationId,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        self.issue_with_factor(operation, login_name, password, user_card, None)
            .await
    }

    pub async fn issue_with_factor(
        &self,
        operation: AuthorizationId,
        login_name: &str,
        password: String,
        user_card: AuthorizationId,
        factor: Option<String>,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        if operation.as_bytes() == &[0; 16]
            || user_card.as_bytes() == &[0; 16]
            || login_name.is_empty()
            || login_name.len() > 255
            || login_name.trim() != login_name
            || password.is_empty()
            || password.len() > 1024
        {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let login_name = login_name.as_bytes().to_vec();
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.timeout,
            self.issue_inner(operation, login_name, password, user_card, factor),
        )
        .await
        .unwrap_or(Err(UnifiedLoginError::Unknown));
        let outcome = match &result {
            Ok(_) => "issued",
            Err(UnifiedLoginError::InvalidInput) => "invalid_input",
            Err(UnifiedLoginError::InvalidCredentials | UnifiedLoginError::MfaRequired) => {
                "rejected"
            }
            Err(UnifiedLoginError::Conflict) => "conflict",
            Err(UnifiedLoginError::Unknown) => "unknown",
        };
        metrics::counter!("astral_unified_login_total", "outcome" => outcome).increment(1);
        metrics::histogram!("astral_unified_login_seconds").record(started.elapsed().as_secs_f64());
        tracing::info!(operation_id = %operation, outcome, elapsed_ms = started.elapsed().as_millis() as u64, "unified login finished");
        result
    }

    async fn issue_inner(
        &self,
        operation: AuthorizationId,
        login: Vec<u8>,
        password: String,
        user_card: AuthorizationId,
        factor: Option<String>,
    ) -> Result<IssuedUnifiedSession, UnifiedLoginError> {
        if astral_generation::request_control().is_some() {
            if factor.is_some() {
                return Err(UnifiedLoginError::MfaRequired);
            }
            return self
                .live_issue(operation, &login, password, user_card, false)
                .await;
        }
        let start = generation::Issuance::start()?;
        let credential = self.authenticate_password(&login, password).await?;
        if credential.mfa_required && factor.is_none() {
            return Err(UnifiedLoginError::MfaRequired);
        }
        if !credential.mfa_required && factor.is_some() {
            return Err(UnifiedLoginError::InvalidInput);
        }
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(unknown)?;
        let proof = if let Some(code) = factor {
            self.authority
                .verify_in_tx(&mut tx)
                .await
                .map_err(unknown)?;
            lock_authenticated_credential(&mut tx, &credential).await?;
            match factor::verify(&mut tx, operation, &credential, &code).await? {
                Some(proof) => Some(proof),
                None => {
                    tx.commit().await.map_err(unknown)?;
                    return Err(UnifiedLoginError::InvalidCredentials);
                }
            }
        } else {
            None
        };
        let staged = self.stage(&mut tx, operation, &credential, user_card).await;
        let (issue, access, refresh) = match staged {
            Ok(result) => result,
            Err(error) => {
                tx.rollback().await.map_err(unknown)?;
                return Err(error);
            }
        };
        if let Some(proof) = proof {
            proof
                .record(&mut tx, operation, &credential, Some(issue.family))
                .await?;
        }
        let issuance = start.map(|s| s.register(&issue)).transpose()?;
        tx.commit().await.map_err(unknown)?;
        drop(connection);
        self.verify_issue(&issue, &credential).await?;
        Ok(IssuedUnifiedSession {
            issuance,
            identity: issue.identity,
            access,
            refresh,
        })
    }

    async fn authenticate(
        &self,
        login: &[u8],
        password: String,
    ) -> Result<Credential, UnifiedLoginError> {
        let credential = self.authenticate_password(login, password).await?;
        if credential.mfa_required {
            return Err(UnifiedLoginError::MfaRequired);
        }
        Ok(credential)
    }
    async fn authenticate_password(
        &self,
        login: &[u8],
        password: String,
    ) -> Result<Credential, UnifiedLoginError> {
        let credential = if astral_generation::request_control().is_some() {
            live::lookup(login)?
        } else {
            self.read_credential(login).await?
        };
        let usable_hash = credential
            .as_ref()
            .is_some_and(|value| bounded_argon2id_password_hash(&value.hash));
        let hash = credential
            .as_ref()
            .filter(|_| usable_hash)
            .map_or_else(|| self.dummy_hash.clone(), |value| value.hash.clone());
        let permit = self
            .hashing
            .clone()
            .try_acquire_owned()
            .map_err(|_| UnifiedLoginError::Unknown)?;
        let valid = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            crate::auth::verify_password(&password, &hash).is_ok()
        })
        .await
        .map_err(unknown)?;
        let Some(credential) = credential.filter(|value| value.active && valid && usable_hash)
        else {
            return Err(UnifiedLoginError::InvalidCredentials);
        };
        Ok(credential)
    }

    async fn read_credential(&self, login: &[u8]) -> Result<Option<Credential>, UnifiedLoginError> {
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        let row = sqlx::query("SELECT LEFT(credential_id,17) AS credential_id, LEFT(user_id,17) AS user_id, LEFT(password_hash,1025) AS password_hash, LEFT(credential_state,17) AS credential_state, generation, IF(mfa_required=1 OR EXISTS(SELECT 1 FROM unified_auth_user_mfa m WHERE m.user_id=k.user_id),1,0) AS mfa_required FROM unified_auth_credential k WHERE login_name=?")
            .bind(login).fetch_optional(&mut *tx).await.map_err(unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        tx.rollback().await.map_err(unknown)?;
        row.map(|row| {
            let state: Vec<u8> = row.try_get("credential_state").map_err(unknown)?;
            let mfa: i64 = row.try_get("mfa_required").map_err(unknown)?;
            if !matches!(state.as_slice(), b"ACTIVE" | b"DISABLED" | b"REVOKED")
                || !matches!(mfa, 0 | 1)
            {
                return Err(UnifiedLoginError::Unknown);
            }
            Ok(Credential {
                id: decode_id(row.try_get("credential_id").map_err(unknown)?)?,
                user: decode_id(row.try_get("user_id").map_err(unknown)?)?,
                login: login.to_vec(),
                generation: decode_generation(row.try_get("generation").map_err(unknown)?)?,
                hash: String::from_utf8(row.try_get("password_hash").map_err(unknown)?)
                    .map_err(unknown)?,
                active: state == b"ACTIVE",
                mfa_required: mfa == 1,
            })
        })
        .transpose()
    }

    async fn stage(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        credential: &Credential,
        card: AuthorizationId,
    ) -> Result<(Issue, PreparedUnifiedAccess, PreparedUnifiedRefresh), UnifiedLoginError> {
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        let claim = claim_session_writer_in_tx(
            tx,
            &self.authority,
            operation,
            credential.user,
            SessionOperationWriter::Login,
        )
        .await
        .map_err(operation_error)?;
        lock_authenticated_credential(tx, credential).await?;
        let stored = self.load_issue(tx, operation, true).await?;
        if let (SessionOperationClaim::Existing, Some(issue)) = (claim, stored.as_ref()) {
            if issue.identity.user_id != credential.user
                || issue.identity.user_card_id != card
                || issue.credential != credential.id
                || issue.credential_generation != credential.generation
            {
                return Err(UnifiedLoginError::Conflict);
            }
            let (access, refresh) = self.recreate(issue)?;
            return Ok((issue.clone(), access, refresh));
        }
        if claim != SessionOperationClaim::New || stored.is_some() {
            return Err(UnifiedLoginError::Unknown);
        }
        let now = database_time(tx).await?;
        let row = sqlx::query("SELECT LEFT(i.identity_card_id,17) AS identity_card_id, LEFT(c.tenant_id,17) AS tenant_id, i.valid_until AS identity_until, c.valid_until AS card_until FROM memory_user u JOIN memory_identity_card i ON i.user_id=u.user_id JOIN memory_user_card c ON c.user_id=u.user_id JOIN memory_tenant t ON t.tenant_id=c.tenant_id WHERE u.user_id=? AND c.user_card_id=? AND u.user_state='ACTIVE' AND i.identity_state='ACTIVE' AND c.status='ACTIVE' AND t.tenant_state='ACTIVE' AND (i.valid_from IS NULL OR i.valid_from<=?) AND (i.valid_until IS NULL OR i.valid_until>?) AND (c.valid_from IS NULL OR c.valid_from<=?) AND (c.valid_until IS NULL OR c.valid_until>?) FOR UPDATE")
            .bind(credential.user.as_bytes().as_slice()).bind(card.as_bytes().as_slice())
            .bind(now).bind(now).bind(now).bind(now).fetch_optional(&mut **tx).await.map_err(unknown)?
            .ok_or(UnifiedLoginError::InvalidCredentials)?;
        let identity = CandidateIdentity {
            user_id: credential.user,
            identity_card_id: decode_id(row.try_get("identity_card_id").map_err(unknown)?)?,
            user_card_id: card,
            tenant_id: decode_id(row.try_get("tenant_id").map_err(unknown)?)?,
        };
        let session = CandidateSessionBinding {
            session_id: id(),
            token_id: id(),
            family_id: id(),
            generation: NonZeroU64::MIN,
            epoch: NonZeroU64::MIN,
        };
        let refresh_id = id();
        let issued_at =
            now.min(i64::try_from(jsonwebtoken::get_current_timestamp()).map_err(unknown)?);
        let identity_until: Option<i64> = row.try_get("identity_until").map_err(unknown)?;
        let card_until: Option<i64> = row.try_get("card_until").map_err(unknown)?;
        let card_expiry = identity_until
            .into_iter()
            .chain(card_until)
            .min()
            .unwrap_or(i64::MAX);
        let refresh = self
            .refresh
            .prepare_capped(
                identity.user_id,
                session,
                refresh_id,
                issued_at as u64,
                u64::try_from(card_expiry).map_err(unknown)?,
            )
            .map_err(unknown)?;
        let access = self
            .access
            .prepare_capped(identity, session, issued_at as u64, refresh.claims.exp)
            .map_err(unknown)?;
        let access_expires = i64::try_from(access.claims.exp).map_err(unknown)?;
        let refresh_expires = i64::try_from(refresh.claims.exp).map_err(unknown)?;
        let session_expires = refresh_expires;
        let issue = Issue {
            operation,
            identity,
            credential: credential.id,
            credential_generation: credential.generation,
            session: session.session_id,
            family: session.family_id,
            access_token: session.token_id,
            refresh_token: refresh_id,
            issued_at,
            access_expires,
            refresh_expires,
            access_digest: digest(&access.token),
            refresh_digest: digest(&refresh.token),
        };
        sqlx::query("INSERT INTO unified_auth_session_family (family_id,user_id,generation,family_state,expires_at) VALUES (?,?,1,'ACTIVE',?)")
            .bind(issue.family.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(session_expires).execute(&mut **tx).await.map_err(unknown)?;
        sqlx::query("INSERT INTO unified_auth_session (session_id,user_id,identity_card_id,user_card_id,tenant_id,family_id,credential_id,credential_generation,session_version,session_epoch,session_state,expires_at) VALUES (?,?,?,?,?,?,?,?,1,1,'ACTIVE',?)")
            .bind(issue.session.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.identity_card_id.as_bytes().as_slice()).bind(card.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).bind(issue.family.as_bytes().as_slice()).bind(issue.credential.as_bytes().as_slice()).bind(issue.credential_generation.get()).bind(session_expires).execute(&mut **tx).await.map_err(unknown)?;
        sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',?)")
            .bind(issue.access_token.as_bytes().as_slice()).bind(issue.session.as_bytes().as_slice()).bind(issue.family.as_bytes().as_slice()).bind(issue.access_digest.as_slice()).bind(access_expires).execute(&mut **tx).await.map_err(unknown)?;
        sqlx::query("INSERT INTO unified_auth_refresh_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) VALUES (?,?,?,?,1,'ACTIVE',?)")
            .bind(issue.refresh_token.as_bytes().as_slice()).bind(issue.session.as_bytes().as_slice()).bind(issue.family.as_bytes().as_slice()).bind(issue.refresh_digest.as_slice()).bind(refresh_expires).execute(&mut **tx).await.map_err(unknown)?;
        sqlx::query("INSERT INTO unified_auth_session_issue (operation_id,user_id,identity_card_id,user_card_id,tenant_id,credential_id,credential_generation,session_id,family_id,access_token_id,refresh_token_id,issued_at,access_expires_at,refresh_expires_at,access_digest,refresh_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(operation.as_bytes().as_slice()).bind(identity.user_id.as_bytes().as_slice()).bind(identity.identity_card_id.as_bytes().as_slice()).bind(card.as_bytes().as_slice()).bind(identity.tenant_id.as_bytes().as_slice()).bind(issue.credential.as_bytes().as_slice()).bind(issue.credential_generation.get()).bind(issue.session.as_bytes().as_slice()).bind(issue.family.as_bytes().as_slice()).bind(issue.access_token.as_bytes().as_slice()).bind(issue.refresh_token.as_bytes().as_slice()).bind(issued_at).bind(access_expires).bind(refresh_expires).bind(issue.access_digest.as_slice()).bind(issue.refresh_digest.as_slice()).execute(&mut **tx).await.map_err(unknown)?;
        let final_time = database_time(tx).await?;
        if final_time < now || final_time >= session_expires || final_time >= access_expires {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority.verify_in_tx(tx).await.map_err(unknown)?;
        Ok((issue, access, refresh))
    }

    fn recreate(
        &self,
        issue: &Issue,
    ) -> Result<(PreparedUnifiedAccess, PreparedUnifiedRefresh), UnifiedLoginError> {
        let at = u64::try_from(issue.issued_at).map_err(unknown)?;
        let session = CandidateSessionBinding {
            session_id: issue.session,
            token_id: issue.access_token,
            family_id: issue.family,
            generation: NonZeroU64::MIN,
            epoch: NonZeroU64::MIN,
        };
        let access = self
            .access
            .prepare_capped(
                issue.identity,
                session,
                at,
                u64::try_from(issue.access_expires).map_err(unknown)?,
            )
            .map_err(unknown)?;
        let refresh = self
            .refresh
            .prepare_capped(
                issue.identity.user_id,
                session,
                issue.refresh_token,
                at,
                u64::try_from(issue.refresh_expires).map_err(unknown)?,
            )
            .map_err(unknown)?;
        if access.claims.exp as i64 != issue.access_expires
            || refresh.claims.exp as i64 != issue.refresh_expires
            || !constant_time_eq(&digest(&access.token), &issue.access_digest)
            || !constant_time_eq(&digest(&refresh.token), &issue.refresh_digest)
        {
            return Err(UnifiedLoginError::Unknown);
        }
        Ok((access, refresh))
    }

    async fn load_issue(
        &self,
        tx: &mut Transaction<'_, MySql>,
        operation: AuthorizationId,
        locking: bool,
    ) -> Result<Option<Issue>, UnifiedLoginError> {
        let suffix = if locking { " FOR UPDATE" } else { "" };
        let sql = format!(
            "SELECT LEFT(user_id,17) AS user_id, LEFT(identity_card_id,17) AS identity_card_id, LEFT(user_card_id,17) AS user_card_id, LEFT(tenant_id,17) AS tenant_id, LEFT(credential_id,17) AS credential_id, credential_generation, LEFT(session_id,17) AS session_id, LEFT(family_id,17) AS family_id, LEFT(access_token_id,17) AS access_token_id, LEFT(refresh_token_id,17) AS refresh_token_id, issued_at, access_expires_at, refresh_expires_at, LEFT(access_digest,33) AS access_digest, LEFT(refresh_digest,33) AS refresh_digest FROM unified_auth_session_issue WHERE operation_id=?{suffix}"
        );
        let row = sqlx::query(&sql)
            .bind(operation.as_bytes().as_slice())
            .fetch_optional(&mut **tx)
            .await
            .map_err(unknown)?;
        row.map(|row| {
            Ok(Issue {
                operation,
                identity: CandidateIdentity {
                    user_id: decode_id(row.try_get("user_id").map_err(unknown)?)?,
                    identity_card_id: decode_id(row.try_get("identity_card_id").map_err(unknown)?)?,
                    user_card_id: decode_id(row.try_get("user_card_id").map_err(unknown)?)?,
                    tenant_id: decode_id(row.try_get("tenant_id").map_err(unknown)?)?,
                },
                credential: decode_id(row.try_get("credential_id").map_err(unknown)?)?,
                credential_generation: decode_generation(
                    row.try_get("credential_generation").map_err(unknown)?,
                )?,
                session: decode_id(row.try_get("session_id").map_err(unknown)?)?,
                family: decode_id(row.try_get("family_id").map_err(unknown)?)?,
                access_token: decode_id(row.try_get("access_token_id").map_err(unknown)?)?,
                refresh_token: decode_id(row.try_get("refresh_token_id").map_err(unknown)?)?,
                issued_at: row.try_get("issued_at").map_err(unknown)?,
                access_expires: row.try_get("access_expires_at").map_err(unknown)?,
                refresh_expires: row.try_get("refresh_expires_at").map_err(unknown)?,
                access_digest: row
                    .try_get::<Vec<u8>, _>("access_digest")
                    .map_err(unknown)?
                    .try_into()
                    .map_err(unknown)?,
                refresh_digest: row
                    .try_get::<Vec<u8>, _>("refresh_digest")
                    .map_err(unknown)?
                    .try_into()
                    .map_err(unknown)?,
            })
        })
        .transpose()
    }

    async fn session_valid_at(
        tx: &mut Transaction<'_, MySql>,
        issue: &Issue,
        now: i64,
    ) -> Result<bool, UnifiedLoginError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_session s JOIN memory_user u ON u.user_id=s.user_id JOIN memory_identity_card i ON i.identity_card_id=s.identity_card_id AND i.user_id=s.user_id JOIN memory_user_card c ON c.user_card_id=s.user_card_id AND c.user_id=s.user_id AND c.tenant_id=s.tenant_id JOIN memory_tenant t ON t.tenant_id=s.tenant_id JOIN unified_auth_credential k ON k.credential_id=s.credential_id AND k.user_id=s.user_id JOIN unified_auth_session_family f ON f.family_id=s.family_id AND f.user_id=s.user_id JOIN unified_auth_access_token a ON a.session_id=s.session_id AND a.family_id=s.family_id JOIN unified_auth_refresh_token r ON r.session_id=s.session_id AND r.family_id=s.family_id WHERE s.session_id=? AND s.user_id=? AND s.identity_card_id=? AND s.user_card_id=? AND s.tenant_id=? AND s.family_id=? AND s.credential_id=? AND s.credential_generation=? AND s.session_version=1 AND s.session_epoch=1 AND s.session_state='ACTIVE' AND s.expires_at>? AND u.user_state='ACTIVE' AND i.identity_state='ACTIVE' AND (i.valid_from IS NULL OR i.valid_from<=?) AND (i.valid_until IS NULL OR i.valid_until>?) AND c.status='ACTIVE' AND (c.valid_from IS NULL OR c.valid_from<=?) AND (c.valid_until IS NULL OR c.valid_until>?) AND t.tenant_state='ACTIVE' AND k.credential_state='ACTIVE' AND k.generation=? AND f.family_state='ACTIVE' AND f.generation=1 AND f.expires_at=s.expires_at AND f.expires_at>? AND a.token_id=? AND a.token_state='ACTIVE' AND a.generation=1 AND a.token_digest=? AND a.expires_at=? AND a.expires_at>? AND r.token_id=? AND r.token_state='ACTIVE' AND r.generation=1 AND r.token_digest=? AND r.expires_at=? AND r.expires_at>?")
            .bind(issue.session.as_bytes().as_slice()).bind(issue.identity.user_id.as_bytes().as_slice()).bind(issue.identity.identity_card_id.as_bytes().as_slice()).bind(issue.identity.user_card_id.as_bytes().as_slice()).bind(issue.identity.tenant_id.as_bytes().as_slice()).bind(issue.family.as_bytes().as_slice()).bind(issue.credential.as_bytes().as_slice()).bind(issue.credential_generation.get()).bind(now).bind(now).bind(now).bind(now).bind(now).bind(issue.credential_generation.get()).bind(now).bind(issue.access_token.as_bytes().as_slice()).bind(issue.access_digest.as_slice()).bind(issue.access_expires).bind(now).bind(issue.refresh_token.as_bytes().as_slice()).bind(issue.refresh_digest.as_slice()).bind(issue.refresh_expires).bind(now).fetch_one(&mut **tx).await.map_err(unknown)?;
        Ok(count == 1
            && astral_db::unified_session_candidate::family_has_assurance(
                tx,
                issue.family,
                issue.credential,
                issue.identity.user_id,
                issue.credential_generation,
                false,
            )
            .await
            .map_err(unknown)?)
    }

    async fn verify_issue(
        &self,
        issue: &Issue,
        credential: &Credential,
    ) -> Result<(), UnifiedLoginError> {
        let mut connection = self.pool.acquire().await.map_err(unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        verify_session_writer_in_tx(
            &mut tx,
            &self.authority,
            issue.operation,
            issue.identity.user_id,
            SessionOperationWriter::Login,
        )
        .await
        .map_err(unknown)?;
        check_authenticated_credential(&mut tx, credential, false)
            .await
            .map_err(unknown)?;
        let now = database_time(&mut tx).await?;
        let stored = self
            .load_issue(&mut tx, issue.operation, false)
            .await?
            .ok_or(UnifiedLoginError::Unknown)?;
        if stored.identity != issue.identity
            || stored.credential != issue.credential
            || stored.credential_generation != issue.credential_generation
            || stored.session != issue.session
            || stored.family != issue.family
            || stored.access_token != issue.access_token
            || stored.refresh_token != issue.refresh_token
            || stored.issued_at != issue.issued_at
            || stored.access_expires != issue.access_expires
            || stored.refresh_expires != issue.refresh_expires
            || !constant_time_eq(&stored.access_digest, &issue.access_digest)
            || !constant_time_eq(&stored.refresh_digest, &issue.refresh_digest)
        {
            return Err(UnifiedLoginError::Unknown);
        }
        if has_other_active_tokens(
            &mut tx,
            issue.session,
            issue.family,
            issue.access_token,
            issue.refresh_token,
        )
        .await?
        {
            return Err(UnifiedLoginError::Unknown);
        }
        if !Self::session_valid_at(&mut tx, issue, now).await? {
            return Err(UnifiedLoginError::Unknown);
        }
        let final_time = database_time(&mut tx).await?;
        if final_time < now || !Self::session_valid_at(&mut tx, issue, final_time).await? {
            return Err(UnifiedLoginError::Unknown);
        }
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(unknown)?;
        tx.rollback().await.map_err(unknown)?;
        Ok(())
    }
}
