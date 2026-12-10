//! Durable replay claims for authenticated unified SDK requests.
//!
//! The owning service must pin the app, verify the Gateway and manifest,
//! establish mappings and policy, and retain an UNKNOWN intent for explicit
//! reconciliation. A replay receipt is never an authorization or commit proof.

use std::{
    fmt,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::VerifiedUnifiedSdkEnvelope;
use astral_sdk_contracts::MAX_REQUEST_CLOCK_SKEW_MS;
use sha2::{Digest, Sha256};
use sqlx::{Connection, MySqlPool, Row};
use uuid::Uuid;

use crate::{unified_authority::database_time, UnifiedDatabaseAuthority};

mod retention;
mod retention_schema;
mod schema;
mod transaction_lock;
pub use retention::{
    UnifiedSdkReplayRetention, UnifiedSdkRetentionError, UnifiedSdkRetentionReceipt,
};
pub use schema::{verify_unified_sdk_replay_schema, UnifiedSdkReplaySchemaError};
pub use transaction_lock::LockedUnifiedSdkReplay;

const TIME_MARGIN_MS: u64 = 1_000;
const RETENTION_MARGIN_MS: u64 = 60_000;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CLAIMS_PER_APP: u32 = 8192;

/// Unique, non-cloneable claim intent. A new request creates a new server-side
/// claim token; an UNKNOWN result must retain this exact value for reconcile.
pub struct UnifiedSdkReplayIntent {
    app_id: String,
    nonce_digest: [u8; 32],
    request_digest: [u8; 32],
    claim_token: [u8; 16],
    timestamp_ms: u64,
    valid_until: i64,
    retain_until: i64,
    /// Process-local cap inherited from a previously issued receipt. It is
    /// never serialized or used as a substitute for the durable claim.
    local_deadline: Option<Instant>,
    /// Once a claim has been dispatched, UNKNOWN permits reconcile only.
    write_attempted: bool,
}

impl fmt::Debug for UnifiedSdkReplayIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedSdkReplayIntent")
            .field("app_id", &self.app_id)
            .finish_non_exhaustive()
    }
}

impl UnifiedSdkReplayIntent {
    /// The envelope must already use deployment-owned app registration. The
    /// returned token is private to this claim attempt, not a client value.
    pub fn new(envelope: &VerifiedUnifiedSdkEnvelope) -> Result<Self, UnifiedSdkReplayError> {
        let binding = ReplayBinding::from_envelope(envelope)?;
        let claim_token = *Uuid::new_v4().as_bytes();
        if claim_token == [0; 16] {
            return Err(UnifiedSdkReplayError::Invalid);
        }
        Ok(Self {
            app_id: binding.app_id,
            nonce_digest: binding.nonce_digest,
            request_digest: binding.request_digest,
            claim_token,
            timestamp_ms: binding.timestamp_ms,
            valid_until: binding.valid_until,
            retain_until: binding.retain_until,
            local_deadline: None,
            write_attempted: false,
        })
    }

    /// Reconciliation must use the exact originally authenticated Gateway and
    /// SDK request, not just a caller presenting the same app and nonce.
    pub fn matches_envelope(&self, envelope: &VerifiedUnifiedSdkEnvelope) -> bool {
        ReplayBinding::from_envelope(envelope).is_ok_and(|binding| {
            self.app_id == binding.app_id
                && self.nonce_digest == binding.nonce_digest
                && self.request_digest == binding.request_digest
                && self.timestamp_ms == binding.timestamp_ms
                && self.valid_until == binding.valid_until
                && self.retain_until == binding.retain_until
        })
    }
}

struct ReplayBinding {
    app_id: String,
    nonce_digest: [u8; 32],
    request_digest: [u8; 32],
    timestamp_ms: u64,
    valid_until: i64,
    retain_until: i64,
}

fn hash_part(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}

impl ReplayBinding {
    fn from_envelope(envelope: &VerifiedUnifiedSdkEnvelope) -> Result<Self, UnifiedSdkReplayError> {
        let request = &envelope.signed_request().request;
        request
            .validate()
            .map_err(|_| UnifiedSdkReplayError::Invalid)?;
        let sdk_digest = hex::decode(
            request
                .digest()
                .map_err(|_| UnifiedSdkReplayError::Invalid)?,
        )
        .map_err(|_| UnifiedSdkReplayError::Invalid)?;
        if sdk_digest.len() != 32 {
            return Err(UnifiedSdkReplayError::Invalid);
        }
        let mut nonce = Sha256::new();
        nonce.update(b"astrallight/unified-sdk/replay-nonce/1\0");
        hash_part(&mut nonce, request.app_id.as_bytes());
        hash_part(&mut nonce, request.nonce.as_bytes());
        let nonce_digest: [u8; 32] = nonce.finalize().into();

        let context = envelope.gateway().context();
        let mut hash = Sha256::new();
        hash.update(b"astrallight/unified-sdk/replay-request/1\0");
        hash_part(&mut hash, &sdk_digest);
        for id in [
            context.identity.user_id,
            context.identity.identity_card_id,
            context.identity.user_card_id,
            context.identity.tenant_id,
            context.session_id,
            context.token_id,
            context.family_id,
        ] {
            hash_part(&mut hash, id.as_bytes());
        }
        for generation in [
            context.session_generation.get(),
            context.session_epoch.get(),
        ] {
            hash_part(&mut hash, &generation.to_be_bytes());
        }
        hash_part(&mut hash, &context.token_expires_at.to_be_bytes());
        hash_part(&mut hash, &context.token_digest);
        hash_part(&mut hash, context.audience.as_bytes());
        hash_part(&mut hash, context.method.as_bytes());
        hash_part(&mut hash, context.path_and_query.as_bytes());
        hash_part(&mut hash, &context.body_digest);
        match context.operation_id {
            Some(id) => {
                hash_part(&mut hash, &[1]);
                hash_part(&mut hash, id.as_bytes());
            }
            None => hash_part(&mut hash, &[0]),
        }
        hash_part(&mut hash, &context.issued_at_ms.to_be_bytes());
        let request_digest: [u8; 32] = hash.finalize().into();
        let (valid_until, retain_until) = boundaries(request.timestamp_ms)?;
        if nonce_digest == [0; 32] || request_digest == [0; 32] {
            return Err(UnifiedSdkReplayError::Invalid);
        }
        Ok(Self {
            app_id: request.app_id.clone(),
            nonce_digest,
            request_digest,
            timestamp_ms: request.timestamp_ms,
            valid_until,
            retain_until,
        })
    }
}

fn boundaries(timestamp_ms: u64) -> Result<(i64, i64), UnifiedSdkReplayError> {
    let expiry = timestamp_ms
        .checked_add(MAX_REQUEST_CLOCK_SKEW_MS)
        .ok_or(UnifiedSdkReplayError::Invalid)?;
    let valid_until = expiry
        .checked_sub(TIME_MARGIN_MS)
        .and_then(|value| i64::try_from(value / 1_000).ok())
        .ok_or(UnifiedSdkReplayError::Invalid)?;
    let retain_until = expiry
        .checked_add(RETENTION_MARGIN_MS)
        .and_then(|value| value.checked_add(999))
        .and_then(|value| i64::try_from(value / 1_000).ok())
        .ok_or(UnifiedSdkReplayError::Invalid)?;
    if timestamp_ms == 0 || valid_until <= 0 || retain_until <= valid_until {
        return Err(UnifiedSdkReplayError::Invalid);
    }
    Ok((valid_until, retain_until))
}

#[derive(Debug)]
pub enum UnifiedSdkReplayError {
    Invalid,
    SchemaUnavailable,
    Duplicate,
    Expired,
    /// No insert was attempted; this application's bounded capacity is full.
    Capacity,
    /// The caller must retain this exact intent for explicit reconciliation.
    Unknown(Box<UnifiedSdkReplayIntent>),
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedSdkReplayCheckError {
    #[error("SDK replay receipt has expired")]
    Expired,
    #[error("SDK replay receipt cannot be verified")]
    Unavailable,
}

/// A single-use local handle to one independently re-read durable claim.
/// It does not prove policy, a live session or a business commit.
pub struct UnifiedSdkReplayReceipt {
    intent: UnifiedSdkReplayIntent,
    deadline: Instant,
}

impl UnifiedSdkReplayReceipt {
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
    }
}

/// The database endpoint is deployment-owned and must be a fenced writer.
pub struct UnifiedSdkReplayStore {
    pool: MySqlPool,
    authority: UnifiedDatabaseAuthority,
    timeout: Duration,
}

#[derive(Clone, Copy, Debug)]
enum InnerError {
    Duplicate,
    Expired,
    Capacity,
    Unknown,
}

impl UnifiedSdkReplayStore {
    /// Identifies the configured writer; this is not a topology or fence proof.
    pub fn database_fingerprint(&self) -> [u8; 32] {
        self.authority.fingerprint()
    }

    /// Refuse startup unless the checked writer contains the exact migration
    /// marker, columns, indexes and constraints expected here.
    pub async fn open(
        pool: &MySqlPool,
        authority: &UnifiedDatabaseAuthority,
        timeout: Duration,
    ) -> Result<Self, UnifiedSdkReplayError> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(UnifiedSdkReplayError::Invalid);
        }
        tokio::time::timeout(timeout, async {
            verify_unified_sdk_replay_schema(pool, authority, timeout).await?;
            retention_schema::verify(pool, authority, timeout).await
        })
        .await
        .map_err(|_| UnifiedSdkReplayError::SchemaUnavailable)?
        .map_err(|_| UnifiedSdkReplayError::SchemaUnavailable)?;
        Ok(Self {
            pool: pool.clone(),
            authority: authority.clone(),
            timeout,
        })
    }

    /// Insert exactly once, then independently verify the committed row.
    /// Do not call `claim` again after UNKNOWN: consume the returned intent
    /// with `reconcile` instead.
    pub async fn claim(
        &self,
        mut intent: UnifiedSdkReplayIntent,
    ) -> Result<UnifiedSdkReplayReceipt, UnifiedSdkReplayError> {
        if intent.write_attempted || intent.local_deadline.is_some() {
            return Err(UnifiedSdkReplayError::Invalid);
        }
        intent.write_attempted = true;
        self.execute(intent, true).await
    }

    /// Reconcile an UNKNOWN outcome using the original, non-cloneable intent.
    /// Missing state remains UNKNOWN because an earlier writer may still run.
    pub async fn reconcile(
        &self,
        intent: UnifiedSdkReplayIntent,
    ) -> Result<UnifiedSdkReplayReceipt, UnifiedSdkReplayError> {
        self.execute(intent, false).await
    }

    /// Re-read the original receipt before its result is used. It does not
    /// reserve future authorization or prevent subsequent revocation.
    pub async fn recheck(
        &self,
        receipt: UnifiedSdkReplayReceipt,
    ) -> Result<UnifiedSdkReplayReceipt, UnifiedSdkReplayError> {
        if receipt.remaining().is_none() {
            return Err(UnifiedSdkReplayError::Expired);
        }
        let mut intent = receipt.intent;
        intent.local_deadline = Some(
            intent
                .local_deadline
                .map_or(receipt.deadline, |deadline| deadline.min(receipt.deadline)),
        );
        self.execute(intent, false).await
    }

    /// Check the original committed claim without consuming or renewing the
    /// receipt. This read cannot make a claim or extend its local deadline.
    pub async fn check_receipt(
        &self,
        receipt: &UnifiedSdkReplayReceipt,
    ) -> Result<(), UnifiedSdkReplayCheckError> {
        if receipt.remaining().is_none() {
            return Err(UnifiedSdkReplayCheckError::Expired);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, self.verify(&receipt.intent)).await;
        let result = match result {
            Ok(Ok(deadline)) if deadline > Instant::now() && receipt.remaining().is_some() => {
                Ok(())
            }
            Ok(Err(InnerError::Expired)) | Ok(Ok(_)) => Err(UnifiedSdkReplayCheckError::Expired),
            Ok(Err(InnerError::Duplicate | InnerError::Capacity | InnerError::Unknown))
            | Err(_) => Err(UnifiedSdkReplayCheckError::Unavailable),
        };
        let outcome = match result {
            Ok(()) => "verified",
            Err(UnifiedSdkReplayCheckError::Expired) => "expired",
            Err(UnifiedSdkReplayCheckError::Unavailable) => "unknown",
        };
        metrics::histogram!("astral_unified_sdk_replay_seconds", "operation" => "check_receipt")
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_replay_total", "operation" => "check_receipt", "outcome" => outcome)
            .increment(1);
        result
    }

    async fn execute(
        &self,
        intent: UnifiedSdkReplayIntent,
        write: bool,
    ) -> Result<UnifiedSdkReplayReceipt, UnifiedSdkReplayError> {
        if intent
            .local_deadline
            .is_some_and(|deadline| deadline <= Instant::now())
        {
            return Err(UnifiedSdkReplayError::Expired);
        }
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, async {
            if write {
                self.insert(&intent).await?;
            }
            self.verify(&intent).await
        })
        .await
        .unwrap_or(Err(InnerError::Unknown));
        let outcome = match &result {
            Ok(_) => "verified",
            Err(InnerError::Duplicate) => "duplicate",
            Err(InnerError::Expired) => "expired",
            Err(InnerError::Capacity) => "capacity",
            Err(InnerError::Unknown) => "unknown",
        };
        let operation = if write { "claim" } else { "reconcile" };
        metrics::histogram!("astral_unified_sdk_replay_seconds", "operation" => operation)
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("astral_unified_sdk_replay_total", "operation" => operation, "outcome" => outcome)
            .increment(1);
        match result {
            Ok(deadline) => {
                let deadline = intent
                    .local_deadline
                    .map_or(deadline, |cap| cap.min(deadline));
                if deadline <= Instant::now() {
                    return Err(UnifiedSdkReplayError::Expired);
                }
                Ok(UnifiedSdkReplayReceipt { intent, deadline })
            }
            Err(InnerError::Duplicate) => Err(UnifiedSdkReplayError::Duplicate),
            Err(InnerError::Expired) => Err(UnifiedSdkReplayError::Expired),
            Err(InnerError::Capacity) => Err(UnifiedSdkReplayError::Capacity),
            Err(InnerError::Unknown) => Err(UnifiedSdkReplayError::Unknown(Box::new(intent))),
        }
    }

    async fn insert(&self, intent: &UnifiedSdkReplayIntent) -> Result<(), InnerError> {
        let mut connection = self.pool.acquire().await.map_err(|_| InnerError::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| InnerError::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        let started_at = database_time(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        validate_time(intent, started_at)?;
        sqlx::query("INSERT INTO unified_auth_sdk_replay_clock (app_id,last_database_time) VALUES (?,0) ON DUPLICATE KEY UPDATE last_database_time=last_database_time")
            .bind(intent.app_id.as_bytes()).execute(&mut *tx).await.map_err(|_| InnerError::Unknown)?;
        let previous: i64 = sqlx::query_scalar("SELECT last_database_time FROM unified_auth_sdk_replay_clock WHERE app_id=? FOR UPDATE")
            .bind(intent.app_id.as_bytes()).fetch_one(&mut *tx).await.map_err(|_| InnerError::Unknown)?;
        // The clock row can be held by another request. Resample after taking
        // that lock; a time captured before waiting must not look like a clock
        // regression when the previous holder advanced the watermark.
        let observed = database_time(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        if previous < 0 || observed < previous || observed < started_at {
            return Err(InnerError::Unknown);
        }
        validate_time(intent, observed)?;
        let count = retention::lock_budget(&mut tx, &intent.app_id).await?;
        if count >= MAX_CLAIMS_PER_APP {
            tx.rollback().await.map_err(|_| InnerError::Unknown)?;
            return Err(InnerError::Capacity);
        }
        let inserted = sqlx::query("INSERT INTO unified_auth_sdk_replay_claim (app_id,nonce_digest,request_digest,claim_token,created_at,request_valid_until,retain_until) VALUES (?,?,?,?,?,?,?)")
            .bind(intent.app_id.as_bytes()).bind(intent.nonce_digest.as_slice())
            .bind(intent.request_digest.as_slice()).bind(intent.claim_token.as_slice())
            .bind(observed).bind(intent.valid_until).bind(intent.retain_until)
            .execute(&mut *tx).await;
        match inserted {
            Ok(result) if result.rows_affected() == 1 => {}
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                tx.rollback().await.map_err(|_| InnerError::Unknown)?;
                return Err(InnerError::Duplicate);
            }
            _ => return Err(InnerError::Unknown),
        }
        let changed = sqlx::query("UPDATE unified_auth_sdk_replay_budget SET claim_count=claim_count+1 WHERE app_id=? AND claim_count=? AND claim_count<?")
            .bind(intent.app_id.as_bytes()).bind(count).bind(MAX_CLAIMS_PER_APP)
            .execute(&mut *tx).await.map_err(|_| InnerError::Unknown)?;
        if changed.rows_affected() != 1 {
            return Err(InnerError::Unknown);
        }
        let completed = database_time(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        if completed < observed || completed < previous {
            return Err(InnerError::Unknown);
        }
        validate_time(intent, completed)?;
        sqlx::query("UPDATE unified_auth_sdk_replay_clock SET last_database_time=? WHERE app_id=?")
            .bind(completed)
            .bind(intent.app_id.as_bytes())
            .execute(&mut *tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        tx.commit().await.map_err(|_| InnerError::Unknown)
    }

    async fn verify(&self, intent: &UnifiedSdkReplayIntent) -> Result<Instant, InnerError> {
        let started = Instant::now();
        let mut connection = self.pool.acquire().await.map_err(|_| InnerError::Unknown)?;
        connection.close_on_drop();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *connection)
            .await
            .map_err(|_| InnerError::Unknown)?;
        let mut tx = connection
            .begin_with("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
            .await
            .map_err(|_| InnerError::Unknown)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        let observed = database_time(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        validate_time(intent, observed)?;
        let previous: Option<i64> = sqlx::query_scalar(
            "SELECT last_database_time FROM unified_auth_sdk_replay_clock WHERE app_id=?",
        )
        .bind(intent.app_id.as_bytes())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| InnerError::Unknown)?;
        if previous.is_none_or(|value| value < 0 || value > observed) {
            return Err(InnerError::Unknown);
        }
        let count: Option<u32> = sqlx::query_scalar(
            "SELECT claim_count FROM unified_auth_sdk_replay_budget WHERE app_id=?",
        )
        .bind(intent.app_id.as_bytes())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| InnerError::Unknown)?;
        if count.is_none_or(|value| value == 0 || value > MAX_CLAIMS_PER_APP) {
            return Err(InnerError::Unknown);
        }
        let row = sqlx::query("SELECT request_digest,claim_token,created_at,request_valid_until,retain_until FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=?")
            .bind(intent.app_id.as_bytes()).bind(intent.nonce_digest.as_slice())
            .fetch_optional(&mut *tx).await.map_err(|_| InnerError::Unknown)?
            .ok_or(InnerError::Unknown)?;
        let token: Vec<u8> = row
            .try_get("claim_token")
            .map_err(|_| InnerError::Unknown)?;
        if token != intent.claim_token {
            return Err(InnerError::Duplicate);
        }
        let digest: Vec<u8> = row
            .try_get("request_digest")
            .map_err(|_| InnerError::Unknown)?;
        let created: i64 = row.try_get("created_at").map_err(|_| InnerError::Unknown)?;
        let valid_until: i64 = row
            .try_get("request_valid_until")
            .map_err(|_| InnerError::Unknown)?;
        let retain_until: i64 = row
            .try_get("retain_until")
            .map_err(|_| InnerError::Unknown)?;
        if digest != intent.request_digest
            || created <= 0
            || created > observed
            || valid_until != intent.valid_until
            || retain_until != intent.retain_until
        {
            return Err(InnerError::Unknown);
        }
        let completed = database_time(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        if completed < observed {
            return Err(InnerError::Unknown);
        }
        validate_time(intent, completed)?;
        self.authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| InnerError::Unknown)?;
        tx.rollback().await.map_err(|_| InnerError::Unknown)?;
        // Integer DB seconds may be almost one second behind wall time.
        let seconds = intent
            .valid_until
            .checked_sub(completed)
            .and_then(|v| v.checked_sub(1))
            .and_then(|v| u64::try_from(v).ok())
            .filter(|v| *v > 0)
            .ok_or(InnerError::Expired)?;
        let deadline = started
            .checked_add(Duration::from_secs(seconds))
            .ok_or(InnerError::Unknown)?;
        if deadline <= Instant::now() {
            return Err(InnerError::Expired);
        }
        Ok(deadline)
    }
}

fn validate_time(intent: &UnifiedSdkReplayIntent, database_seconds: i64) -> Result<(), InnerError> {
    let database_ms = u64::try_from(database_seconds)
        .ok()
        .and_then(|value| value.checked_mul(1_000))
        .ok_or(InnerError::Unknown)?;
    if database_seconds <= 0
        || database_seconds >= intent.valid_until
        || database_ms.abs_diff(intent.timestamp_ms) > MAX_REQUEST_CLOCK_SKEW_MS - TIME_MARGIN_MS
    {
        return Err(InnerError::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
