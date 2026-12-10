//! Transaction-bound current reads for one already committed replay claim.

use std::time::Instant;

use sqlx::{MySql, Row, Transaction};

use super::{
    validate_time, InnerError, UnifiedSdkReplayCheckError as Error, UnifiedSdkReplayReceipt,
    UnifiedSdkReplayStore, MAX_CLAIMS_PER_APP,
};
use crate::unified_authority::database_time;

/// Holds the caller's transaction and borrows the original receipt and store.
/// This proves neither a policy decision nor a business commit.
pub struct LockedUnifiedSdkReplay<'a, 'db, 'r> {
    transaction: &'a mut Transaction<'db, MySql>,
    store: &'r UnifiedSdkReplayStore,
    receipt: &'r UnifiedSdkReplayReceipt,
    observed_at: i64,
}

impl<'db> LockedUnifiedSdkReplay<'_, 'db, '_> {
    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }

    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    /// Recheck the original claim and non-extended deadline in the same held
    /// transaction. The owner must call this immediately before finalization.
    pub async fn recheck(&mut self) -> Result<(), Error> {
        let started = Instant::now();
        let result = tokio::time::timeout(
            self.store.timeout,
            verify_locked(
                &mut *self.transaction,
                self.store,
                self.receipt,
                self.observed_at,
            ),
        )
        .await
        .unwrap_or(Err(Error::Unavailable));
        report("recheck_locked", started, &result);
        self.observed_at = result?;
        Ok(())
    }
}

impl UnifiedSdkReplayStore {
    /// Revalidate and hold the exact original claim. The caller must own the
    /// bounded transaction and discard its connection on any error/timeout.
    pub async fn lock_receipt_in_transaction<'a, 'db, 'r>(
        &'r self,
        tx: &'a mut Transaction<'db, MySql>,
        receipt: &'r UnifiedSdkReplayReceipt,
    ) -> Result<LockedUnifiedSdkReplay<'a, 'db, 'r>, Error> {
        let started = Instant::now();
        let result = tokio::time::timeout(self.timeout, verify_locked(&mut *tx, self, receipt, 0))
            .await
            .unwrap_or(Err(Error::Unavailable));
        report("lock_receipt", started, &result);
        Ok(LockedUnifiedSdkReplay {
            transaction: tx,
            store: self,
            receipt,
            observed_at: result?,
        })
    }
}

async fn verify_locked(
    tx: &mut Transaction<'_, MySql>,
    store: &UnifiedSdkReplayStore,
    receipt: &UnifiedSdkReplayReceipt,
    minimum_observed_at: i64,
) -> Result<i64, Error> {
    if receipt.remaining().is_none() {
        return Err(Error::Expired);
    }
    let intent = &receipt.intent;
    store
        .authority
        .verify_in_tx(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    let observed = database_time(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    if observed < minimum_observed_at {
        return Err(Error::Unavailable);
    }
    check_time(intent, observed)?;
    // This is the same order used by claim and retention. These locks may
    // briefly block other claims for the app; they never create a claim.
    let watermark: Option<i64> = sqlx::query_scalar(
        "SELECT last_database_time FROM unified_auth_sdk_replay_clock WHERE app_id=? FOR SHARE",
    )
    .bind(intent.app_id.as_bytes())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if watermark.is_none_or(|value| value < 0 || value > observed) {
        return Err(Error::Unavailable);
    }
    let count: Option<u32> = sqlx::query_scalar(
        "SELECT claim_count FROM unified_auth_sdk_replay_budget WHERE app_id=? FOR SHARE",
    )
    .bind(intent.app_id.as_bytes())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if count.is_none_or(|value| value == 0 || value > MAX_CLAIMS_PER_APP) {
        return Err(Error::Unavailable);
    }
    let row = sqlx::query("SELECT request_digest,claim_token,created_at,request_valid_until,retain_until FROM unified_auth_sdk_replay_claim WHERE app_id=? AND nonce_digest=? FOR SHARE")
        .bind(intent.app_id.as_bytes())
        .bind(intent.nonce_digest.as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Unavailable)?;
    let token: Vec<u8> = row.try_get("claim_token").map_err(|_| Error::Unavailable)?;
    let digest: Vec<u8> = row
        .try_get("request_digest")
        .map_err(|_| Error::Unavailable)?;
    let created: i64 = row.try_get("created_at").map_err(|_| Error::Unavailable)?;
    let valid_until: i64 = row
        .try_get("request_valid_until")
        .map_err(|_| Error::Unavailable)?;
    let retain_until: i64 = row
        .try_get("retain_until")
        .map_err(|_| Error::Unavailable)?;
    if token != intent.claim_token
        || digest != intent.request_digest
        || created <= 0
        || created > observed
        || valid_until != intent.valid_until
        || retain_until != intent.retain_until
    {
        return Err(Error::Unavailable);
    }
    let completed = database_time(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    if completed < observed {
        return Err(Error::Unavailable);
    }
    check_time(intent, completed)?;
    store
        .authority
        .verify_in_tx(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    if receipt.remaining().is_none() {
        return Err(Error::Expired);
    }
    Ok(completed)
}

fn check_time(intent: &super::UnifiedSdkReplayIntent, now: i64) -> Result<(), Error> {
    validate_time(intent, now).map_err(|error| match error {
        InnerError::Expired => Error::Expired,
        InnerError::Duplicate | InnerError::Capacity | InnerError::Unknown => Error::Unavailable,
    })
}

fn report(operation: &'static str, started: Instant, result: &Result<i64, Error>) {
    let outcome = match result {
        Ok(_) => "verified",
        Err(Error::Expired) => "expired",
        Err(Error::Unavailable) => "unknown",
    };
    metrics::histogram!("astral_unified_sdk_replay_seconds", "operation" => operation)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_sdk_replay_total", "operation" => operation, "outcome" => outcome)
        .increment(1);
}
