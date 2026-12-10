//! Reconcile an exact mapping operation on the pinned writer after COMMIT.
//!
//! This read is not authorization to invoke a management API, a proof of
//! cross-node fencing, or a reason to replay an unknown operation. A newer
//! source version, missing row or unavailable writer remains UNKNOWN.

use std::time::{Duration, Instant};

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use sqlx::{Connection, MySqlPool};

use crate::UnifiedDatabaseAuthority;

use super::{rows, SdkMappingAdmissionVerifier, SdkMappingRecord, SdkMappingWriteError};

pub struct SdkMappingReconcileExpectation {
    pub record: SdkMappingRecord,
    pub actor: CandidateIdentity,
    /// Digest of the original exact Gateway-verified request bytes.
    pub request_digest: [u8; 32],
}

/// A matching committed current record and signed audit at one read boundary.
/// Subsequent revocation or writer failover can invalidate current use.
pub struct SdkMappingCommitReceipt {
    operation_id: AuthorizationId,
    generation: u64,
    record_digest: [u8; 32],
}

impl SdkMappingCommitReceipt {
    pub fn operation_id(&self) -> AuthorizationId {
        self.operation_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn record_digest(&self) -> [u8; 32] {
        self.record_digest
    }
}

pub async fn reconcile_sdk_mapping(
    pool: &MySqlPool,
    authority: &UnifiedDatabaseAuthority,
    verifier: &SdkMappingAdmissionVerifier,
    expected: &SdkMappingReconcileExpectation,
    timeout: Duration,
) -> Result<SdkMappingCommitReceipt, SdkMappingWriteError> {
    use SdkMappingWriteError as Error;
    if timeout.is_zero()
        || timeout > Duration::from_secs(30)
        || verifier.authority().fingerprint() != authority.fingerprint()
        || expected.record.validate().is_err()
        || expected.request_digest == [0; 32]
        || [
            expected.actor.user_id,
            expected.actor.identity_card_id,
            expected.actor.user_card_id,
            expected.actor.tenant_id,
        ]
        .iter()
        .any(|id| id.as_bytes() == &[0; 16])
    {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await.map_err(|_| Error::Unknown)?;
        connection.close_on_drop();
        let mut tx = connection.begin().await.map_err(|_| Error::Unknown)?;
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let now = crate::unified_authority::database_time(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let current = rows::lock_current(&mut tx, &expected.record)
            .await
            .map_err(|_| Error::Unknown)?
            .ok_or(Error::Unknown)?;
        // An absent or newer current row cannot establish whether this exact
        // operation committed; never replace the original operation id.
        if current != expected.record {
            return Err(Error::Unknown);
        }
        let verified = rows::committed(&mut tx, verifier, current, now)
            .await
            .map_err(|_| Error::Unknown)?;
        if verified.actor() != expected.actor
            || verified.request_digest() != expected.request_digest
        {
            return Err(Error::Conflict);
        }
        authority
            .verify_in_tx(&mut tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let receipt = SdkMappingCommitReceipt {
            operation_id: expected.record.operation_id,
            generation: expected.record.generation.get(),
            record_digest: *verified.record_digest(),
        };
        tx.rollback().await.map_err(|_| Error::Unknown)?;
        Ok(receipt)
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_sdk_mapping_reconcile_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_sdk_mapping_reconcile_total", "outcome" => match &result {
        Ok(_) => "matched",
        Err(Error::Invalid) => "invalid",
        Err(Error::Conflict) => "conflict",
        Err(Error::Unknown) => "unknown",
    })
    .increment(1);
    result
}
