//! Hold and compare the exact SDK mapping source records in one transaction.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use astral_common::unified_gateway::{
    UnifiedSdkMappedTarget, VerifiedUnifiedGatewayContext, VerifiedUnifiedSdkEnvelope,
};
use astral_sdk_contracts::SignedUnifiedAuthorizationRequest;
use sqlx::{MySql, Transaction};

use super::{
    capture_unified_sdk_mappings_in_transaction, reader, rows, SdkMappingAdmissionVerifier,
    SdkMappingCaptureError as Error, SdkMappingCaptureInput, SdkMappingRecord,
};

/// Mapping source, observed user/identity rows and tenant-tree head locks.
/// Session, business target, replay, policy, writer discipline, tenant-path
/// write coverage and commit evidence remain separate obligations.
pub struct LockedSdkMappingSources<'a, 'db> {
    transaction: &'a mut Transaction<'db, MySql>,
    candidate: UnifiedSdkMappedTarget,
    observed_at: i64,
    gateway: VerifiedUnifiedGatewayContext,
    signed: SignedUnifiedAuthorizationRequest,
}

impl<'db> LockedSdkMappingSources<'_, 'db> {
    pub fn candidate(&self) -> UnifiedSdkMappedTarget {
        self.candidate
    }

    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    /// Match the exact authenticated session and body, not merely a mapping
    /// value that another request may happen to share.
    pub fn matches_envelope(&self, envelope: &VerifiedUnifiedSdkEnvelope) -> bool {
        self.gateway.context() == envelope.gateway().context()
            && &self.signed == envelope.signed_request()
    }

    pub(super) fn advance_observed_at(&mut self, now: i64) -> Result<(), Error> {
        if now < self.observed_at {
            return Err(Error::Unknown);
        }
        self.observed_at = now;
        Ok(())
    }

    pub fn transaction(&mut self) -> &mut Transaction<'db, MySql> {
        self.transaction
    }
}

/// Compare all source rows from the signature-checked snapshot against current
/// locking reads. The caller must bound the whole transaction and roll back
/// and discard the connection after any error, cancellation or timeout.
pub async fn lock_unified_sdk_mapping_sources_in_transaction<'a, 'db>(
    tx: &'a mut Transaction<'db, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    input: SdkMappingCaptureInput<'_>,
    expected: UnifiedSdkMappedTarget,
    timeout: Duration,
) -> Result<LockedSdkMappingSources<'a, 'db>, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(Error::Invalid);
    }
    let started = Instant::now();
    let envelope = input.envelope;
    let gateway = envelope.gateway().clone();
    let signed = envelope.signed_request().clone();
    let result = tokio::time::timeout(timeout, async {
        let captured =
            capture_unified_sdk_mappings_in_transaction(&mut *tx, verifier, input).await?;
        if captured.candidate() != expected {
            return Err(Error::Conflict);
        }
        let observed_at = captured.observed_at();
        let candidate = captured.candidate();
        let tree_generation = captured.tree_generation;
        let mut identities = BTreeMap::new();
        for identity in std::iter::once(captured.actor_identity).chain(captured.owner_identity) {
            let key = (identity.user_id, identity.card_id);
            if let Some(previous) = identities.get(&key) {
                if previous != &identity {
                    return Err(Error::Conflict);
                }
            } else {
                identities.insert(key, identity);
            }
        }
        if verifier.replica.is_none() {
            let head: Option<u64> = sqlx::query_scalar(
            "SELECT generation FROM unified_auth_tenant_tree_head WHERE singleton_id=1 FOR SHARE",
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?;
            if head != Some(tree_generation.get()) {
                return Err(Error::Conflict);
            }
        }
        let mut sources: BTreeMap<[u8; 32], SdkMappingRecord> = BTreeMap::new();
        for record in captured.source_records {
            let key = record.key_digest().map_err(|_| Error::Conflict)?;
            if let Some(previous) = sources.get(&key) {
                if previous != &record {
                    return Err(Error::Conflict);
                }
            } else {
                sources.insert(key, record);
            }
        }
        if !(3..=4).contains(&sources.len()) {
            return Err(Error::Conflict);
        }
        for record in sources.values() {
            let current = rows::share_current(&mut *tx, record)
                .await?
                .ok_or(Error::Incomplete)?;
            if &current != record {
                return Err(Error::Conflict);
            }
        }
        if verifier.replica.is_none() {
            for identity in identities.values() {
                rows::share_identity_matches(&mut *tx, identity).await?;
            }
        }
        verifier
            .authority()
            .verify_in_tx(&mut *tx)
            .await
            .map_err(|_| Error::Unknown)?;
        let now = crate::unified_authority::database_time(&mut *tx)
            .await
            .map_err(|_| Error::Unknown)?;
        reader::check_time(envelope, now)?;
        if now < observed_at || now >= expected.valid_until {
            return Err(Error::Incomplete);
        }
        Ok((candidate, now))
    })
    .await
    .unwrap_or(Err(Error::Unknown));
    metrics::histogram!("astral_unified_sdk_mapping_source_lock_seconds")
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("astral_unified_sdk_mapping_source_lock_total", "outcome" => if result.is_ok() { "locked" } else { "unavailable" })
        .increment(1);
    let (candidate, observed_at) = result?;
    Ok(LockedSdkMappingSources {
        transaction: tx,
        candidate,
        observed_at,
        gateway,
        signed,
    })
}
