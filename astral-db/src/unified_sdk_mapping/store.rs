//! Schema-checked writer observations for SDK mapping candidates.

use std::time::Duration;

use sqlx::{MySql, MySqlPool, Transaction};

use crate::UnifiedDatabaseAuthority;

use super::{
    capture_unified_sdk_mappings, capture_unified_sdk_mappings_in_transaction,
    lock_unified_sdk_mapping_sources_in_transaction, verify_unified_sdk_mapping_schema,
    LockedSdkMappingSources, SdkMappingAdmissionVerifier, SdkMappingCapture,
    SdkMappingCaptureError, SdkMappingCaptureInput,
};
use astral_common::unified_gateway::UnifiedSdkMappedTarget;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SdkMappingStoreError {
    #[error("invalid SDK mapping store configuration")]
    Invalid,
    #[error("SDK mapping schema is unavailable or differs")]
    SchemaUnavailable,
}

/// The pinned key and fenced writer come only from deployment configuration.
/// This store never grants permission or proves that a signed mutation was
/// approved by the policy engine.
pub struct SdkMappingStore {
    pool: MySqlPool,
    verifier: SdkMappingAdmissionVerifier,
    timeout: Duration,
}

impl SdkMappingStore {
    pub async fn open(
        pool: &MySqlPool,
        authority: &UnifiedDatabaseAuthority,
        signer: [u8; 32],
        timeout: Duration,
    ) -> Result<Self, SdkMappingStoreError> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err(SdkMappingStoreError::Invalid);
        }
        let verifier = SdkMappingAdmissionVerifier::new(authority.clone(), signer)
            .map_err(|_| SdkMappingStoreError::Invalid)?;
        verify_unified_sdk_mapping_schema(pool, authority, timeout)
            .await
            .map_err(|_| SdkMappingStoreError::SchemaUnavailable)?;
        Ok(Self {
            pool: pool.clone(),
            verifier,
            timeout,
        })
    }

    pub fn with_replica(mut self, provider: super::ReplicaProvider) -> Self {
        self.verifier = self.verifier.with_replica(provider);
        self
    }
    pub fn database_fingerprint(&self) -> [u8; 32] {
        self.verifier.authority().fingerprint()
    }

    /// Used by the composition root to enforce distinct signing roles.
    pub fn signer_public_key(&self) -> [u8; 32] {
        self.verifier.signer_public_key()
    }

    pub async fn capture(
        &self,
        input: SdkMappingCaptureInput<'_>,
    ) -> Result<SdkMappingCapture, SdkMappingCaptureError> {
        capture_unified_sdk_mappings(&self.pool, &self.verifier, input, self.timeout).await
    }

    /// The caller must establish a bounded, consistent writer transaction and
    /// capture policy evidence within it; this method does not open one.
    pub async fn capture_in_transaction(
        &self,
        tx: &mut Transaction<'_, MySql>,
        input: SdkMappingCaptureInput<'_>,
    ) -> Result<SdkMappingCapture, SdkMappingCaptureError> {
        capture_unified_sdk_mappings_in_transaction(tx, &self.verifier, input).await
    }

    /// Lock the exact mapping sources, observed identities and tenant-tree
    /// head. The caller still owns target, replay and commit protections.
    pub async fn lock_sources_in_transaction<'a, 'db>(
        &self,
        tx: &'a mut Transaction<'db, MySql>,
        input: SdkMappingCaptureInput<'_>,
        expected: UnifiedSdkMappedTarget,
    ) -> Result<LockedSdkMappingSources<'a, 'db>, SdkMappingCaptureError> {
        lock_unified_sdk_mapping_sources_in_transaction(
            tx,
            &self.verifier,
            input,
            expected,
            self.timeout,
        )
        .await
    }

    /// Recheck the exact original request and locked source facts in place;
    /// a caller-selected later request cannot extend the original time window.
    pub async fn recheck_locked_sources(
        &self,
        guard: &mut LockedSdkMappingSources<'_, '_>,
        input: SdkMappingCaptureInput<'_>,
    ) -> Result<(), SdkMappingCaptureError> {
        if !guard.matches_envelope(input.envelope) {
            return Err(SdkMappingCaptureError::Conflict);
        }
        let expected = guard.candidate();
        let observed_at = {
            let relocked = self
                .lock_sources_in_transaction(guard.transaction(), input, expected)
                .await?;
            relocked.observed_at()
        };
        guard.advance_observed_at(observed_at)
    }
}
