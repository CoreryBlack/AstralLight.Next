//! One application binding and one authenticated request per business effect.
use crate::{
    ApplicationBinding, UnifiedRequestBuildError, UnifiedRequestBuildInput, UnifiedSigningError,
};
use astral_sdk::{
    PreparedUnifiedWriteError, SdkBusinessReadError, SdkBusinessReadResult, SdkClient,
    UnifiedWriteRecoveryStore,
};
use astral_sdk_contracts::UnifiedSdkBusinessRecoveryObservation;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum UnifiedBusinessError {
    #[error(transparent)]
    Request(#[from] UnifiedRequestBuildError),
    #[error(transparent)]
    Binding(#[from] UnifiedSigningError),
    #[error(transparent)]
    Read(#[from] SdkBusinessReadError),
    #[error(transparent)]
    Write(#[from] PreparedUnifiedWriteError),
}

/// Use the actual HTTP parts, trusted target observation and authenticated
/// actor together. Never turn a successful response into a local permission.
pub struct UnifiedBusinessClient<'a> {
    pub binding: &'a ApplicationBinding,
    pub client: &'a SdkClient,
}

impl UnifiedBusinessClient<'_> {
    pub async fn read(
        &self,
        input: UnifiedRequestBuildInput<'_>,
        body: &[u8],
        metadata: &[u8],
        max_output_bytes: usize,
    ) -> Result<SdkBusinessReadResult, UnifiedBusinessError> {
        let prepared = self
            .binding
            .build_registered(input)?
            .prepare_read(body, metadata)?;
        Ok(prepared.dispatch(self.client, max_output_bytes).await?)
    }

    /// The host claim store must survive cancellation and process loss.
    /// On an unknown outcome, recover by operation ID and observe the claim.
    pub async fn write(
        &self,
        input: UnifiedRequestBuildInput<'_>,
        body: &[u8],
        metadata: &[u8],
        store: &dyn UnifiedWriteRecoveryStore,
        claim_timeout: Duration,
    ) -> Result<UnifiedSdkBusinessRecoveryObservation, UnifiedBusinessError> {
        let prepared = self
            .binding
            .build_registered(input)?
            .prepare_write(body, metadata)?;
        Ok(prepared.dispatch(self.client, store, claim_timeout).await?)
    }
}
