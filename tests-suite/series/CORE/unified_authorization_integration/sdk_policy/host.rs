//! A fresh simulated host per dispatch lets the receiver tests exercise replay
//! across independent claim namespaces. No durability claim is made for this fixture.
use astral_sdk::{
    AccessToken, PreparedUnifiedWrite, PreparedUnifiedWriteError, SdkClient, SdkError,
    SdkWriteExecutionError, UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError,
    UnifiedWriteRecoveryStore,
};
use astral_sdk_contracts::{SignedUnifiedWriteBundle, UnifiedSdkBusinessRecoveryObservation};
use std::{future::Future, pin::Pin, sync::OnceLock, time::Duration};

#[derive(Default)]
struct Host(OnceLock<UnifiedWriteRecoveryClaim>);

impl UnifiedWriteRecoveryStore for Host {
    fn claim_once<'a>(
        &'a self,
        claim: &'a UnifiedWriteRecoveryClaim,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.0
                .set(claim.clone())
                .map_err(|_| UnifiedWriteRecoveryClaimError::AlreadyExists)?;
            Ok(self.0.get().unwrap().clone())
        })
    }
}

pub(super) async fn dispatch_from_independent_host(
    client: &SdkClient,
    bundle: &SignedUnifiedWriteBundle,
    body: &[u8],
    metadata: &[u8],
    token: &AccessToken,
) -> Result<UnifiedSdkBusinessRecoveryObservation, SdkWriteExecutionError> {
    let attempt = PreparedUnifiedWrite::new(bundle.clone(), body, metadata, token)
        .map_err(SdkError::Contract)?;
    match attempt
        .dispatch(client, &Host::default(), Duration::from_secs(2))
        .await
    {
        Ok(result) => Ok(result),
        Err(PreparedUnifiedWriteError::Execution { source, .. }) => Err(source),
        Err(other) => panic!("fixture host claim failed: {other}"),
    }
}
