//! Optional MySQL host adapter. Schema provisioning and writer fencing are
//! explicit deployment responsibilities; construction performs no migration.

use std::{future::Future, pin::Pin, time::Duration};

use astral_db::{
    sdk_host_claim::{SdkHostClaim, SdkHostClaimError, SdkHostClaimStore},
    UnifiedDatabaseAuthority,
};
use astral_sdk::{AccessToken, SdkClient, SdkRecoveryError};
use astral_sdk_contracts::{
    UnifiedSdkBusinessRecoveryLookup, UnifiedSdkBusinessRecoveryObservation,
};
use sqlx::MySqlPool;

use astral_sdk_axum::{
    UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError, UnifiedWriteRecoveryStore,
};

pub struct MySqlUnifiedWriteRecoveryStore {
    inner: SdkHostClaimStore,
}

#[derive(Debug, thiserror::Error)]
pub enum MySqlHostRecoveryError {
    #[error("original host claim is unavailable: {0}")]
    Store(#[from] SdkHostClaimError),
    #[error(transparent)]
    Remote(#[from] SdkRecoveryError),
}

impl MySqlUnifiedWriteRecoveryStore {
    /// Uses the separately provisioned host namespace. The app and authority
    /// must be fixed by deployment, never taken from a client request.
    pub async fn open(
        pool: MySqlPool,
        authority: UnifiedDatabaseAuthority,
        app_id: String,
        timeout: Duration,
    ) -> Result<Self, SdkHostClaimError> {
        let inner = SdkHostClaimStore::open(pool, authority, app_id, timeout).await?;
        Ok(Self { inner })
    }

    /// The host authenticates its caller before exposing any lookup result.
    /// Missing/unknown does not grant permission to retry the business write.
    pub async fn load(
        &self,
        operation_id: &str,
    ) -> Result<UnifiedWriteRecoveryClaim, SdkHostClaimError> {
        self.inner.load(operation_id).await.map(from_storage)
    }

    /// Load the original claim, then make one authenticated read-only recovery
    /// request. The host must authenticate the local caller; the service also
    /// verifies the current original actor. Neither outcome permits replay.
    pub async fn observe_original(
        &self,
        client: &SdkClient,
        operation_id: &str,
        access_token: &AccessToken,
    ) -> Result<UnifiedSdkBusinessRecoveryObservation, MySqlHostRecoveryError> {
        let claim = self.load(operation_id).await?;
        Ok(client
            .observe_unified_business_recovery(
                &claim.lookup,
                &claim.operation_digest,
                &claim.request_digest,
                access_token,
            )
            .await?)
    }
}

fn parse_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let bytes: [u8; 32] = hex::decode(value).ok()?.try_into().ok()?;
    (bytes != [0; 32]).then_some(bytes)
}

fn to_storage(claim: &UnifiedWriteRecoveryClaim) -> Option<SdkHostClaim> {
    claim.lookup.validate().ok()?;
    Some(SdkHostClaim {
        app_id: claim.lookup.app_id.clone(),
        operation_id: claim.lookup.operation_id.clone(),
        operation_digest: parse_digest(&claim.operation_digest)?,
        request_digest: parse_digest(&claim.request_digest)?,
    })
}

fn from_storage(claim: SdkHostClaim) -> UnifiedWriteRecoveryClaim {
    UnifiedWriteRecoveryClaim {
        lookup: UnifiedSdkBusinessRecoveryLookup {
            app_id: claim.app_id,
            operation_id: claim.operation_id,
        },
        operation_digest: hex::encode(claim.operation_digest),
        request_digest: hex::encode(claim.request_digest),
    }
}

impl UnifiedWriteRecoveryStore for MySqlUnifiedWriteRecoveryStore {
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
            let input = to_storage(claim).ok_or(UnifiedWriteRecoveryClaimError::Unknown)?;
            self.inner
                .claim_once(&input)
                .await
                .map(from_storage)
                .map_err(|error| match error {
                    SdkHostClaimError::Duplicate => UnifiedWriteRecoveryClaimError::AlreadyExists,
                    SdkHostClaimError::Conflict => UnifiedWriteRecoveryClaimError::Conflict,
                    SdkHostClaimError::Invalid
                    | SdkHostClaimError::Capacity
                    | SdkHostClaimError::Unknown => UnifiedWriteRecoveryClaimError::Unknown,
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_conversion_keeps_exact_identity_and_rejects_bad_digests() {
        let claim = UnifiedWriteRecoveryClaim {
            lookup: UnifiedSdkBusinessRecoveryLookup {
                app_id: "app".into(),
                operation_id: "op-1".into(),
            },
            operation_digest: "ab".repeat(32),
            request_digest: "cd".repeat(32),
        };
        assert_eq!(from_storage(to_storage(&claim).unwrap()), claim);
        let mut invalid = claim.clone();
        invalid.operation_digest = "AB".repeat(32);
        assert!(to_storage(&invalid).is_none());
        invalid.operation_digest = "00".repeat(32);
        assert!(to_storage(&invalid).is_none());
    }
}
