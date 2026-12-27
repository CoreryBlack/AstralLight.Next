//! One host-owned claim for every SDK write, including non-Axum clients.
use crate::{AccessToken, SdkClient, SdkError, SdkRecoveryError, SdkWriteExecutionError};
use astral_sdk_contracts::{
    ContractError, SignedUnifiedWriteBundle, UnifiedSdkBusinessRecoveryLookup,
    UnifiedSdkBusinessRecoveryObservation, UnifiedSdkWriteExecution,
};
use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

/// Stable identity and immutable attempt fingerprints for host-side recovery.
/// These fields contain neither business body nor bearer credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedWriteRecoveryClaim {
    pub lookup: UnifiedSdkBusinessRecoveryLookup,
    pub operation_digest: String,
    pub request_digest: String,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedWriteRecoveryClaimError {
    #[error("operation key is already claimed; reconcile instead of dispatching")]
    AlreadyExists,
    #[error("operation key conflicts with another intent")]
    Conflict,
    #[error("recovery claim outcome is unknown")]
    Unknown,
}

/// A deployment-owned durable claim store. `Ok` means this invocation alone
/// created the key and independently verified the exact record after commit.
/// Existing keys, including identical ones, must never return `Ok`. Unknown
/// outcomes must be reconciled without replay; implementations must not emit
/// business writes or make the SDK request themselves. The SDK cannot prove
/// that a host implementation, writer fence or storage topology is correct.
pub trait UnifiedWriteRecoveryStore: Send + Sync {
    fn claim_once<'a>(
        &'a self,
        claim: &'a UnifiedWriteRecoveryClaim,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UnifiedWriteRecoveryClaim, UnifiedWriteRecoveryClaimError>>
                + Send
                + 'a,
        >,
    >;
}

#[derive(Debug, thiserror::Error)]
pub enum PreparedUnifiedWriteError {
    #[error("invalid recovery claim time budget")]
    InvalidBudget {
        claim: Box<UnifiedWriteRecoveryClaim>,
    },
    #[error("recovery claim timed out; reconcile the original claim")]
    RecoveryUnknown {
        claim: Box<UnifiedWriteRecoveryClaim>,
    },
    #[error("recovery claim receipt does not match the original intent")]
    RecoveryMismatch {
        claim: Box<UnifiedWriteRecoveryClaim>,
    },
    #[error("recovery claim failed: {source}")]
    Recovery {
        claim: Box<UnifiedWriteRecoveryClaim>,
        #[source]
        source: UnifiedWriteRecoveryClaimError,
    },
    #[error("write execution failed: {source}")]
    Execution {
        claim: Box<UnifiedWriteRecoveryClaim>,
        #[source]
        source: SdkWriteExecutionError,
    },
}

impl PreparedUnifiedWriteError {
    /// Original attempt identity; this is not evidence that a claim or write committed.
    pub fn recovery_claim(&self) -> &UnifiedWriteRecoveryClaim {
        match self {
            Self::InvalidBudget { claim }
            | Self::RecoveryUnknown { claim }
            | Self::RecoveryMismatch { claim }
            | Self::Recovery { claim, .. }
            | Self::Execution { claim, .. } => claim,
        }
    }
}

/// A single-use, request-bound candidate. This contains no ALLOW or commit
/// proof. Dispatch requires a durable host recovery claim. The owner must
/// provide truthful session, request bytes and current target facts.
pub struct PreparedUnifiedWrite<'a> {
    execution: UnifiedSdkWriteExecution,
    claim: UnifiedWriteRecoveryClaim,
    token: &'a AccessToken,
}

impl PreparedUnifiedWrite<'_> {
    /// The selector carried by the recovery claim. It grants no access to the
    /// result; the host store must persist it as part of `claim_once`.
    pub fn recovery_lookup(&self) -> &UnifiedSdkBusinessRecoveryLookup {
        &self.claim.lookup
    }

    pub fn recovery_claim(&self) -> &UnifiedWriteRecoveryClaim {
        &self.claim
    }

    /// Consume the prepared value and send once. UNKNOWN, including cancellation
    /// after dispatch, requires read-only reconciliation by the original actor.
    /// A cancelled future cannot return an error: retain the claim before dispatch
    /// or recover it from the host's durable store.
    /// A newly prepared value is not permission to retry this operation.
    pub async fn dispatch(
        self,
        client: &SdkClient,
        recovery: &dyn UnifiedWriteRecoveryStore,
        claim_timeout: Duration,
    ) -> Result<UnifiedSdkBusinessRecoveryObservation, PreparedUnifiedWriteError> {
        let claim = Box::new(self.claim);
        if claim_timeout.is_zero() || claim_timeout > Duration::from_secs(30) {
            return Err(PreparedUnifiedWriteError::InvalidBudget { claim });
        }
        let Some(deadline) = Instant::now().checked_add(claim_timeout) else {
            return Err(PreparedUnifiedWriteError::InvalidBudget { claim });
        };
        // A candidate can age while waiting in the host queue. Avoid claiming
        // an already expired attempt. The transport checks again after the claim.
        if let Err(source) = crate::unix_millis().and_then(|now| {
            self.execution
                .bundle
                .authorization
                .request
                .validate_at(now)
                .map_err(SdkError::Contract)
        }) {
            return Err(PreparedUnifiedWriteError::Execution {
                claim,
                source: source.into(),
            });
        }
        let receipt = match tokio::time::timeout(claim_timeout, recovery.claim_once(&claim)).await {
            Ok(Ok(receipt)) => receipt,
            Ok(Err(source)) => return Err(PreparedUnifiedWriteError::Recovery { claim, source }),
            Err(_) => return Err(PreparedUnifiedWriteError::RecoveryUnknown { claim }),
        };
        if Instant::now() >= deadline {
            return Err(PreparedUnifiedWriteError::RecoveryUnknown { claim });
        }
        if receipt != *claim {
            return Err(PreparedUnifiedWriteError::RecoveryMismatch { claim });
        }
        client
            .dispatch_write(self.execution, self.token)
            .await
            .map_err(|source| PreparedUnifiedWriteError::Execution { claim, source })
    }
}

impl<'a> PreparedUnifiedWrite<'a> {
    /// Validate the exact body and preconditions before reserving a host claim.
    pub fn new(
        bundle: SignedUnifiedWriteBundle,
        body: &[u8],
        metadata: &[u8],
        token: &'a AccessToken,
    ) -> Result<Self, ContractError> {
        let request = &bundle.authorization.request;
        let lookup = UnifiedSdkBusinessRecoveryLookup {
            app_id: request.app_id.clone(),
            operation_id: request.operation_id.clone(),
        };
        lookup.validate()?;
        let claim = UnifiedWriteRecoveryClaim {
            lookup,
            operation_digest: bundle.write.intent.operation_digest()?,
            request_digest: request.digest()?,
        };
        let execution = UnifiedSdkWriteExecution::new(bundle, body, metadata)?;
        Ok(Self {
            execution,
            claim,
            token,
        })
    }
}

impl UnifiedWriteRecoveryClaim {
    /// Observe the original claimed attempt with the original actor's credentials.
    pub async fn observe(
        &self,
        client: &SdkClient,
        token: &AccessToken,
    ) -> Result<UnifiedSdkBusinessRecoveryObservation, SdkRecoveryError> {
        client
            .observe_unified_business_recovery(
                &self.lookup,
                &self.operation_digest,
                &self.request_digest,
                token,
            )
            .await
    }
}
