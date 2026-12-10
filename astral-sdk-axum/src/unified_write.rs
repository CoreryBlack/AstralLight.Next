//! App-local construction of exact unified write inputs, not authorization.

use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use astral_sdk::{AccessToken, SdkClient, SdkWriteExecutionError};
use astral_sdk_contracts::{
    ContractError, SignedUnifiedWriteBundle, UnifiedAuthorizationRequest, UnifiedResourceFacts,
    UnifiedSdkBusinessRecoveryLookup, UnifiedSdkBusinessRecoveryObservation, UnifiedWriteContext,
    UnifiedWriteIntent,
};
use http::request::Parts;

use crate::{ApplicationBinding, AuthenticatedActor};

/// The host must obtain `actor` from its trusted session, `facts` from the
/// protected owner state, and the bytes from this same incoming request. The
/// metadata must contain every header/precondition that affects its meaning.
pub struct UnifiedWriteSigningInput<'a> {
    pub request: UnifiedAuthorizationRequest,
    pub parts: &'a Parts,
    pub actor: &'a AuthenticatedActor,
    pub operation_id: &'a str,
    pub facts: &'a UnifiedResourceFacts,
    pub body: &'a [u8],
    pub metadata: &'a [u8],
}

#[derive(Debug, thiserror::Error)]
pub enum UnifiedWriteSigningError {
    #[error("actual owner request and registered authorization input differ")]
    Mismatch,
    #[error("local clock is unavailable")]
    ClockUnavailable,
    #[error(transparent)]
    Contract(#[from] ContractError),
}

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
    bundle: SignedUnifiedWriteBundle,
    claim: UnifiedWriteRecoveryClaim,
    body: &'a [u8],
    metadata: &'a [u8],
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
        let claim = Box::new(self.claim.clone());
        if claim_timeout.is_zero() || claim_timeout > Duration::from_secs(30) {
            return Err(PreparedUnifiedWriteError::InvalidBudget { claim });
        }
        let Some(deadline) = Instant::now().checked_add(claim_timeout) else {
            return Err(PreparedUnifiedWriteError::InvalidBudget { claim });
        };
        let receipt = match tokio::time::timeout(claim_timeout, recovery.claim_once(&self.claim))
            .await
        {
            Ok(Ok(receipt)) => receipt,
            Ok(Err(source)) => return Err(PreparedUnifiedWriteError::Recovery { claim, source }),
            Err(_) => return Err(PreparedUnifiedWriteError::RecoveryUnknown { claim }),
        };
        if Instant::now() >= deadline {
            return Err(PreparedUnifiedWriteError::RecoveryUnknown { claim });
        }
        if receipt != self.claim {
            return Err(PreparedUnifiedWriteError::RecoveryMismatch { claim });
        }
        client
            .execute_unified_business_write(&self.bundle, self.body, self.metadata, self.token)
            .await
            .map_err(|source| PreparedUnifiedWriteError::Execution { claim, source })
    }
}

impl ApplicationBinding {
    /// Prepare a single attempt from this same trusted local request. This
    /// does not dispatch, persist the recovery key or modify business state.
    pub fn prepare_unified_write<'a>(
        &self,
        input: UnifiedWriteSigningInput<'a>,
    ) -> Result<PreparedUnifiedWrite<'a>, UnifiedWriteSigningError> {
        let body = input.body;
        let metadata = input.metadata;
        let token = &input.actor.gateway_access_token;
        let bundle = self.sign_unified_write(input)?;
        let request = &bundle.authorization.request;
        let lookup = UnifiedSdkBusinessRecoveryLookup {
            app_id: request.app_id.clone(),
            operation_id: request.operation_id.clone(),
        };
        lookup.validate()?;
        let claim = UnifiedWriteRecoveryClaim {
            lookup: lookup.clone(),
            operation_digest: bundle.write.intent.operation_digest()?,
            request_digest: request.digest()?,
        };
        Ok(PreparedUnifiedWrite {
            bundle,
            claim,
            body,
            metadata,
            token,
        })
    }

    /// Sign the actual write's authorization and exact input together.
    /// No network request, nonce reservation, policy decision or commit occurs.
    pub fn sign_unified_write(
        &self,
        input: UnifiedWriteSigningInput<'_>,
    ) -> Result<SignedUnifiedWriteBundle, UnifiedWriteSigningError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| UnifiedWriteSigningError::ClockUnavailable)?
            .as_millis()
            .try_into()
            .map_err(|_| UnifiedWriteSigningError::ClockUnavailable)?;
        let path = input
            .parts
            .uri
            .path_and_query()
            .map(|value| value.as_str())
            .ok_or(UnifiedWriteSigningError::Mismatch)?;
        if input.request.app_id != self.app_id
            || input.request.key_id != self.key_id
            || !self.manifest.permits_unified_request(&input.request)
        {
            return Err(UnifiedWriteSigningError::Mismatch);
        }
        input.request.validate_at(now_ms)?;
        let intent = UnifiedWriteIntent::from_actual(input.request, input.body, input.metadata)?;
        let context = UnifiedWriteContext {
            app_id: &self.app_id,
            subject: &input.actor.subject,
            session_token_id: &input.actor.session_token_id,
            method: input.parts.method.as_str(),
            path_and_query: path,
            // The registered manifest already binds the action to this method,
            // path, resolver and target. It is not derived from a role/header.
            action: &intent.request.action,
            operation_id: input.operation_id,
            facts: input.facts,
        };
        intent.matches_actual(&context, input.body, input.metadata)?;
        Ok(SignedUnifiedWriteBundle::sign(&self.signing_key, intent)?)
    }
}

#[cfg(test)]
mod tests;
