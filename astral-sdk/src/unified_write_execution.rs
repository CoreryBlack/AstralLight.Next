//! One-shot SDK business write; inconclusive outcomes must be reconciled.
use crate::{transport, AccessToken, SdkClient, SdkError};
use astral_sdk_contracts::{
    SignedUnifiedSdkBusinessObservation, UnifiedSdkBusinessRecoveryLookup,
    UnifiedSdkBusinessRecoveryObservation, UnifiedSdkWriteExecution,
    MAX_UNIFIED_WRITE_TRANSPORT_BYTES, UNIFIED_SDK_WRITE_EXECUTION_PATH,
};
use reqwest::StatusCode;

#[derive(Debug, thiserror::Error)]
pub enum SdkWriteExecutionError {
    #[error(transparent)]
    BeforeDispatch(#[from] SdkError),
    #[error("business write outcome unknown; retain the original operation and reconcile it")]
    Unknown,
    /// This attempt was denied after durable audit; it says nothing about
    /// another attempt using the same business operation identity.
    #[error("business write attempt denied; audit id {audit_id}")]
    Denied { audit_id: String },
}

impl SdkClient {
    /// Send exactly once. A successful result is an observed durable outcome;
    /// UNKNOWN includes any malformed or failed response after dispatch and
    /// must never cause an automatic replay. Keep the original app/operation.
    pub(super) async fn dispatch_write(
        &self,
        execution: UnifiedSdkWriteExecution,
        access_token: &AccessToken,
    ) -> Result<UnifiedSdkBusinessRecoveryObservation, SdkWriteExecutionError> {
        let bundle = &execution.bundle;
        let lookup = UnifiedSdkBusinessRecoveryLookup {
            app_id: bundle.authorization.request.app_id.clone(),
            operation_id: bundle.authorization.request.operation_id.clone(),
        };
        lookup.validate().map_err(SdkError::Contract)?;
        bundle
            .authorization
            .request
            .validate_at(crate::unix_millis()?)
            .map_err(SdkError::Contract)?;
        let payload = serde_json::to_vec(&execution).map_err(|_| SdkError::ResponseFormat)?;
        if payload.len() > MAX_UNIFIED_WRITE_TRANSPORT_BYTES {
            return Err(SdkError::ResponseTooLarge.into());
        }
        let payload = bytes::Bytes::from(payload);
        let response = self
            .post_once(UNIFIED_SDK_WRITE_EXECUTION_PATH, access_token, &payload)?
            .send()
            .await
            .map_err(|_| SdkWriteExecutionError::Unknown)?;
        if response.status() == StatusCode::FORBIDDEN {
            if let Some(audit_id) = crate::unified_denial::verify_business_denial(
                response,
                &self.decision_key,
                &self.decision_key_id,
                UNIFIED_SDK_WRITE_EXECUTION_PATH,
                &payload,
            )
            .await
            {
                return Err(SdkWriteExecutionError::Denied { audit_id });
            }
            return Err(SdkWriteExecutionError::Unknown);
        }
        if response.status() != StatusCode::OK {
            return Err(SdkWriteExecutionError::Unknown);
        }
        let observation: SignedUnifiedSdkBusinessObservation =
            transport::success(response, self.max_response_bytes, &lookup.operation_id)
                .await
                .map_err(|_| SdkWriteExecutionError::Unknown)?;
        observation
            .verify_current(
                &self.decision_key,
                &self.decision_key_id,
                UNIFIED_SDK_WRITE_EXECUTION_PATH,
                &payload,
                &lookup,
            )
            .map_err(|_| SdkWriteExecutionError::Unknown)
    }
}
