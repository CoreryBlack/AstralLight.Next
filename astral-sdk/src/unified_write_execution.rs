//! One-shot SDK business write; inconclusive outcomes must be reconciled.
use crate::{read_bounded_response, AccessToken, SdkClient, SdkError};
use astral_sdk_contracts::{
    ApiResponseEnvelope, SignedUnifiedSdkBusinessObservation, SignedUnifiedWriteBundle,
    UnifiedSdkBusinessRecoveryLookup, UnifiedSdkBusinessRecoveryObservation,
    UnifiedSdkWriteExecution, MAX_UNIFIED_WRITE_TRANSPORT_BYTES, UNIFIED_SDK_WRITE_EXECUTION_PATH,
};
use reqwest::{
    header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
    StatusCode,
};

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
    pub async fn execute_unified_business_write(
        &self,
        bundle: &SignedUnifiedWriteBundle,
        body: &[u8],
        metadata: &[u8],
        access_token: &AccessToken,
    ) -> Result<UnifiedSdkBusinessRecoveryObservation, SdkWriteExecutionError> {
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
        let execution = UnifiedSdkWriteExecution::new(bundle.clone(), body, metadata)
            .map_err(SdkError::Contract)?;
        let payload = serde_json::to_vec(&execution).map_err(|_| SdkError::ResponseFormat)?;
        if payload.len() > MAX_UNIFIED_WRITE_TRANSPORT_BYTES {
            return Err(SdkError::ResponseTooLarge.into());
        }
        let url = self
            .endpoint
            .join(UNIFIED_SDK_WRITE_EXECUTION_PATH)
            .map_err(|_| SdkError::Configuration("invalid SDK business execution path"))?;
        let response = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .bearer_auth(access_token.expose())
            .body(payload.clone())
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
        let mut cache = response.headers().get_all(CACHE_CONTROL).iter();
        if cache.next().and_then(|value| value.to_str().ok()) != Some("no-store")
            || cache.next().is_some()
        {
            return Err(SdkWriteExecutionError::Unknown);
        }
        let mut types = response.headers().get_all(CONTENT_TYPE).iter();
        if types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
            || types.next().is_some()
        {
            return Err(SdkWriteExecutionError::Unknown);
        }
        let mut encodings = response.headers().get_all(CONTENT_ENCODING).iter();
        if encodings
            .next()
            .is_some_and(|v| v.as_bytes() != b"identity")
            || encodings.next().is_some()
        {
            return Err(SdkWriteExecutionError::Unknown);
        }
        let bytes = read_bounded_response(response, self.max_response_bytes)
            .await
            .map_err(|_| SdkWriteExecutionError::Unknown)?;
        let envelope: ApiResponseEnvelope<SignedUnifiedSdkBusinessObservation> =
            serde_json::from_slice(&bytes).map_err(|_| SdkWriteExecutionError::Unknown)?;
        if !envelope.success
            || envelope.code != 200
            || envelope.trace_id.as_deref() != Some(lookup.operation_id.as_str())
        {
            return Err(SdkWriteExecutionError::Unknown);
        }
        let observation = envelope.data.ok_or(SdkWriteExecutionError::Unknown)?;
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
