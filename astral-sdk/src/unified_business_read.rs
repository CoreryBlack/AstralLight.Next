//! One protected SDK business read and its independently reconciled audit.
use crate::{
    transport, unified_read_guard::validate_context, AccessToken, SdkClient, SdkError,
    UnifiedReadContext, UnifiedReadGuardError,
};
use astral_sdk_contracts::{
    SignedUnifiedSdkBusinessReadRequest, SignedUnifiedSdkBusinessReadResponse,
    MAX_REQUEST_BODY_BYTES, MAX_UNIFIED_SDK_READ_OUTPUT_BYTES, MAX_UNIFIED_SDK_READ_RESPONSE_BYTES,
    UNIFIED_SDK_READ_EXECUTION_PATH,
};
use reqwest::StatusCode;

#[derive(Debug, thiserror::Error)]
pub enum SdkBusinessReadError {
    #[error(transparent)]
    BeforeDispatch(#[from] SdkError),
    #[error(transparent)]
    InvalidContext(#[from] UnifiedReadGuardError),
    #[error("protected read unavailable; retain any audit identifier")]
    Pending { audit_id: Option<String> },
    #[error("protected read denied; audit id {audit_id}")]
    Denied { audit_id: String },
}

/// Actual business bytes are intentionally omitted from Debug output.
pub struct SdkBusinessReadResult {
    pub body: Vec<u8>,
    pub audit_id: String,
}
impl std::fmt::Debug for SdkBusinessReadResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdkBusinessReadResult")
            .field("audit_id", &self.audit_id)
            .finish_non_exhaustive()
    }
}

impl SdkClient {
    /// Read only through a trusted same-writer owner. The caller must supply
    /// the original signed GET/HEAD, verified session and an explicit response
    /// bound. This does not grant later reads or prove the owner's topology.
    pub async fn execute_unified_business_read(
        &self,
        signed: &SignedUnifiedSdkBusinessReadRequest,
        access_token: &AccessToken,
        context: UnifiedReadContext<'_>,
        max_output_bytes: usize,
    ) -> Result<SdkBusinessReadResult, SdkBusinessReadError> {
        if max_output_bytes > MAX_UNIFIED_SDK_READ_OUTPUT_BYTES {
            return Err(SdkError::Configuration("business read output limit exceeds 1MiB").into());
        }
        if !matches!(signed.authorization.request.method.as_str(), "GET" | "HEAD") {
            return Err(SdkError::Configuration("business read requires GET or HEAD").into());
        }
        validate_context(&signed.authorization.request, &context)?;
        signed
            .authorization
            .request
            .validate_at(crate::unix_millis()?)
            .map_err(SdkError::Contract)?;
        let body = serde_json::to_vec(signed).map_err(|_| SdkError::ResponseFormat)?;
        if body.len() > MAX_REQUEST_BODY_BYTES {
            return Err(SdkError::ResponseTooLarge.into());
        }
        let body = bytes::Bytes::from(body);
        let response = self
            .post_once(UNIFIED_SDK_READ_EXECUTION_PATH, access_token, &body)?
            .send()
            .await
            .map_err(|_| SdkBusinessReadError::Pending { audit_id: None })?;
        let audit_id = transport::audit_id(response.headers());
        if response.status() == StatusCode::FORBIDDEN {
            if let Some(audit_id) = crate::unified_denial::verify_business_denial(
                response,
                &self.decision_key,
                &self.decision_key_id,
                UNIFIED_SDK_READ_EXECUTION_PATH,
                &body,
            )
            .await
            {
                return Err(SdkBusinessReadError::Denied { audit_id });
            }
            return Err(SdkBusinessReadError::Pending { audit_id: None });
        }
        if response.status() != StatusCode::OK {
            return Err(SdkBusinessReadError::Pending { audit_id });
        }
        let Some(audit_id) = audit_id else {
            return Err(SdkBusinessReadError::Pending { audit_id: None });
        };
        let wire_limit = (max_output_bytes * 4)
            .div_ceil(3)
            .saturating_add(8192)
            .min(MAX_UNIFIED_SDK_READ_RESPONSE_BYTES);
        let payload: SignedUnifiedSdkBusinessReadResponse = transport::success(
            response,
            wire_limit,
            &signed.authorization.request.request_id,
        )
        .await
        .map_err(|_| SdkBusinessReadError::Pending {
            audit_id: Some(audit_id.clone()),
        })?;
        if payload.response.audit_id() != audit_id {
            return Err(SdkBusinessReadError::Pending {
                audit_id: Some(audit_id),
            });
        }
        let body = payload
            .verify_current(
                &self.decision_key,
                &self.decision_key_id,
                &signed.authorization.request,
            )
            .map_err(|_| SdkBusinessReadError::Pending {
                audit_id: Some(audit_id.clone()),
            })?;
        if body.len() > max_output_bytes {
            return Err(SdkBusinessReadError::Pending {
                audit_id: Some(audit_id),
            });
        }
        Ok(SdkBusinessReadResult { body, audit_id })
    }
}
