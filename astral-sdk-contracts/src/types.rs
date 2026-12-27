use crate::validation::opaque_identifier;
use serde::{Deserialize, Serialize};
use thiserror::Error;
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContractError {
    #[error("invalid {field}: {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    #[error("signature is invalid")]
    InvalidSignature,
    #[error("signature key id does not match the expected key")]
    KeyIdMismatch,
    #[error("request or decision binding does not match")]
    BindingMismatch,
    #[error("signed decision is expired or outside its validity window")]
    DecisionExpired,

    #[error("canonical payload exceeds its configured size limit")]
    PayloadTooLarge,
    #[error("serialization failed: {0}")]
    Serialization(String),
}

pub(crate) fn invalid(field: &'static str, reason: &'static str) -> ContractError {
    ContractError::InvalidField { field, reason }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSubject {
    pub issuer: String,
    pub subject: String,
}

impl ExternalSubject {
    pub fn validate(&self) -> Result<(), ContractError> {
        opaque_identifier(&self.issuer)
            .map_err(|_| invalid("issuer", "invalid opaque identifier"))?;
        opaque_identifier(&self.subject)
            .map_err(|_| invalid("subject", "invalid opaque identifier"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceOperation {
    Object,
    ScopedCollection,
}

pub(crate) fn validate_positive_target_id(value: &str) -> Result<(), ContractError> {
    if value.is_empty()
        || value.len() > 19
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
        || value.parse::<i64>().ok().filter(|id| *id > 0).is_none()
    {
        return Err(invalid("target_id", "must be a positive decimal integer"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiResponseEnvelope<T> {
    pub success: bool,
    pub code: i32,
    pub message: String,
    pub data: Option<T>,
    #[serde(default)]
    pub error_type: Option<String>,
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub required_permission: Option<String>,
    #[serde(default)]
    pub request_path: Option<String>,
    #[serde(default)]
    pub request_method: Option<String>,
    pub timestamp: i64,
    #[serde(default)]
    pub trace_id: Option<String>,
}

pub(crate) fn validate_method(method: &str) -> Result<(), ContractError> {
    if matches!(
        method,
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    ) {
        Ok(())
    } else {
        Err(invalid(
            "method",
            "unsupported or non-canonical HTTP method",
        ))
    }
}
