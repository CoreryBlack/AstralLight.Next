//! Shared one-shot HTTP transport. Signatures bind the exact posted bytes.
use crate::{read_bounded_response, AccessToken, SdkClient, SdkError};
use astral_sdk_contracts::ApiResponseEnvelope;
use bytes::Bytes;
use reqwest::{
    header::{HeaderMap, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
    Response,
};

impl SdkClient {
    pub(super) fn post_once(
        &self,
        path: &'static str,
        token: &AccessToken,
        body: &Bytes,
    ) -> Result<reqwest::RequestBuilder, SdkError> {
        let url = self
            .endpoint
            .join(path)
            .map_err(|_| SdkError::Configuration("invalid SDK path"))?;
        Ok(self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .bearer_auth(token.expose())
            .body(body.clone()))
    }
}

fn canonical_audit_id(value: &str) -> bool {
    value.len() == 36
        && value != "00000000-0000-0000-0000-000000000000"
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(super) fn audit_id(headers: &HeaderMap) -> Option<String> {
    one(headers, "x-authorization-audit-id")
        .filter(|v| canonical_audit_id(v))
        .map(str::to_owned)
}

pub(super) fn json_headers(headers: &HeaderMap) -> bool {
    one(headers, CACHE_CONTROL.as_str()) == Some("no-store")
        && one(headers, CONTENT_TYPE.as_str()) == Some("application/json")
        && (!headers.contains_key(CONTENT_ENCODING)
            || one(headers, CONTENT_ENCODING.as_str()) == Some("identity"))
}

pub(super) async fn success<T: serde::de::DeserializeOwned>(
    response: Response,
    limit: usize,
    trace: &str,
) -> Result<T, SdkError> {
    if !json_headers(response.headers()) {
        return Err(SdkError::ResponseFormat);
    }
    let bytes = read_bounded_response(response, limit).await?;
    let envelope: ApiResponseEnvelope<T> =
        serde_json::from_slice(&bytes).map_err(|_| SdkError::ResponseFormat)?;
    if !envelope.success || envelope.code != 200 || envelope.trace_id.as_deref() != Some(trace) {
        return Err(SdkError::PlatformFailure);
    }
    envelope.data.ok_or(SdkError::PlatformFailure)
}
