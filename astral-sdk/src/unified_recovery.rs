//! Read-only lookup of a historical SDK business outcome.

use astral_sdk_contracts::{
    ApiResponseEnvelope, SignedUnifiedSdkBusinessObservation, UnifiedSdkBusinessRecoveryLookup,
    UnifiedSdkBusinessRecoveryObservation, UnifiedSdkBusinessRecoveryRequest,
    UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
};
use reqwest::{
    header::{HeaderValue, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
    StatusCode,
};

use crate::{read_bounded_response, AccessToken, SdkClient, SdkError};

#[derive(Debug, thiserror::Error)]
pub enum SdkRecoveryError {
    #[error(transparent)]
    Sdk(#[from] SdkError),
    #[error("recovery outcome is pending; retain the original operation and audit id")]
    Pending { audit_id: Option<String> },
}

pub(super) fn canonical_audit_id(value: &str) -> bool {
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

impl SdkClient {
    /// Observe a prior operation. A successful observation does not certify
    /// the original COMMIT time or allow a new write. UNKNOWN must not be
    /// turned into an automatic replay of the original business action.
    pub async fn observe_unified_business_recovery(
        &self,
        lookup: &UnifiedSdkBusinessRecoveryLookup,
        operation_digest: &str,
        original_request_digest: &str,
        access_token: &AccessToken,
    ) -> Result<UnifiedSdkBusinessRecoveryObservation, SdkRecoveryError> {
        lookup.validate().map_err(SdkError::Contract)?;
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| SdkError::Configuration("recovery randomness unavailable"))?;
        let request = UnifiedSdkBusinessRecoveryRequest::new(
            lookup.clone(),
            operation_digest,
            original_request_digest,
            nonce,
        )
        .map_err(SdkError::Contract)?;
        let body = serde_json::to_vec(&request).map_err(|_| SdkError::ResponseFormat)?;
        let url = self
            .endpoint
            .join(UNIFIED_SDK_BUSINESS_RECOVERY_PATH)
            .map_err(|_| SdkError::Configuration("invalid recovery endpoint path"))?;
        let response = self
            .http
            .post(url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .bearer_auth(access_token.expose())
            .body(body.clone())
            .send()
            .await
            .map_err(|_| SdkError::Transport)?;
        if response.status() == StatusCode::SERVICE_UNAVAILABLE {
            let mut ids = response
                .headers()
                .get_all("x-authorization-audit-id")
                .iter();
            let id = ids
                .next()
                .and_then(|value| value.to_str().ok())
                .filter(|value| canonical_audit_id(value))
                .map(str::to_owned);
            return Err(SdkRecoveryError::Pending {
                audit_id: if ids.next().is_none() { id } else { None },
            });
        }
        if response.status() != StatusCode::OK {
            return Err(SdkError::HttpStatus(response.status()).into());
        }
        let mut cache = response.headers().get_all(CACHE_CONTROL).iter();
        if cache.next().and_then(|value| value.to_str().ok()) != Some("no-store")
            || cache.next().is_some()
        {
            return Err(SdkError::ResponseFormat.into());
        }
        let mut types = response.headers().get_all(CONTENT_TYPE).iter();
        if types.next().and_then(|value| value.to_str().ok()) != Some("application/json")
            || types.next().is_some()
        {
            return Err(SdkError::ResponseFormat.into());
        }
        let mut encodings = response.headers().get_all(CONTENT_ENCODING).iter();
        if encodings
            .next()
            .is_some_and(|value| value.as_bytes() != b"identity")
            || encodings.next().is_some()
        {
            return Err(SdkError::ResponseFormat.into());
        }
        let bytes = read_bounded_response(response, self.max_response_bytes).await?;
        let envelope: ApiResponseEnvelope<SignedUnifiedSdkBusinessObservation> =
            serde_json::from_slice(&bytes).map_err(|_| SdkError::ResponseFormat)?;
        if !envelope.success
            || envelope.code != 200
            || envelope.trace_id.as_deref() != Some(lookup.operation_id.as_str())
        {
            return Err(SdkError::PlatformFailure.into());
        }
        let observation = envelope.data.ok_or(SdkError::PlatformFailure)?;
        observation
            .verify_current(
                &self.decision_key,
                &self.decision_key_id,
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &body,
                lookup,
            )
            .map_err(SdkError::Contract)
            .map_err(SdkRecoveryError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Bytes,
        extract::State,
        http::{header::AUTHORIZATION, HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::post,
        Json, Router,
    };
    use std::{
        sync::{
            atomic::{AtomicU8, Ordering},
            Arc,
        },
        time::Duration,
    };

    async fn mock(State(mode): State<Arc<AtomicU8>>, headers: HeaderMap, body: Bytes) -> Response {
        if headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some("Bearer test-token") {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let request: UnifiedSdkBusinessRecoveryRequest = serde_json::from_slice(&body).unwrap();
        let lookup = request.lookup;
        match mode.load(Ordering::SeqCst) {
            2 => {
                let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
                response.headers_mut().insert(
                    "x-authorization-audit-id",
                    "00000000-0000-4000-8000-000000000001".parse().unwrap(),
                );
                response
            }
            3 => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            selected => {
                let operation = if selected == 1 {
                    "other-operation".to_owned()
                } else {
                    lookup.operation_id.clone()
                };
                let observation = UnifiedSdkBusinessRecoveryObservation {
                    app_id: lookup.app_id.clone(),
                    operation_id: operation,
                    recorded_at: 100,
                    observed_at: 101,
                };
                let mut signed = SignedUnifiedSdkBusinessObservation::sign(
                    "decision-key",
                    &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
                    UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                    &body,
                    observation,
                )
                .unwrap();
                if selected == 4 {
                    signed.signature.push('a');
                }
                let mut response = Json(
                    serde_json::json!({"success":true,"code":200,"message":"ok","timestamp":1,
                    "traceId":lookup.operation_id,"data":signed}),
                )
                .into_response();
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, "no-store".parse().unwrap());
                response
            }
        }
    }

    #[tokio::test]
    async fn recovery_checks_exact_operation_and_preserves_pending_audit_id() {
        let mode = Arc::new(AtomicU8::new(0));
        let app = Router::new()
            .route(UNIFIED_SDK_BUSINESS_RECOVERY_PATH, post(mock))
            .with_state(mode.clone());
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let config = crate::ClientConfig::new(
            format!("http://{address}/").parse().unwrap(),
            Duration::from_secs(5),
            4096,
            "decision-key",
            ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key(),
        )
        .with_insecure_loopback_http(true);
        let client = SdkClient::new(config).unwrap();
        let token = AccessToken::new("test-token").unwrap();
        let lookup = UnifiedSdkBusinessRecoveryLookup {
            app_id: "app".into(),
            operation_id: "operation-1".into(),
        };
        let operation_digest = "1".repeat(64);
        let original_request_digest = "2".repeat(64);
        assert_eq!(
            client
                .observe_unified_business_recovery(
                    &lookup,
                    &operation_digest,
                    &original_request_digest,
                    &token
                )
                .await
                .unwrap()
                .recorded_at,
            100
        );
        mode.store(1, Ordering::SeqCst);
        assert!(matches!(
            client
                .observe_unified_business_recovery(
                    &lookup,
                    &operation_digest,
                    &original_request_digest,
                    &token
                )
                .await,
            Err(SdkRecoveryError::Sdk(SdkError::Contract(_)))
        ));
        mode.store(2, Ordering::SeqCst);
        assert!(
            matches!(client.observe_unified_business_recovery(&lookup, &operation_digest, &original_request_digest, &token).await,
            Err(SdkRecoveryError::Pending { audit_id: Some(id) }) if id == "00000000-0000-4000-8000-000000000001")
        );
        mode.store(3, Ordering::SeqCst);
        assert!(matches!(
            client
                .observe_unified_business_recovery(
                    &lookup,
                    &operation_digest,
                    &original_request_digest,
                    &token
                )
                .await,
            Err(SdkRecoveryError::Pending { audit_id: None })
        ));
        mode.store(4, Ordering::SeqCst);
        assert!(matches!(
            client
                .observe_unified_business_recovery(
                    &lookup,
                    &operation_digest,
                    &original_request_digest,
                    &token
                )
                .await,
            Err(SdkRecoveryError::Sdk(SdkError::Contract(_)))
        ));
        server.abort();
    }
}
