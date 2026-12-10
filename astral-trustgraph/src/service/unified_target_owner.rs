//! Bounded, deployment-pinned target-owner observations for unified requests.
//!
//! This client establishes neither a session nor a policy decision. Callers
//! must independently verify all mappings and use PolicyEngine for admission.

use std::{
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use astral_common::unified_gateway::{
    bind_verified_unified_sdk_request, verify_unified_gateway_headers_local,
    verify_unified_sdk_envelope, verify_unified_sdk_read_execution,
    verify_unified_sdk_write_envelope, verify_unified_sdk_write_execution, BoundUnifiedRequest,
    ObservedGatewayRequest, UnifiedSdkEnvelopeInput, UnifiedSdkMappedTarget,
    VerifiedUnifiedGatewayContext, VerifiedUnifiedSdkEnvelope, VerifiedUnifiedSdkWriteEnvelope,
    VerifiedUnifiedSdkWriteExecution,
};
use astral_sdk_contracts::{
    ApplicationManifest, SignedUnifiedAuthorizationRequest, SignedUnifiedTargetChallenge,
    SignedUnifiedTargetObservation, UnifiedTargetChallenge, VerifiedUnifiedTargetObservation,
    AUTHORIZATION_PATH, MAX_REQUEST_BODY_BYTES, MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS,
    MAX_UNIFIED_WRITE_TRANSPORT_BYTES, UNIFIED_SDK_READ_EXECUTION_PATH,
    UNIFIED_SDK_WRITE_EXECUTION_PATH, UNIFIED_TARGET_OBSERVATION_PATH,
};
use axum::http::HeaderMap;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{SigningKey, VerifyingKey};
use reqwest::{
    header::{ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
    Client, StatusCode, Url,
};
use sha2::{Digest, Sha256};

const MAX_OWNER_RESPONSE_BYTES: usize = 4 * 1024;
const MAX_CHALLENGE_BODY_BYTES: usize = 4 * 1024;

mod admission;
pub use admission::{
    UnifiedSdkAdmission, UnifiedSdkAdmissionError, UnifiedSdkAdmittedRequest,
    UnifiedSdkAdmittedWrite, UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalStageError,
    UnifiedSdkLocalTargetError, UnifiedSdkLocalTargetLock, UnifiedSdkLocalTargetOwner,
    UnifiedSdkLocalWrite, UnifiedSdkMappedAdmission, UnifiedSdkReadMappingLock,
    UnifiedSdkReadReplayLock, UnifiedSdkReadTargetLock, UnifiedSdkWriteMappingLock,
    UnifiedSdkWriteReplayLock,
};

/// Pins are supplied by the deployment, never by an authorization request.
pub struct UnifiedTargetOwnerClientConfig {
    pub manifest: ApplicationManifest,
    pub app_key_id: String,
    pub app_key: VerifyingKey,
    pub platform_key_id: String,
    pub platform_key: SigningKey,
    pub owner_key_id: String,
    pub owner_key: VerifyingKey,
    pub endpoint: Url,
    pub timeout: Duration,
    /// Explicit testing exception: only literal loopback addresses may use HTTP.
    pub allow_insecure_loopback: bool,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedTargetOwnerClientError {
    #[error("invalid target-owner configuration")]
    Configuration,
    #[error("application request is invalid or not registered")]
    InvalidRequest,
    #[error("target owner is unavailable")]
    Unavailable,
    #[error("target-owner observation is invalid")]
    InvalidObservation,
}

pub struct UnifiedTargetOwnerClient {
    config: UnifiedTargetOwnerClientConfig,
    url: Url,
    http: Client,
    registration_digest: [u8; 32],
}

impl UnifiedTargetOwnerClient {
    pub fn new(
        config: UnifiedTargetOwnerClientConfig,
    ) -> Result<Self, UnifiedTargetOwnerClientError> {
        let platform_public = config.platform_key.verifying_key();
        let key_ids = [
            &config.app_key_id,
            &config.platform_key_id,
            &config.owner_key_id,
        ];
        if config.manifest.validate().is_err()
            || key_ids
                .iter()
                .any(|id| id.len() > 64 || astral_sdk_contracts::identifier(id).is_err())
            || config.platform_key.to_bytes() == [0; 32]
            || config.app_key.is_weak()
            || config.owner_key.is_weak()
            || platform_public.is_weak()
            || config.app_key == config.owner_key
            || config.app_key == platform_public
            || config.owner_key == platform_public
            || config.timeout.is_zero()
            || config.timeout > Duration::from_millis(MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS)
            || config.endpoint.cannot_be_a_base()
            || !matches!(config.endpoint.scheme(), "http" | "https")
            || config.endpoint.host().is_none()
            || !config.endpoint.username().is_empty()
            || config.endpoint.password().is_some()
            || config.endpoint.path() != "/"
            || config.endpoint.query().is_some()
            || config.endpoint.fragment().is_some()
            || (config.endpoint.scheme() == "http"
                && (!config.allow_insecure_loopback || !is_loopback(&config.endpoint)))
        {
            return Err(UnifiedTargetOwnerClientError::Configuration);
        }
        let mut url = config.endpoint.clone();
        url.set_path(UNIFIED_TARGET_OBSERVATION_PATH);
        let http = Client::builder()
            .no_proxy()
            .timeout(config.timeout)
            .connect_timeout(config.timeout.min(Duration::from_secs(2)))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .build()
            .map_err(|_| UnifiedTargetOwnerClientError::Configuration)?;
        let registration_digest = registration_digest(&config)?;
        Ok(Self {
            config,
            url,
            http,
            registration_digest,
        })
    }

    /// Commitment to this client's validated deployment-owned pins. Governance
    /// must approve the same digest before it is used to read SDK mappings.
    /// It does not establish that the registration itself was authorized.
    pub fn registration_digest(&self) -> [u8; 32] {
        self.registration_digest
    }

    /// Verify Gateway and app before any replay reservation or owner lookup.
    fn verify_gateway_http_request(
        &self,
        gateway_secret: &[u8],
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        max_clock_skew_ms: u64,
    ) -> Result<VerifiedUnifiedSdkEnvelope, UnifiedTargetOwnerClientError> {
        let gateway =
            self.verify_gateway_context(gateway_secret, headers, actual, max_clock_skew_ms)?;
        let envelope = self.verify_gateway_request(&gateway, actual.body)?;
        if !matches!(
            envelope.signed_request().request.method.as_str(),
            "GET" | "HEAD"
        ) {
            return Err(UnifiedTargetOwnerClientError::InvalidRequest);
        }
        Ok(envelope)
    }

    fn verify_gateway_http_write_request(
        &self,
        gateway_secret: &[u8],
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        max_clock_skew_ms: u64,
    ) -> Result<VerifiedUnifiedSdkWriteEnvelope, UnifiedTargetOwnerClientError> {
        let gateway =
            self.verify_gateway_context(gateway_secret, headers, actual, max_clock_skew_ms)?;
        verify_unified_sdk_write_envelope(UnifiedSdkEnvelopeInput {
            gateway: &gateway,
            body: actual.body,
            manifest: &self.config.manifest,
            app_key_id: &self.config.app_key_id,
            app_key: &self.config.app_key,
        })
        .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)
    }

    fn verify_gateway_http_read_execution_request(
        &self,
        gateway_secret: &[u8],
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        max_clock_skew_ms: u64,
    ) -> Result<VerifiedUnifiedSdkEnvelope, UnifiedTargetOwnerClientError> {
        if actual.audience != "trustgraph"
            || actual.method != "POST"
            || actual.path_and_query != UNIFIED_SDK_READ_EXECUTION_PATH
            || actual.operation_id.is_some()
        {
            return Err(UnifiedTargetOwnerClientError::InvalidRequest);
        }
        let gateway = verify_unified_gateway_headers_local(
            gateway_secret,
            headers,
            actual,
            max_clock_skew_ms,
            MAX_REQUEST_BODY_BYTES,
        )
        .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)?;
        verify_unified_sdk_read_execution(UnifiedSdkEnvelopeInput {
            gateway: &gateway,
            body: actual.body,
            manifest: &self.config.manifest,
            app_key_id: &self.config.app_key_id,
            app_key: &self.config.app_key,
        })
        .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)
    }

    fn verify_gateway_http_write_execution_request(
        &self,
        gateway_secret: &[u8],
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        max_clock_skew_ms: u64,
    ) -> Result<VerifiedUnifiedSdkWriteExecution, UnifiedTargetOwnerClientError> {
        if actual.audience != "trustgraph"
            || actual.method != "POST"
            || actual.path_and_query != UNIFIED_SDK_WRITE_EXECUTION_PATH
            || actual.operation_id.is_some()
        {
            return Err(UnifiedTargetOwnerClientError::InvalidRequest);
        }
        let gateway = verify_unified_gateway_headers_local(
            gateway_secret,
            headers,
            actual,
            max_clock_skew_ms,
            MAX_UNIFIED_WRITE_TRANSPORT_BYTES,
        )
        .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)?;
        verify_unified_sdk_write_execution(UnifiedSdkEnvelopeInput {
            gateway: &gateway,
            body: actual.body,
            manifest: &self.config.manifest,
            app_key_id: &self.config.app_key_id,
            app_key: &self.config.app_key,
        })
        .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)
    }

    fn verify_gateway_context(
        &self,
        gateway_secret: &[u8],
        headers: &HeaderMap,
        actual: &ObservedGatewayRequest<'_>,
        max_clock_skew_ms: u64,
    ) -> Result<VerifiedUnifiedGatewayContext, UnifiedTargetOwnerClientError> {
        if actual.audience != "trustgraph"
            || actual.method != "POST"
            || actual.path_and_query != AUTHORIZATION_PATH
            || actual.operation_id.is_some()
        {
            return Err(UnifiedTargetOwnerClientError::InvalidRequest);
        }
        verify_unified_gateway_headers_local(
            gateway_secret,
            headers,
            actual,
            max_clock_skew_ms,
            MAX_REQUEST_BODY_BYTES,
        )
        .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)
    }

    fn verify_gateway_request(
        &self,
        gateway: &VerifiedUnifiedGatewayContext,
        body: &[u8],
    ) -> Result<VerifiedUnifiedSdkEnvelope, UnifiedTargetOwnerClientError> {
        verify_unified_sdk_envelope(UnifiedSdkEnvelopeInput {
            gateway,
            body,
            manifest: &self.config.manifest,
            app_key_id: &self.config.app_key_id,
            app_key: &self.config.app_key,
        })
        .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)
    }

    fn validate_mapping(
        &self,
        envelope: &VerifiedUnifiedSdkEnvelope,
        mapping: &UnifiedSdkMappedTarget,
    ) -> Result<(), UnifiedTargetOwnerClientError> {
        let identity = envelope.gateway().context().identity;
        if mapping.subject_user != identity.user_id
            || mapping.subject_identity_card != identity.identity_card_id
            || mapping.mapping_digest == [0; 32]
            || envelope.signed_request().request.facts.owner.is_some() != mapping.owner.is_some()
            || mapping.valid_until <= 0
            || (now_ms().ok_or(UnifiedTargetOwnerClientError::Unavailable)? / 1_000)
                >= u64::try_from(mapping.valid_until)
                    .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)?
        {
            return Err(UnifiedTargetOwnerClientError::InvalidRequest);
        }
        Ok(())
    }

    /// This binds one owner response, but does not prove the mapping is live.
    async fn bind_verified_request(
        &self,
        envelope: &VerifiedUnifiedSdkEnvelope,
        mapping: UnifiedSdkMappedTarget,
    ) -> Result<BoundUnifiedRequest, UnifiedTargetOwnerClientError> {
        self.validate_mapping(envelope, &mapping)?;
        let observation = self.observe(envelope.signed_request()).await?;
        bind_verified_unified_sdk_request(envelope, &observation, mapping)
            .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)
    }

    /// Challenge the pinned owner once. The platform must make a new call for
    /// each evidence capture and perform its own session and policy checks.
    pub async fn observe(
        &self,
        signed: &SignedUnifiedAuthorizationRequest,
    ) -> Result<VerifiedUnifiedTargetObservation, UnifiedTargetOwnerClientError> {
        let now = now_ms().ok_or(UnifiedTargetOwnerClientError::Unavailable)?;
        if signed.request.validate_at(now).is_err()
            || signed.request.key_id != self.config.app_key_id
            || !self
                .config
                .manifest
                .permits_unified_request(&signed.request)
            || signed.verify(&self.config.app_key).is_err()
        {
            return Err(UnifiedTargetOwnerClientError::InvalidRequest);
        }
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|_| UnifiedTargetOwnerClientError::Unavailable)?;
        let now = now_ms().ok_or(UnifiedTargetOwnerClientError::Unavailable)?;
        let expires = now
            .checked_add(MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS)
            .ok_or(UnifiedTargetOwnerClientError::Unavailable)?;
        let challenge = UnifiedTargetChallenge::new(
            &signed.request,
            URL_SAFE_NO_PAD.encode(random),
            now,
            expires,
        )
        .map_err(|_| UnifiedTargetOwnerClientError::InvalidRequest)?;
        let signed_challenge = SignedUnifiedTargetChallenge::sign(
            &self.config.platform_key_id,
            &self.config.platform_key,
            challenge.clone(),
        )
        .map_err(|_| UnifiedTargetOwnerClientError::Unavailable)?;
        let body = serde_json::to_vec(&signed_challenge)
            .map_err(|_| UnifiedTargetOwnerClientError::Unavailable)?;
        if body.len() > MAX_CHALLENGE_BODY_BYTES {
            return Err(UnifiedTargetOwnerClientError::InvalidRequest);
        }
        let response = self
            .http
            .post(self.url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .header(CACHE_CONTROL, "no-store")
            .body(body)
            .send()
            .await
            .map_err(|_| UnifiedTargetOwnerClientError::Unavailable)?;
        if response.status() != StatusCode::OK {
            return Err(UnifiedTargetOwnerClientError::Unavailable);
        }
        let bytes = read_bounded(response).await?;
        let observation: SignedUnifiedTargetObservation = serde_json::from_slice(&bytes)
            .map_err(|_| UnifiedTargetOwnerClientError::InvalidObservation)?;
        observation
            .verify(
                &self.config.owner_key,
                &self.config.owner_key_id,
                &challenge,
                &signed.request,
                now_ms().ok_or(UnifiedTargetOwnerClientError::Unavailable)?,
            )
            .map_err(|_| UnifiedTargetOwnerClientError::InvalidObservation)
    }
}

fn registration_digest(
    config: &UnifiedTargetOwnerClientConfig,
) -> Result<[u8; 32], UnifiedTargetOwnerClientError> {
    let manifest_digest = config
        .manifest
        .digest()
        .map_err(|_| UnifiedTargetOwnerClientError::Configuration)?;
    let platform_public = config.platform_key.verifying_key();
    let mut hash = Sha256::new();
    hash.update(b"astrallight/unified-sdk/owner-registration/1\0");
    for field in [
        config.manifest.app_id.as_bytes(),
        config.manifest.revision.as_bytes(),
        manifest_digest.as_bytes(),
        config.app_key_id.as_bytes(),
        config.app_key.as_bytes(),
        config.platform_key_id.as_bytes(),
        platform_public.as_bytes(),
        config.owner_key_id.as_bytes(),
        config.owner_key.as_bytes(),
        config.endpoint.as_str().as_bytes(),
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    Ok(hash.finalize().into())
}

async fn read_bounded(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, UnifiedTargetOwnerClientError> {
    if response
        .content_length()
        .is_some_and(|value| value > MAX_OWNER_RESPONSE_BYTES as u64)
    {
        return Err(UnifiedTargetOwnerClientError::InvalidObservation);
    }
    let mut content_types = response.headers().get_all(CONTENT_TYPE).iter();
    let content_type = content_types.next().and_then(|value| value.to_str().ok());
    if content_types.next().is_some()
        || !content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|part| part.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return Err(UnifiedTargetOwnerClientError::InvalidObservation);
    }
    let mut encodings = response.headers().get_all(CONTENT_ENCODING).iter();
    if encodings
        .next()
        .is_some_and(|value| value.as_bytes() != b"identity")
        || encodings.next().is_some()
    {
        return Err(UnifiedTargetOwnerClientError::InvalidObservation);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| UnifiedTargetOwnerClientError::Unavailable)?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_OWNER_RESPONSE_BYTES {
            return Err(UnifiedTargetOwnerClientError::InvalidObservation);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

fn is_loopback(url: &Url) -> bool {
    url.host_str()
        .and_then(|host| {
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok()
        })
        .is_some_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests;
