//! Explicitly mounted business-owner endpoint for unified target observations.

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub use astral_sdk_contracts::UNIFIED_TARGET_OBSERVATION_PATH;
use astral_sdk_contracts::{
    ApplicationManifest, SignedUnifiedTargetChallenge, SignedUnifiedTargetObservation,
    UnifiedResourceFacts, UnifiedTargetChallenge, MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS,
};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, State},
    http::{header::CACHE_CONTROL, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use tokio::sync::Semaphore;

const MAX_CHALLENGE_BODY_BYTES: usize = 4 * 1024;
const MAX_IN_FLIGHT: usize = 128;

/// Facts and trusted observation time returned by the business owner.
pub struct ResolvedUnifiedTarget {
    pub facts: UnifiedResourceFacts,
    pub observed_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnifiedTargetLookupError {
    #[error("target is not available")]
    Unavailable,
}

/// Resolve target facts from the business owner's authoritative state.
/// Challenge fields are selectors, never proof of tenant, owner or generation.
/// The resolver must finish any source transaction before returning; it must
/// not treat an arbitrary caller's request as an observed owner record.
pub trait UnifiedTargetResolver: Send + Sync + 'static {
    fn resolve<'a>(
        &'a self,
        challenge: &'a UnifiedTargetChallenge,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ResolvedUnifiedTarget, UnifiedTargetLookupError>>
                + Send
                + 'a,
        >,
    >;
}

/// Deployment-owned pins and bounds. This configuration must not be assembled
/// from an incoming request or exposed in Debug/log output.
pub struct UnifiedTargetOwnerConfig {
    pub manifest: ApplicationManifest,
    pub platform_key_id: String,
    pub platform_key: VerifyingKey,
    pub owner_key_id: String,
    pub owner_key: SigningKey,
    pub max_in_flight: usize,
    pub lookup_timeout: Duration,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid unified target-owner configuration")]
pub struct UnifiedTargetOwnerError;

pub struct UnifiedTargetOwner<R> {
    config: UnifiedTargetOwnerConfig,
    resolver: Arc<R>,
    capacity: Semaphore,
}

impl<R: UnifiedTargetResolver> UnifiedTargetOwner<R> {
    pub fn new(
        config: UnifiedTargetOwnerConfig,
        resolver: Arc<R>,
    ) -> Result<Self, UnifiedTargetOwnerError> {
        if config.manifest.validate().is_err()
            || astral_sdk_contracts::identifier(&config.platform_key_id).is_err()
            || config.platform_key_id.len() > 64
            || astral_sdk_contracts::identifier(&config.owner_key_id).is_err()
            || config.owner_key_id.len() > 64
            || config.owner_key.to_bytes() == [0; 32]
            || config.platform_key.is_weak()
            || config.owner_key.verifying_key().is_weak()
            || config.owner_key.verifying_key() == config.platform_key
            || !(1..=MAX_IN_FLIGHT).contains(&config.max_in_flight)
            || config.lookup_timeout.is_zero()
            || config.lookup_timeout > Duration::from_millis(MAX_UNIFIED_TARGET_CHALLENGE_TTL_MS)
        {
            return Err(UnifiedTargetOwnerError);
        }
        let capacity = Semaphore::new(config.max_in_flight);
        Ok(Self {
            config,
            resolver,
            capacity,
        })
    }

    /// Returns an independent router; constructing it does not open a listener.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(UNIFIED_TARGET_OBSERVATION_PATH, post(observe::<R>))
            .layer(DefaultBodyLimit::max(MAX_CHALLENGE_BODY_BYTES))
            .with_state(self)
    }
}

async fn observe<R: UnifiedTargetResolver>(
    State(owner): State<Arc<UnifiedTargetOwner<R>>>,
    input: Result<Json<SignedUnifiedTargetChallenge>, JsonRejection>,
) -> Response {
    let Json(signed) = match input {
        Ok(input) => input,
        Err(rejection) => return status(rejection.status()),
    };
    let _permit = match owner.capacity.try_acquire() {
        Ok(permit) => permit,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let now = match now_ms() {
        Some(now) => now,
        None => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let verified = match signed.verify(
        &owner.config.platform_key,
        &owner.config.platform_key_id,
        now,
    ) {
        Ok(challenge) => challenge,
        Err(_) => return status(StatusCode::UNAUTHORIZED),
    };
    let challenge = verified.challenge();
    if challenge.app_id != owner.config.manifest.app_id
        || !owner.config.manifest.routes.iter().any(|route| {
            route.resource_type == challenge.resource_type && route.operation == challenge.operation
        })
    {
        return status(StatusCode::UNAUTHORIZED);
    }
    let remaining = Duration::from_millis(challenge.expires_at_ms - now);
    let result = tokio::time::timeout(
        owner.config.lookup_timeout.min(remaining),
        owner.resolver.resolve(challenge),
    )
    .await;
    let resolved = match result {
        Ok(Ok(resolved)) => resolved,
        _ => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let now = match now_ms() {
        Some(now) => now,
        None => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    if resolved.observed_at_ms > now || now >= resolved.expires_at_ms {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let verified = match signed.verify(
        &owner.config.platform_key,
        &owner.config.platform_key_id,
        now,
    ) {
        Ok(challenge) => challenge,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    let observation = match SignedUnifiedTargetObservation::sign(
        &owner.config.owner_key_id,
        &owner.config.owner_key,
        &verified,
        resolved.facts,
        resolved.observed_at_ms,
        resolved.expires_at_ms,
    ) {
        Ok(observation) => observation,
        Err(_) => return status(StatusCode::SERVICE_UNAVAILABLE),
    };
    no_store(Json(observation).into_response())
}

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn status(code: StatusCode) -> Response {
    no_store(code.into_response())
}

#[cfg(test)]
mod tests;
