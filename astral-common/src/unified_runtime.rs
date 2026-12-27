//! Shared startup selection for the distributed unified authorization runtime.
//!
//! This selects service wiring only. It does not prove route coverage,
//! topology, node membership, publication completion or production readiness.

pub mod endpoint;
pub use policy_engine::trusted_time::TimeWindow;
/// Conservative UTC interval supplied by the single generation
/// owner. Its absence is a loss of admission, never a wall-clock fallback.
pub type AdmissionClock = std::sync::Arc<dyn Fn() -> Option<TimeWindow> + Send + Sync>;
pub async fn with_admission_clock<F: std::future::Future>(
    clock: AdmissionClock,
    f: F,
) -> F::Output {
    policy_engine::trusted_time::with_request_time(clock(), f).await
}
/// None means an unhosted fixture. Some(None) is a failed live sample.
pub fn admission_time() -> Option<Option<(u64, u64)>> {
    policy_engine::trusted_time::request_time().map(|current| {
        current.and_then(|w| {
            Some((
                u64::try_from(w.lower_us / 1000).ok()?,
                u64::try_from(w.upper_us.checked_add(999)? / 1000).ok()?,
            ))
        })
    })
}
use std::{ffi::OsStr, time::Duration};

const ENV: &str = "ASTRAL_UNIFIED_DISTRIBUTED_RUNTIME_ENABLED";
const AUTHORITY_TIMEOUT_ENV: &str = "ASTRAL_UNIFIED_AUTHORITY_TIMEOUT_MS";
const DEFAULT_AUTHORITY_TIMEOUT_MS: u64 = 15_000;
const MIN_AUTHORITY_TIMEOUT_MS: u64 = 1_000;
const MAX_AUTHORITY_TIMEOUT_MS: u64 = 25_000;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid unified distributed runtime selection")]
pub struct UnifiedRuntimeSelectionError;

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid unified authority timeout")]
pub struct UnifiedAuthorityTimeoutError;

fn parse(value: Option<&OsStr>) -> Result<(), UnifiedRuntimeSelectionError> {
    match value {
        None => Ok(()),
        Some(value) if value == OsStr::new("true") => Ok(()),

        Some(_) => Err(UnifiedRuntimeSelectionError),
    }
}

/// Read once during process startup; request paths must not consult the env.
pub fn require_unified_runtime() -> Result<(), UnifiedRuntimeSelectionError> {
    parse(std::env::var_os(ENV).as_deref())
}

fn parse_authority_timeout(
    value: Option<&OsStr>,
) -> Result<Duration, UnifiedAuthorityTimeoutError> {
    let Some(value) = value else {
        return Ok(Duration::from_millis(DEFAULT_AUTHORITY_TIMEOUT_MS));
    };
    let value = value.to_str().ok_or(UnifiedAuthorityTimeoutError)?;
    if value.is_empty()
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(UnifiedAuthorityTimeoutError);
    }
    let millis: u64 = value.parse().map_err(|_| UnifiedAuthorityTimeoutError)?;
    if !(MIN_AUTHORITY_TIMEOUT_MS..=MAX_AUTHORITY_TIMEOUT_MS).contains(&millis) {
        return Err(UnifiedAuthorityTimeoutError);
    }
    Ok(Duration::from_millis(millis))
}

/// Read once at startup. This bounds each configured operation; it does not
/// relax evidence checks or make an uncertain commit safe to retry.
pub fn unified_authority_timeout() -> Result<Duration, UnifiedAuthorityTimeoutError> {
    parse_authority_timeout(std::env::var_os(AUTHORITY_TIMEOUT_ENV).as_deref())
}

/// A unified-only node cannot delegate an unknown route to the old router.
pub async fn retired_request() -> axum::response::Response {
    use axum::{
        http::{header, StatusCode},
        response::IntoResponse,
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(serde_json::json!({"code": "AUTHORIZATION_PENDING"})),
    )
        .into_response()
}

/// No application output is available when witness verification fails.
pub async fn unavailable() -> axum::http::StatusCode {
    axum::http::StatusCode::SERVICE_UNAVAILABLE
}

/// The owner chooses its pinned witness once. Neither failure may release
/// application output. A post-check failure says nothing about commit status.
pub async fn checked_response<F, E>(
    check: impl Fn() -> F,
    handler: impl std::future::Future<Output = axum::response::Response>,
) -> axum::response::Response
where
    F: std::future::Future<Output = Result<(), E>>,
    E: std::fmt::Debug,
{
    use axum::response::IntoResponse;
    if let Err(error) = check().await {
        tracing::error!(?error, "rollback witness rejected request");
        return unavailable().await.into_response();
    }
    let response = handler.await;
    if let Err(error) = check().await {
        tracing::error!(?error, "rollback witness rejected response");
        return unavailable().await.into_response();
    }
    response
}

mod response_budget;
pub(crate) use response_budget::protect_output;
pub use response_budget::terminal::{bind_terminal, TerminalConnection, TerminalListener};
pub use response_budget::{request_replica, ReconciliationId};

/// Bounded per-router admission. No queued work, process-global state or
/// transportable read capability. The handler owns its analysis phase; the
/// response owner separately retains its deadline and emission fence.
pub fn scoped_requests(routes: axum::Router) -> axum::Router {
    scoped_requests_with_limit(routes, 4096)
}

fn scoped_requests_with_limit(routes: axum::Router, limit: usize) -> axum::Router {
    use axum::{
        extract::{Request, State},
        http::StatusCode,
        middleware::Next,
        response::Response,
    };
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    async fn dispatch(
        State(budget): State<Arc<Semaphore>>,
        request: Request,
        next: Next,
    ) -> Result<Response, StatusCode> {
        let permit = budget
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let deadline = tokio::time::Instant::now() + policy_engine::UNIFIED_REQUEST_LIMIT;
        response_budget::dispatch(request, next, permit, deadline).await
    }

    routes.layer(axum::middleware::from_fn_with_state(
        Arc::new(Semaphore::new(limit)),
        dispatch,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn witness_failure_blocks_dispatch_or_discards_output_without_replaying() {
        use axum::{body::to_bytes, response::IntoResponse};
        use std::cell::Cell;
        for fail_at in [1, 2, 3] {
            let calls = Cell::new(0);
            let effects = Cell::new(0);
            let response = checked_response(
                || {
                    calls.set(calls.get() + 1);
                    std::future::ready(if calls.get() == fail_at {
                        Err("offline")
                    } else {
                        Ok(())
                    })
                },
                async {
                    effects.set(effects.get() + 1);
                    "protected".into_response()
                },
            )
            .await;
            assert_eq!(calls.get(), fail_at.min(2));
            assert_eq!(effects.get(), i32::from(fail_at != 1));
            assert_eq!(
                response.status().as_u16(),
                if fail_at == 3 { 200 } else { 503 }
            );
            let bytes = to_bytes(response.into_body(), 128).await.unwrap();
            assert_eq!(bytes, if fail_at == 3 { "protected" } else { "" });
        }
    }

    #[tokio::test]
    async fn request_scope_capacity_returns_on_cancellation_and_completion() {
        use axum::{
            body::Body,
            http::{Request, StatusCode},
            routing::get,
            Router,
        };
        use tower::ServiceExt;

        let routes = Router::new()
            .route(
                "/hold",
                get(|| async { std::future::pending::<StatusCode>().await }),
            )
            .route("/done", get(|| async { StatusCode::OK }));
        let app = scoped_requests_with_limit(routes, 1);
        let call = |path: &'static str| {
            app.clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        };
        let mut pending = Box::pin(call("/hold"));
        assert!(futures_util::poll!(&mut pending).is_pending());
        assert_eq!(
            call("/done").await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(pending);
        for _ in 0..2 {
            assert_eq!(call("/done").await.unwrap().status(), StatusCode::OK);
        }
    }

    #[test]
    fn distributed_is_mandatory_and_cannot_be_downgraded() {
        assert_eq!(parse(None), Ok(()));
        assert!(parse(Some(OsStr::new("false"))).is_err());
        assert_eq!(parse(Some(OsStr::new("true"))), Ok(()));
        for invalid in ["", "TRUE", " true", "1"] {
            assert!(parse(Some(OsStr::new(invalid))).is_err());
        }
    }

    #[test]
    fn authority_timeout_is_bounded_and_strict() {
        assert_eq!(
            parse_authority_timeout(None).unwrap(),
            Duration::from_secs(15)
        );
        for millis in ["1000", "15000", "25000"] {
            assert_eq!(
                parse_authority_timeout(Some(OsStr::new(millis))).unwrap(),
                Duration::from_millis(millis.parse().unwrap())
            );
        }
        for invalid in [
            "", "0", "999", "25001", "015000", " 15000", "1.5", "-1", "true",
        ] {
            assert!(parse_authority_timeout(Some(OsStr::new(invalid))).is_err());
        }
    }
}
