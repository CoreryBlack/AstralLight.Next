//! Reuse the public adapters' signed request bytes for in-process dispatch.
//! The router is chosen during composition, never from a client header or URI.
use axum::{body::Body, extract::Request, middleware::Next, Router};
use tower::ServiceExt;

pub(super) fn on_clock(
    routes: Router,
    clock: astral_common::unified_runtime::AdmissionClock,
) -> Router {
    routes.layer(axum::middleware::from_fn(
        move |request: Request, next: Next| {
            astral_common::unified_runtime::with_admission_clock(clock.clone(), async move {
                // Reject before any route (including login and SDK dispatch)
                // using the already-bound request interval, never a second sample.
                if !matches!(
                    astral_common::unified_runtime::admission_time(),
                    Some(Some(_))
                ) {
                    return astral_common::unified_runtime::retired_request().await;
                }
                next.run(request).await
            })
        },
    ))
}

#[derive(Clone, Copy)]
pub(crate) struct RequestTime {
    pub issued: i64,
    lower: u64,
    upper: u64,
}
#[cfg(any(test, feature = "test-support"))]
pub(super) fn fixture_time() -> Option<astral_common::unified_runtime::TimeWindow> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let us = i64::try_from(now.as_micros()).ok()?;
    let sampled = std::time::Instant::now();
    Some(astral_common::unified_runtime::TimeWindow {
        lower_us: us,
        upper_us: us,
        sampled,
        until: sampled + std::time::Duration::from_secs(30),
    })
}
impl RequestTime {
    /// For a symmetric signature validity window it suffices to validate
    /// the more distant endpoint once, including the canonical body checks.
    pub(crate) fn farthest(self, timestamp: u64) -> u64 {
        if timestamp.abs_diff(self.lower) > timestamp.abs_diff(self.upper) {
            self.lower
        } else {
            self.upper
        }
    }
}

pub(crate) fn request_time() -> Option<RequestTime> {
    let (lower, upper) = match astral_common::unified_runtime::admission_time() {
        Some(window) => window?,
        None => {
            #[cfg(any(test, feature = "test-support"))]
            {
                let ms = u64::try_from(fixture_time()?.lower_us / 1000).ok()?;
                (ms, ms)
            }
            #[cfg(not(any(test, feature = "test-support")))]
            return None;
        }
    };
    if lower == 0 || upper < lower {
        return None;
    }
    Some(RequestTime {
        issued: lower.try_into().ok()?,
        lower,
        upper,
    })
}

use axum::{
    body::{BodyDataStream, Bytes},
    http::{header, HeaderMap, Method, StatusCode, Uri},
};
use futures_util::StreamExt;

/// The composition root supplies the actual authority. There is no URI,
/// discovery, implicit target or retry after an authority has been called.
pub struct GatewayTarget(Destination);

enum Destination {
    Hosted(Router),
    #[cfg(any(test, feature = "test-support"))]
    WireFixture(wire_fixture::Loopback),
}

impl From<Router> for GatewayTarget {
    fn from(router: Router) -> Self {
        Self(Destination::Hosted(router))
    }
}

pub(crate) struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    stream: BodyDataStream,
}
impl Reply {
    pub fn status(&self) -> StatusCode {
        self.status
    }
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
    pub fn content_length(&self) -> Option<u64> {
        self.headers
            .get(header::CONTENT_LENGTH)?
            .to_str()
            .ok()?
            .parse()
            .ok()
    }
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, ()> {
        self.stream.next().await.transpose().map_err(|_| ())
    }
}

use astral_common::unified_gateway::{
    HostedGatewayContext, UnifiedGatewayContext, UnifiedGatewayError,
};
pub(crate) struct Dispatch(HeaderMap, Option<HostedGatewayContext>);
impl From<HeaderMap> for Dispatch {
    fn from(headers: HeaderMap) -> Self {
        Self(headers, None)
    }
}
impl GatewayTarget {
    pub(crate) fn signed(
        &self,
        secret: &[u8],
        context: UnifiedGatewayContext,
    ) -> Result<Dispatch, UnifiedGatewayError> {
        #[cfg(any(test, feature = "test-support"))]
        if matches!(self.0, Destination::WireFixture(_)) {
            return astral_common::unified_gateway::encode_unified_gateway_headers(
                secret, &context,
            )
            .map(Dispatch::from);
        }
        let (headers, envelope) = HostedGatewayContext::sign(secret, context)?;
        Ok(Dispatch(headers, Some(envelope)))
    }

    pub(crate) async fn send(
        &self,
        method: Method,
        uri: Uri,
        dispatch: impl Into<Dispatch>,
        body: Bytes,
    ) -> Result<Reply, ()> {
        let Dispatch(mut headers, envelope) = dispatch.into();
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        headers.insert(
            header::ACCEPT_ENCODING,
            header::HeaderValue::from_static("identity"),
        );
        let response = match &self.0 {
            Destination::Hosted(target) => {
                let mut request = Request::new(Body::from(body));
                *request.method_mut() = method;
                *request.uri_mut() = uri;
                *request.headers_mut() = headers;
                let call = target.clone().oneshot(request);
                match envelope {
                    Some(signed) => signed.dispatch(call).await,
                    None => call.await,
                }
                .unwrap_or_else(|never| match never {})
            }
            #[cfg(any(test, feature = "test-support"))]
            Destination::WireFixture(target) => target.exchange(method, uri, headers, body).await?,
        };
        let (parts, body) = response.into_parts();
        Ok(Reply {
            status: parts.status,
            headers: parts.headers,
            stream: body.into_data_stream(),
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
mod wire_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::StatusCode, routing::post};
    #[tokio::test]
    async fn no_dispatch_or_resampling_without_a_qualified_request_interval() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let probe = calls.clone();
        let clock: astral_common::unified_runtime::AdmissionClock = Arc::new(move || {
            probe.fetch_add(1, Ordering::Relaxed);
            None
        });
        let route = Router::new().route("/probe", post(|| async { StatusCode::OK }));
        let response = on_clock(route, clock)
            .oneshot(Request::post("/probe").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn concurrent_targets_keep_their_signed_path_body_and_status() {
        async fn check(owner: &'static str) {
            let service = Router::new().route(
                "/inside",
                post(move |request: Request| async move {
                    assert_eq!(request.uri(), "/inside?k=%2F");
                    assert_eq!(request.headers()["x-test-owner"], owner);
                    let bytes = axum::body::to_bytes(request.into_body(), 16).await.unwrap();
                    assert_eq!(bytes.as_ref(), owner.as_bytes());
                    (StatusCode::ACCEPTED, owner)
                }),
            );
            let authority = std::sync::Arc::new(GatewayTarget::from(service));
            let public = Router::new().route(
                "/outside",
                post(move || {
                    let authority = authority.clone();
                    async move {
                        let mut headers = HeaderMap::new();
                        headers.insert("x-test-owner", owner.parse().unwrap());
                        let mut response = authority
                            .send(
                                Method::POST,
                                "/inside?k=%2F".parse().unwrap(),
                                headers,
                                Bytes::from_static(owner.as_bytes()),
                            )
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::ACCEPTED);
                        assert_eq!(response.chunk().await.unwrap().unwrap(), owner);
                    }
                }),
            );
            let response = on_clock(public, std::sync::Arc::new(crate::hosted::fixture_time))
                .oneshot(Request::post("/outside").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        tokio::join!(check("identity"), check("trustgraph"));
    }
}
