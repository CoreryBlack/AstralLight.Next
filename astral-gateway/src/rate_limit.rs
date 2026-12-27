//! Gateway owns one limiter per router. Both transports use the same IP policy.
use astral_common::{
    config::AppConfig,
    middleware::ip_rate_limit::{
        rate_limit_response, resolve_client_ip, IpRateLimiter, TrustedProxySet, BUCKET_TTL,
        GC_THRESHOLD, SWEEP_INTERVAL, WINDOW,
    },
};
use axum::{
    extract::{ConnectInfo, Request, State},
    middleware::Next,
    response::Response,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub(super) struct RateLimitState {
    limiter: IpRateLimiter,
    trusted: TrustedProxySet,
}

impl RateLimitState {
    pub(super) fn new(config: &AppConfig) -> Self {
        let trusted = TrustedProxySet::compile(&config.gateway.trusted_proxy_ips);
        if !trusted.invalid_entries().is_empty() {
            tracing::warn!(
                count = trusted.invalid_entries().len(),
                "invalid trusted proxies ignored"
            );
        }
        Self {
            limiter: IpRateLimiter::with_bounds(
                config.rate_limit.clone(),
                16_384,
                GC_THRESHOLD,
                BUCKET_TTL,
                WINDOW,
                SWEEP_INTERVAL,
            ),
            trusted,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ResolvedClientIp(pub IpAddr);

pub(super) async fn owned_rate_limit_middleware(
    State(state): State<Arc<RateLimitState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let client = resolve_client_ip(req.headers(), Some(addr.ip()), &state.trusted);
    if !state.limiter.check(client) {
        metrics::counter!("astral_gateway_rate_limit_rejected_total").increment(1);
        return rate_limit_response(&req, "rate-limit-error");
    }
    if let Some(ip) = client {
        req.extensions_mut().insert(ResolvedClientIp(ip));
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_common::{config::RateLimitCfg, middleware::ip_rate_limit::MAX_FORWARDED_HOPS};
    use axum::{body::Body, http::StatusCode, middleware, routing::get, Router};
    use tower::ServiceExt;
    fn client_ip(
        headers: &axum::http::HeaderMap,
        peer: Option<&SocketAddr>,
        trusted: &[String],
    ) -> String {
        resolve_client_ip(
            headers,
            peer.map(SocketAddr::ip),
            &TrustedProxySet::compile(trusted),
        )
        .unwrap()
        .to_string()
    }
    #[test]
    fn forwarded_chain_stops_at_the_nearest_untrusted_hop() {
        let mut headers = axum::http::HeaderMap::new();
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let actual = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let forged = IpAddr::V4(std::net::Ipv4Addr::from(
            u32::from(std::net::Ipv4Addr::LOCALHOST) + 1,
        ));
        headers.insert(
            "X-Forwarded-For",
            format!("{forged}, {actual}").parse().unwrap(),
        );
        let addr = SocketAddr::new(peer, 1234);
        assert_eq!(
            client_ip(&headers, Some(&addr), &[peer.to_string()]),
            actual.to_string()
        );
        assert_eq!(
            client_ip(
                &headers,
                Some(&addr),
                &[peer.to_string(), actual.to_string()]
            ),
            forged.to_string()
        );
    }

    #[test]
    fn untrusted_forwarded_headers_fall_back_to_peer() {
        let mut headers = axum::http::HeaderMap::new();
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let claimed = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        headers.insert("X-Forwarded-For", claimed.to_string().parse().unwrap());
        headers.insert("X-Real-IP", claimed.to_string().parse().unwrap());
        let addr = SocketAddr::new(peer, 1234);
        assert_eq!(client_ip(&headers, Some(&addr), &[]), peer.to_string());
    }

    #[test]
    fn trusted_proxy_accepts_x_real_ip_fallback() {
        let mut headers = axum::http::HeaderMap::new();
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let actual = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        headers.insert("X-Real-IP", actual.to_string().parse().unwrap());
        let addr = SocketAddr::new(peer, 1234);
        assert_eq!(
            client_ip(&headers, Some(&addr), &[peer.to_string()]),
            actual.to_string()
        );
    }

    #[test]
    fn test_xff_absent_falls_back_to_peer() {
        let headers = axum::http::HeaderMap::new();
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let addr = SocketAddr::new(peer, 1234);
        assert_eq!(client_ip(&headers, Some(&addr), &[]), peer.to_string());
    }

    #[test]
    fn malformed_or_ambiguous_forwarded_headers_use_the_peer() {
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let actual = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let addr = SocketAddr::new(peer, 1234);
        let trusted = [peer.to_string()];
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("X-Forwarded-For", "not-an-ip".parse().unwrap());
        headers.insert("X-Real-IP", actual.to_string().parse().unwrap());
        assert_eq!(client_ip(&headers, Some(&addr), &trusted), peer.to_string());
        headers.insert("X-Forwarded-For", actual.to_string().parse().unwrap());
        headers.append("X-Forwarded-For", actual.to_string().parse().unwrap());
        assert_eq!(client_ip(&headers, Some(&addr), &trusted), peer.to_string());
        headers.remove("X-Forwarded-For");
        headers.append("X-Real-IP", actual.to_string().parse().unwrap());
        assert_eq!(client_ip(&headers, Some(&addr), &trusted), peer.to_string());
        headers.remove("X-Real-IP");
        let too_many = vec![actual.to_string(); MAX_FORWARDED_HOPS + 1].join(", ");
        headers.insert("X-Forwarded-For", too_many.parse().unwrap());
        assert_eq!(client_ip(&headers, Some(&addr), &trusted), peer.to_string());
    }

    #[tokio::test]
    async fn runtime_limiter_keeps_proxy_identity_and_state_per_router() {
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let actual = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let forged_one = IpAddr::V4(std::net::Ipv4Addr::from(
            u32::from(std::net::Ipv4Addr::LOCALHOST) + 1,
        ));
        let forged_two = IpAddr::V4(std::net::Ipv4Addr::from(
            u32::from(std::net::Ipv4Addr::LOCALHOST) + 2,
        ));
        let mut config = AppConfig::default();
        config.gateway.trusted_proxy_ips = vec![peer.to_string()];
        config.rate_limit = RateLimitCfg {
            enabled: true,
            requests_per_second: 1,
            burst_size: 0,
        };
        let app = || {
            Router::new()
                .route("/", get(|| async { StatusCode::OK }))
                .layer(middleware::from_fn_with_state(
                    Arc::new(RateLimitState::new(&config)),
                    owned_rate_limit_middleware,
                ))
        };
        let request = |forged: IpAddr| {
            let mut request = Request::builder()
                .uri("/")
                .header("X-Forwarded-For", format!("{forged}, {actual}"))
                .body(Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(peer, 1234)));
            request
        };
        let first = app();
        assert_eq!(
            first
                .clone()
                .oneshot(request(forged_one))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            first.oneshot(request(forged_two)).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            app().oneshot(request(forged_one)).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[test]
    fn rate_limit_response_has_retry_after() {
        let request = Request::builder()
            .uri("/api/v1/auth/login")
            .body(Body::empty())
            .unwrap();
        let response = rate_limit_response(&request, "rate-limit-error");
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["Retry-After"], "1");
    }
}
