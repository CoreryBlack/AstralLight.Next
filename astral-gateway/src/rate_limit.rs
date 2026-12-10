//! 基于 IP 的速率限制中间件（Gateway 专属运行时）
//!
//! 配置从 `AppConfig.rate_limit` 注入（对齐 Java `RateLimitConfig`）；
//! 客户端 IP 只信任来自配置代理的 `X-Forwarded-For` / `X-Real-IP`，否则回退
//! TCP 对端地址（`ConnectInfo`）。bucket 带最后访问时间，周期清理防内存无限增长。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use astral_common::config::{AppConfig, RateLimitCfg};

/// 全局速率限制器实例（跨请求共享；配置来自首个请求，启动期确定）
static RATE_LIMITER: std::sync::OnceLock<RateLimiter> = std::sync::OnceLock::new();

/// bucket 空闲清理阈值：超过该时长未访问的 key 移除（防长运行内存增长）
const BUCKET_TTL: Duration = Duration::from_secs(60);
const BUCKET_GC_INTERVAL: Duration = Duration::from_secs(1);
const BUCKET_GC_WATERMARK: usize = 1_024;
const MAX_BUCKETS: usize = 16_384;
const MAX_FORWARDED_BYTES: usize = 1_024;
const MAX_FORWARDED_HOPS: usize = 16;

/// 基于 IP 的滑动窗口计数器
struct WindowCounter {
    count: u64,
    window_start: Instant,
    last_seen: Instant,
}

/// 速率限制器
pub struct RateLimiter {
    config: RateLimitCfg,
    state: Mutex<LimiterState>,
}

struct LimiterState {
    buckets: HashMap<String, WindowCounter>,
    last_gc: Instant,
}

/// One runtime owns its limiter and the proxy configuration frozen at startup.
pub(super) struct RateLimitState {
    limiter: RateLimiter,
    trusted_proxy_ips: Vec<String>,
}

impl RateLimitState {
    pub(super) fn new(config: &AppConfig) -> Self {
        Self {
            limiter: RateLimiter::new(config.rate_limit.clone()),
            trusted_proxy_ips: config.gateway.trusted_proxy_ips.clone(),
        }
    }
}

impl RateLimiter {
    pub fn new(config: RateLimitCfg) -> Self {
        Self {
            config,
            state: Mutex::new(LimiterState {
                buckets: HashMap::new(),
                last_gc: Instant::now(),
            }),
        }
    }

    fn check(&self, key: &str) -> bool {
        if !self.config.enabled {
            return true;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let now = Instant::now();
        let window = Duration::from_secs(1);

        // Bound both retained memory and the cost of scanning it. An unknown
        // source cannot evict an active source to reset that source's budget.
        if state.buckets.len() >= BUCKET_GC_WATERMARK
            && now.duration_since(state.last_gc) >= BUCKET_GC_INTERVAL
        {
            state
                .buckets
                .retain(|_, counter| now.duration_since(counter.last_seen) < BUCKET_TTL);
            state.last_gc = now;
        }
        if !state.buckets.contains_key(key) && state.buckets.len() >= MAX_BUCKETS {
            metrics::counter!("astral_gateway_rate_limit_capacity_rejected_total").increment(1);
            return false;
        }
        let counter = state
            .buckets
            .entry(key.to_string())
            .or_insert(WindowCounter {
                count: 0,
                window_start: now,
                last_seen: now,
            });
        counter.last_seen = now;
        if now.duration_since(counter.window_start) > window {
            counter.count = 0;
            counter.window_start = now;
        }
        // 突发余量：burst_size 允许单个 1s 窗口内短时超过稳态速率
        // （cap = requests_per_second + burst_size），窗口重置后回到稳态
        // 预算；此前该配置项被静默忽略。
        let cap = self.config.requests_per_second as u64 + self.config.burst_size as u64;
        if counter.count >= cap {
            false
        } else {
            counter.count += 1;
            true
        }
    }
}

/// Resolve a trusted proxy setting as an exact address or simple CIDR prefix.
fn trusted_ip(ip: IpAddr, configured: &[String]) -> bool {
    configured.iter().any(|value| {
        let value = value.trim();
        value.parse::<IpAddr>().ok() == Some(ip)
            || value
                .strip_suffix("/32")
                .or_else(|| value.strip_suffix("/128"))
                .and_then(|network| network.parse::<IpAddr>().ok())
                .is_some_and(|network| network == ip)
            || value.strip_suffix(".").is_some_and(|prefix| match ip {
                IpAddr::V4(ip) => {
                    let parts: Option<Vec<u8>> = prefix
                        .split('.')
                        .map(|part| part.parse::<u8>().ok())
                        .collect();
                    parts.is_some_and(|parts| {
                        (1..=3).contains(&parts.len()) && ip.octets().starts_with(&parts)
                    })
                }
                IpAddr::V6(_) => false,
            })
    })
}

/// 解析客户端 IP。Forwarded headers are ignored unless the TCP peer is trusted.
fn client_ip(
    headers: &axum::http::HeaderMap,
    connect_info: Option<&SocketAddr>,
    trusted_proxy_ips: &[String],
) -> String {
    let Some(peer) = connect_info else {
        return "unknown".to_owned();
    };
    if !trusted_ip(peer.ip(), trusted_proxy_ips) {
        return peer.ip().to_string();
    }
    let mut forwarded = headers.get_all("X-Forwarded-For").iter();
    if let Some(value) = forwarded.next() {
        if forwarded.next().is_some() {
            return peer.ip().to_string();
        }
        let Some(value) = value
            .to_str()
            .ok()
            .filter(|value| value.len() <= MAX_FORWARDED_BYTES)
        else {
            return peer.ip().to_string();
        };
        let hops: Option<Vec<IpAddr>> = value
            .split(',')
            .map(|item| item.trim().parse::<IpAddr>().ok())
            .collect();
        let Some(hops) = hops.filter(|hops| !hops.is_empty() && hops.len() <= MAX_FORWARDED_HOPS)
        else {
            return peer.ip().to_string();
        };
        return hops
            .iter()
            .rev()
            .copied()
            .find(|ip| !trusted_ip(*ip, trusted_proxy_ips))
            .unwrap_or(hops[0])
            .to_string();
    }
    let mut real = headers.get_all("X-Real-IP").iter();
    if let Some(value) = real.next() {
        if real.next().is_none() {
            if let Some(ip) = value
                .to_str()
                .ok()
                .and_then(|value| value.trim().parse::<IpAddr>().ok())
            {
                return ip.to_string();
            }
        }
    }
    peer.ip().to_string()
}

fn rate_limit_error(req: &Request) -> Response {
    let trace_id = req
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("rate-limit-error");
    let body = serde_json::json!({
        "code": 429,
        "message": "Rate limit exceeded",
        "traceId": trace_id,
        "requestPath": req.uri().path(),
        "requestMethod": req.method().as_str(),
        "errorType": "TOO_MANY_REQUESTS",
        "decision": "RATE_LIMIT_EXCEEDED",
        "reasonCode": "RATE_LIMIT_EXCEEDED",
    });
    let mut response = (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
    response
        .headers_mut()
        .insert("Retry-After", axum::http::HeaderValue::from_static("1"));
    if let Ok(value) = trace_id.parse() {
        response.headers_mut().insert("X-Trace-Id", value);
    }
    response
}

/// Compatibility middleware for callers that still supply `AppConfig`.
/// The Gateway runtime itself uses an independently owned startup state.
pub async fn rate_limit_middleware(
    State(config): State<AppConfig>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let limiter = RATE_LIMITER.get_or_init(|| RateLimiter::new(config.rate_limit.clone()));
    admit(limiter, &config.gateway.trusted_proxy_ips, addr, req, next).await
}

pub(super) async fn owned_rate_limit_middleware(
    State(state): State<Arc<RateLimitState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    admit(&state.limiter, &state.trusted_proxy_ips, addr, req, next).await
}

async fn admit(
    limiter: &RateLimiter,
    trusted_proxy_ips: &[String],
    addr: SocketAddr,
    req: Request,
    next: Next,
) -> Response {
    let ip = client_ip(req.headers(), Some(&addr), trusted_proxy_ips);
    if !limiter.check(&ip) {
        tracing::warn!(ip = %ip, "rate limit exceeded");
        metrics::counter!("astral_gateway_rate_limit_rejected_total").increment(1);
        return rate_limit_error(&req);
    }

    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, middleware, routing::get, Router};
    use tower::ServiceExt;

    fn test_config() -> RateLimitCfg {
        RateLimitCfg {
            enabled: true,
            requests_per_second: 2,
            burst_size: 4,
        }
    }

    #[test]
    fn strict_cap_applies_when_burst_is_zero() {
        let config = RateLimitCfg {
            enabled: true,
            requests_per_second: 2,
            burst_size: 0,
        };
        let limiter = RateLimiter::new(config);
        assert!(limiter.check("a"));
        assert!(limiter.check("a"));
        assert!(!limiter.check("a")); // 第 3 个超限
    }

    #[test]
    fn burst_size_adds_in_window_headroom() {
        // rps=2 + burst=4：单窗口内允许 6 次，第 7 次拒绝。
        let limiter = RateLimiter::new(test_config());
        for _ in 0..6 {
            assert!(limiter.check("a"));
        }
        assert!(!limiter.check("a"));
        // 突发余量按 key 隔离，不影响其他客户端。
        assert!(limiter.check("b"));
    }

    #[test]
    fn test_rate_limiter_disabled() {
        let config = RateLimitCfg {
            enabled: false,
            requests_per_second: 0,
            burst_size: 0,
        };
        let limiter = RateLimiter::new(config);
        for _ in 0..1000 {
            assert!(limiter.check("test"));
        }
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

    #[test]
    fn capacity_is_bounded_and_active_sources_are_not_evicted() {
        let limiter = RateLimiter::new(RateLimitCfg {
            enabled: true,
            requests_per_second: 1,
            burst_size: 0,
        });
        for index in 0..MAX_BUCKETS {
            assert!(limiter.check(&format!("client-{index}")));
        }
        assert!(!limiter.check("new-client"));
        assert!(!limiter.check("client-0"));
        assert_eq!(limiter.state.lock().unwrap().buckets.len(), MAX_BUCKETS);

        let mut state = limiter.state.lock().unwrap();
        state.buckets.get_mut("client-0").unwrap().last_seen =
            Instant::now() - BUCKET_TTL - Duration::from_secs(1);
        state.last_gc = Instant::now() - BUCKET_GC_INTERVAL - Duration::from_secs(1);
        drop(state);
        assert!(limiter.check("new-client"));
        assert_eq!(limiter.state.lock().unwrap().buckets.len(), MAX_BUCKETS);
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
        let response = rate_limit_error(&request);
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["Retry-After"], "1");
    }
}
