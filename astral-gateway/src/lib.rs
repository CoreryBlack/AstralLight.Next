#![allow(dead_code)]
#![cfg_attr(
    not(feature = "test-support"),
    doc = r#"
The isolated SDK router helpers are unavailable in a normal Gateway build.

```compile_fail
use astral_gateway::unified_sdk_router_for_test;
```

```compile_fail
use astral_gateway::unified_sdk_business_routers_for_test;
```

The isolated credential-revocation fixture helper is unavailable in a normal build.

```compile_fail
use astral_gateway::unified_login::UnifiedLoginGateway;
let _ = UnifiedLoginGateway::credential_revocation_router_for_test;
```
"#
)]

pub mod runtime;
pub mod unified_governance;
pub mod unified_login;
pub(crate) mod unified_sdk;
pub mod unified_self_read;

#[cfg(test)]
mod unified_forward_tests;

pub use runtime::{middleware, observability, proxy, rate_limit};
pub use runtime::{
    run, run_unified_with_extensions_and_shutdown, run_unified_with_sdk_and_shutdown,
    run_with_listen_addr, run_with_listen_addr_and_shutdown, UnifiedGatewayExtensions,
};

/// Explicitly injected SDK business transport. The default runtime does not
/// mount this router. The host must review TLS, rate limits, registration,
/// trusted owner and writer topology before exposing it.
pub struct CandidateUnifiedSdkBusinessGateway {
    gateway: std::sync::Arc<unified_sdk::UnifiedSdkGateway>,
}

impl CandidateUnifiedSdkBusinessGateway {
    pub fn new(
        profile: &astral_common::config::JwtTokenProfile,
        secret: Vec<u8>,
        upstream: &str,
        allow_insecure_loopback: bool,
    ) -> Result<Self, &'static str> {
        let url =
            reqwest::Url::parse(upstream).map_err(|_| "invalid candidate SDK Gateway upstream")?;
        if url.scheme() == "http" && !allow_insecure_loopback {
            return Err("cleartext SDK Gateway upstream requires explicit loopback opt-in");
        }
        let gateway = unified_sdk::UnifiedSdkGateway::new(profile, secret, upstream)
            .map_err(|_| "invalid candidate SDK Gateway configuration")?;
        Ok(Self {
            gateway: std::sync::Arc::new(gateway),
        })
    }

    /// Caller-controlled assembly; no listeners or background work are started.
    pub fn router(&self) -> axum::Router {
        self.gateway
            .clone()
            .execution_router()
            .merge(self.gateway.clone().read_execution_router())
            .merge(self.gateway.clone().recovery_router())
    }
}

/// Isolated-test assembly only. This does not register a production route.
#[cfg(feature = "test-support")]
pub fn unified_sdk_router_for_test(
    profile: &astral_common::config::JwtTokenProfile,
    secret: Vec<u8>,
    upstream: &str,
) -> Result<axum::Router, &'static str> {
    let gateway = unified_sdk::UnifiedSdkGateway::new(profile, secret, upstream)
        .map_err(|_| "invalid candidate SDK Gateway configuration")?;
    Ok(std::sync::Arc::new(gateway).router())
}

/// Explicit isolated-test assembly for SDK execution and recovery. It does
/// not enable either route in the runtime or prove the business owner.
#[cfg(feature = "test-support")]
pub fn unified_sdk_business_routers_for_test(
    profile: &astral_common::config::JwtTokenProfile,
    secret: Vec<u8>,
    upstream: &str,
) -> Result<axum::Router, &'static str> {
    Ok(CandidateUnifiedSdkBusinessGateway::new(profile, secret, upstream, true)?.router())
}
