#![allow(dead_code)]
#![cfg_attr(
    not(feature = "test-support"),
    doc = r#"
The isolated SDK router helpers are unavailable in a normal Gateway build.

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

mod hosted;
pub use hosted::GatewayTarget;
pub mod runtime;
pub mod unified_governance;
pub mod unified_login;
pub(crate) mod unified_sdk;
pub mod unified_self_read;

#[cfg(test)]
mod unified_forward_tests;

pub use runtime::{middleware, observability, proxy, rate_limit};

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
        authority: impl Into<GatewayTarget>,
    ) -> Result<Self, &'static str> {
        let gateway = unified_sdk::UnifiedSdkGateway::new(profile, secret, authority)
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

/// Explicit isolated-test assembly for SDK execution and recovery. It does
/// not enable either route in the runtime or prove the business owner.
#[cfg(feature = "test-support")]
pub fn unified_sdk_business_routers_for_test(
    profile: &astral_common::config::JwtTokenProfile,
    secret: Vec<u8>,
    upstream: &str,
) -> Result<axum::Router, &'static str> {
    Ok(CandidateUnifiedSdkBusinessGateway::new(
        profile,
        secret,
        GatewayTarget::loopback_fixture(upstream)?,
    )?
    .router())
}
