//! AstralLight 公共基础设施
//!
//! 提供配置加载、统一错误处理、Tower 中间件、API 响应契约、权限规则服务等。

pub mod audit;
pub mod config;
pub mod contract;
pub mod cross_city_runtime;
pub mod cross_city_signature;
pub mod error;
#[cfg(any(feature = "e3-observability", feature = "e4-observability", test))]
pub mod experiment_observation;
pub mod metrics_runtime;
pub mod middleware;
pub mod password_hash;
pub mod service;
pub mod session_projection_store;
pub mod session_revocation_registry;
pub mod task_scheduling;
#[cfg(test)]
mod task_scheduling_probe;
pub mod token_contract;
pub mod tracing;
pub mod unified_gateway;
pub mod unified_login_transport;
pub mod unified_runtime;

pub use astral_types::ResourceRegistry;
pub use cross_city_runtime::{
    CrossCityActivationAdmission, CrossCityRuntimeGate, InMemoryCrossCityNodeKeyResolver,
    InMemoryCrossCityReplayGuard, UnavailableCrossCityReplayGuard,
};
pub use cross_city_signature::{
    authenticate_zero_decision_evidence, CrossCityAuthenticatedEvidence,
    CrossCityEvidenceReplayKey, CrossCityNodeIdentity, CrossCitySignatureError,
    CrossCityVerifiedEvidence,
};
