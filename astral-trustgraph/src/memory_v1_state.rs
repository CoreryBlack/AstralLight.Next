//! The single-node router cannot acquire a V6 repository or start a worker.
use crate::service::memory_v1_governance_commit::{
    FailClosedMemoryV1DenyProofPort, FailClosedMemoryV1GovernanceCommitPort, MemoryV1DenyProofPort,
    MemoryV1GovernanceCommitPort,
};
use astral_common::config::AppConfig;
use policy_engine::PolicyEngine;
use std::sync::Arc;

#[derive(Clone)]
pub struct MemoryV1State {
    pub(crate) config: Arc<AppConfig>,
    pub(crate) engine: Arc<PolicyEngine>,
    pub(crate) memory_v1_governance_commit: Arc<dyn MemoryV1GovernanceCommitPort>,
    pub(crate) memory_v1_deny_proof: Arc<dyn MemoryV1DenyProofPort>,
}

pub fn build_memory_v1_offline_app_state_with_commit(
    config: AppConfig,
    engine: Arc<PolicyEngine>,
    memory_v1_governance_commit: Arc<dyn MemoryV1GovernanceCommitPort>,
    memory_v1_deny_proof: Arc<dyn MemoryV1DenyProofPort>,
) -> MemoryV1State {
    MemoryV1State {
        config: Arc::new(config),
        engine,
        memory_v1_governance_commit,
        memory_v1_deny_proof,
    }
}

pub fn build_memory_v1_offline_app_state(
    config: AppConfig,
    engine: Arc<PolicyEngine>,
) -> MemoryV1State {
    build_memory_v1_offline_app_state_with_commit(
        config,
        engine,
        Arc::new(FailClosedMemoryV1GovernanceCommitPort),
        Arc::new(FailClosedMemoryV1DenyProofPort),
    )
}

/// Only the registered root-backed routes are installed. The fallback passes
/// through the same permission gate so an undeclared route returns PENDING.
pub fn build_memory_v1_router(state: MemoryV1State) -> axum::Router {
    use crate::api::{governance_routes, memory_v1_permission};
    use astral_common::error::global_exception_handler;
    use astral_common::middleware::gateway_signature::gateway_signature_middleware;
    use axum::{middleware, Router};
    let routes = registry::routes()
        .merge(governance_routes::governance_routes())
        .fallback(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            memory_v1_permission::permission_check_middleware,
        ));
    Router::new()
        .nest("/main/api/v1", routes)
        .layer(middleware::from_fn_with_state(
            (*state.config).clone(),
            gateway_signature_middleware,
        ))
        .layer(middleware::from_fn(global_exception_handler))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}
pub mod registry;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::{Request, StatusCode},
        middleware,
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn missing_root_refuses_reads_and_writes_before_handler_or_policy() {
        let engine = Arc::new(PolicyEngine::new());
        let state = build_memory_v1_offline_app_state(AppConfig::default(), engine.clone());
        let routes = registry::routes()
            .merge(crate::api::governance_routes::governance_routes())
            .layer(middleware::from_fn_with_state(
                state.clone(),
                crate::api::memory_v1_permission::permission_check_middleware,
            ))
            .with_state(state);
        for route in crate::api::memory_v1_permission::MEMORY_V1_ROUTE_REGISTRATIONS {
            let request = Request::builder()
                .method(route.method)
                .uri(route.path)
                .body(Body::empty())
                .unwrap();
            let response = routes.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["reasonCode"], "AUTHORIZATION_PENDING");
        }
        assert_eq!(engine.get_stats().evaluation_count, 0);
    }
}
