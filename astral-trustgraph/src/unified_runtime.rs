//! TrustGraph service wiring for the external-writer unified authorization path.
//!
//! Unmigrated routes remain unavailable. Starting this runtime does not prove
//! cluster membership, complete route coverage or production readiness.

use std::{future::IntoFuture, sync::Arc, time::Duration};

use astral_common::config::{AppConfig, JwtValidationRole, MessageTransport};
use axum::{http::StatusCode, Router};

use super::{unified_routes, wait_unified_publication_death};
use crate::service::unified_bootstrap_authority::{
    startup, CandidateUnifiedSdkBusinessRegistry, UnifiedPublicationWorker,
    UnifiedSdkBusinessRegistration, UnifiedSdkBusinessRegistrationConfig,
};

async fn unavailable() -> StatusCode {
    StatusCode::SERVICE_UNAVAILABLE
}

pub(super) enum SdkStartup {
    Prepared(Vec<UnifiedSdkBusinessRegistration>, Duration),
    Configured(Vec<UnifiedSdkBusinessRegistrationConfig>, Duration),
}

/// Explicit SDK host assembly for the unified distributed runtime. The host
/// supplies reviewed, deployment-fixed owners; the runtime constructs their
/// registry with its own authority before opening its HTTP listener.
pub async fn run_unified_with_sdk_and_shutdown_and_drain<F, D>(
    addr: &str,
    shutdown: F,
    producers_drained: D,
    registrations: Vec<UnifiedSdkBusinessRegistration>,
    preflight_budget: Duration,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
    D: std::future::Future<Output = ()> + Send + 'static,
{
    anyhow::ensure!(
        astral_common::unified_runtime::unified_distributed_runtime_enabled()?,
        "SDK business routes require the unified distributed runtime"
    );
    let config = Arc::new(AppConfig::from_files_for(
        "application",
        JwtValidationRole::Gateway,
    )?);
    run(
        config,
        addr,
        shutdown,
        producers_drained,
        Some(SdkStartup::Prepared(registrations, preflight_budget)),
    )
    .await
}

/// Assemble SDK admissions from fixed host configuration on this runtime's
/// verified writer and authority. No listeners start if preflight fails.
pub async fn run_unified_with_sdk_configs_and_shutdown_and_drain<F, D>(
    addr: &str,
    shutdown: F,
    producers_drained: D,
    configs: Vec<UnifiedSdkBusinessRegistrationConfig>,
    preflight_budget: Duration,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
    D: std::future::Future<Output = ()> + Send + 'static,
{
    anyhow::ensure!(
        astral_common::unified_runtime::unified_distributed_runtime_enabled()?,
        "SDK business routes require the unified distributed runtime"
    );
    let config = Arc::new(AppConfig::from_files_for(
        "application",
        JwtValidationRole::Gateway,
    )?);
    run(
        config,
        addr,
        shutdown,
        producers_drained,
        Some(SdkStartup::Configured(configs, preflight_budget)),
    )
    .await
}

pub(super) async fn run<F, D>(
    config: Arc<AppConfig>,
    addr: &str,
    shutdown: F,
    producers_drained: D,
    sdk: Option<SdkStartup>,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
    D: std::future::Future<Output = ()> + Send + 'static,
{
    if config.message_transport()? != MessageTransport::Rabbit {
        return Err(anyhow::anyhow!(
            "unified distributed runtime requires Rabbit transport"
        ));
    }
    let default_metrics =
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 9102)).to_string();
    if let Some(metrics_addr) =
        astral_common::metrics_runtime::metrics_listen_addr(&default_metrics)
    {
        match astral_common::metrics_runtime::install_prometheus_recorder() {
            Ok(handle) => {
                astral_common::metrics_runtime::spawn_metrics_server(metrics_addr, handle);
            }
            Err(error) => {
                tracing::error!(error = %error, "prometheus recorder install failed; /metrics disabled")
            }
        }
    }
    let authority = startup::from_env(&config, true)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unified authorization manifest is required"))?;
    authority.verify_runtime_schema().await?;
    let registry = authority.startup_registry().await?;
    let mut routes = unified_routes(authority.clone(), &registry)?;
    if let Some(mapping) = startup::sdk_mapping_from_env(authority.clone(), &registry).await? {
        routes = routes.merge(mapping.router());
    }
    if let Some(sdk) = sdk {
        let registry = match sdk {
            SdkStartup::Prepared(registrations, budget) => {
                CandidateUnifiedSdkBusinessRegistry::new(authority.clone(), registrations, budget)
                    .await
            }
            SdkStartup::Configured(configs, budget) => {
                CandidateUnifiedSdkBusinessRegistry::from_configs(
                    authority.clone(),
                    configs,
                    budget,
                )
                .await
            }
        }
        .map_err(anyhow::Error::msg)?;
        routes = routes.merge(Arc::new(registry).router());
    }
    let app: Router = routes
        .fallback(unavailable)
        .layer(axum::middleware::from_fn(
            astral_common::error::global_exception_handler,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::info_span!("http_request", method = %request.method(), path = %request.uri().path())
            },
        ));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let mut worker = Some(UnifiedPublicationWorker::start(authority));
    let (stop, stop_rx) = tokio::sync::oneshot::channel();
    let (drain_started, mut drain_rx) = tokio::sync::oneshot::channel();
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = shutdown => {},
                _ = stop_rx => {},
            }
            let _ = drain_started.send(());
        })
        .into_future();
    tokio::pin!(server);
    let served = tokio::select! {
        result = &mut server => result.map_err(anyhow::Error::from),
        _ = &mut drain_rx => match tokio::time::timeout(Duration::from_secs(30), &mut server).await {
            Ok(result) => result.map_err(anyhow::Error::from),
            Err(_) => Err(anyhow::anyhow!("unified TrustGraph HTTP drain timed out; outcome unknown")),
        },
        reason = wait_unified_publication_death(&mut worker) => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("unified publication worker stopped: {reason}; HTTP drain outcome: {drain:?}"))
        }
    };
    let stopped = match worker.take() {
        Some(worker) => worker.shutdown(Duration::from_secs(60)).await,
        None => Err("unified publication worker missing"),
    };
    if tokio::time::timeout(Duration::from_secs(4_200), producers_drained)
        .await
        .is_err()
    {
        return Err(anyhow::anyhow!(
            "unified TrustGraph producer drain timed out; outcome unknown"
        ));
    }
    served?;
    stopped.map_err(anyhow::Error::msg)
}
