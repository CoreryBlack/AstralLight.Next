//! TrustGraph service wiring for the external-writer unified authorization path.
//!
//! Unmigrated routes remain unavailable. Starting this runtime does not prove
//! cluster membership, complete route coverage or production readiness.

use std::{future::IntoFuture, sync::Arc, time::Duration};

use astral_common::config::{AppConfig, JwtValidationRole, MessageTransport};
use axum::{http::StatusCode, Router};

use astral_db::unified_content_mirror::{ContentMirrorLimits, ContentPublicationBudget};
use astral_mq::config::NodeIdentity;
use lapin::Connection;
use tokio::sync::watch;

use super::{unified_routes, wait_unified_publication_death};
use crate::service::unified_bootstrap_authority::{
    startup, CandidateUnifiedSdkBusinessRegistry, UnifiedPublicationWorker,
    UnifiedSdkBusinessRegistration, UnifiedSdkBusinessRegistrationConfig,
};
use crate::service::unified_governance_fence_node::{
    FullSessionWorkerConfig, GovernanceFenceLeaseWorker, GovernanceFenceNode,
    GovernanceFenceNodeConfig, GovernanceFenceNodeWorker, LeaseWorkerObservation,
    NodeSubscriptionObservation,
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
    let startup_components = startup::from_env_with_components(&config, true)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unified authorization manifest is required"))?;
    let authority = startup_components.authority;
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
    let fence_node = startup_components.session_fence.as_ref().map(|pins| {
        GovernanceFenceNode::new_owned(GovernanceFenceNodeConfig {
            pool: authority.pool().clone(),
            database: authority.database().clone(),
            membership: pins.membership.clone(),
            node: pins.node,
            incarnation: pins.incarnation,
            generation: pins.generation,
            signing_seed: pins.signing_seed,
            governance_key: pins.governance_key,
            fence: Arc::clone(&pins.fence),
        })
    });
    let fence_node = match fence_node {
        Some(Ok(node)) => Some(Arc::new(node)),
        Some(Err(error)) => {
            return Err(anyhow::anyhow!(
                "session fence node assembly failed: {error}"
            ))
        }
        None => None,
    };
    let node_identity = fence_node.as_ref().map(|node| {
        NodeIdentity::try_from_parts(config.region_id.clone(), node.node_id().to_string())
    });
    let node_identity = match node_identity {
        Some(Ok(identity)) => Some(identity),
        Some(Err(error)) => {
            return Err(anyhow::anyhow!(
                "invalid session fence node identity: {error}"
            ))
        }
        None => None,
    };
    let fence_connection = if fence_node.is_some() {
        Some(Arc::new(
            tokio::time::timeout(
                Duration::from_secs(10),
                Connection::connect(
                    &config.rabbitmq_url,
                    lapin::ConnectionProperties::default().enable_auto_recover(),
                ),
            )
            .await
            .map_err(|_| anyhow::anyhow!("session fence broker connection timed out"))?
            .map_err(|_| anyhow::anyhow!("session fence broker unavailable"))?,
        ))
    } else {
        None
    };
    let mut fence_worker = match (&fence_node, &node_identity, &fence_connection) {
        (Some(node), Some(identity), Some(connection)) => Some(
            GovernanceFenceNodeWorker::start_with_full_session_fence(FullSessionWorkerConfig {
                node: Arc::clone(node),
                session: startup_components
                    .session_fence
                    .as_ref()
                    .map(|pins| pins.session.clone())
                    .unwrap_or_else(|| unreachable!("node pins imply session pins")),
                authority: Arc::clone(&authority),
                connection,
                identity,
                prefetch: 8,
                timeout: Duration::from_secs(30),
                limits: ContentMirrorLimits::new(
                    100_000,
                    256 * 1024 * 1024,
                    Duration::from_secs(900),
                )
                .map_err(|error| anyhow::anyhow!("session fence mirror limits invalid: {error}"))?,
                budget: ContentPublicationBudget::new(
                    4096,
                    100_000,
                    100_000,
                    65_536,
                    1_000_000,
                    64 * 1024 * 1024,
                )
                .map_err(|error| {
                    anyhow::anyhow!("session fence publication budget invalid: {error}")
                })?,
            })
            .await
            .map_err(|error| anyhow::anyhow!("session fence worker startup failed: {error}"))?,
        ),
        _ => None,
    };
    let fence_observation = fence_worker
        .as_ref()
        .map(|worker: &GovernanceFenceNodeWorker| worker.observation());
    let mut lease_worker = match (&fence_node, &fence_worker) {
        (Some(node), Some(worker)) => {
            let ownership = authority
                .recover_owned_session_fence_node(node, worker)
                .await
                .map_err(|error| anyhow::anyhow!("session fence recovery failed: {error}"))?;
            let session = startup_components
                .session_fence
                .as_ref()
                .map(|pins| pins.session.clone())
                .unwrap_or_else(|| unreachable!("node pins imply session pins"));
            node.renew_owned_mixed_candidate_service_lease(
                &ownership,
                &session,
                &node.fence_service_lease_epoch()?,
                Duration::from_secs(4),
                Duration::from_secs(1),
            )
            .await
            .map_err(|error| {
                anyhow::anyhow!("initial mixed session fence lease failed: {error}")
            })?;
            Some(
                GovernanceFenceLeaseWorker::start_owned(
                    Arc::clone(node),
                    ownership,
                    &session,
                    worker,
                    Duration::from_secs(4),
                    Duration::from_secs(1),
                    Duration::from_millis(500),
                )
                .await
                .map_err(|error| anyhow::anyhow!("session fence lease worker failed: {error}"))?,
            )
        }
        _ => None,
    };
    let lease_observation = lease_worker
        .as_ref()
        .map(|worker: &GovernanceFenceLeaseWorker| worker.observation());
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
        reason = wait_session_fence_lease_death(lease_observation.as_ref()) => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("session fence lease worker stopped: {reason}; HTTP drain outcome: {drain:?}"))
        }
        reason = wait_session_fence_node_death(fence_observation.as_ref()) => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("session fence worker stopped: {reason}; HTTP drain outcome: {drain:?}"))
        }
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
    let lease_stopped = match lease_worker.take() {
        Some(worker) => worker.shutdown().await,
        None => Ok(()),
    };
    let fence_stopped = match fence_worker.take() {
        Some(worker) => worker.shutdown().await,
        None => Ok(()),
    };
    lease_stopped.map_err(anyhow::Error::msg)?;
    fence_stopped.map_err(anyhow::Error::msg)?;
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

async fn wait_session_fence_lease_death(
    observation: Option<&watch::Receiver<LeaseWorkerObservation>>,
) -> &'static str {
    let Some(mut observation) = observation.cloned() else {
        return "session fence lease worker missing";
    };
    loop {
        match *observation.borrow_and_update() {
            LeaseWorkerObservation::Renewing | LeaseWorkerObservation::Maintaining => {}
            LeaseWorkerObservation::Failed => return "lease renewal failed",
            LeaseWorkerObservation::Stopped => return "lease worker stopped",
        }
        if observation.changed().await.is_err() {
            return "lease worker observation stopped";
        }
    }
}

async fn wait_session_fence_node_death(
    observation: Option<&watch::Receiver<NodeSubscriptionObservation>>,
) -> &'static str {
    let Some(mut observation) = observation.cloned() else {
        return "session fence worker missing";
    };
    loop {
        match *observation.borrow_and_update() {
            NodeSubscriptionObservation::Consuming
            | NodeSubscriptionObservation::WaitingRecovery => {}
            NodeSubscriptionObservation::Failed => return "worker failed",
            NodeSubscriptionObservation::Stopped => return "worker stopped",
        }
        if observation.changed().await.is_err() {
            return "worker observation stopped";
        }
    }
}
