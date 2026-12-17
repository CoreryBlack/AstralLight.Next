//! TrustGraph service wiring for the external-writer unified authorization path.
//!
//! Unmigrated routes remain unavailable. Starting this runtime does not prove
//! cluster membership, complete route coverage or production readiness.

use std::{future::IntoFuture, sync::Arc, time::Duration};

use astral_common::config::{AppConfig, JwtValidationRole, MessageTransport};
use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Router,
};

use astral_db::unified_content_mirror::ContentMirrorLimits;
use astral_mq::config::NodeIdentity;
use lapin::Connection;
use tokio::sync::watch;

use super::unified_routes;
use crate::service::unified_bootstrap_authority::{
    startup, CandidateUnifiedSdkBusinessRegistry, UnifiedSdkBusinessRegistration,
    UnifiedSdkBusinessRegistrationConfig,
};
use crate::service::unified_governance_fence_node::{
    FullSessionWorkerConfig, GovernanceFenceLeaseWorker, GovernanceFenceNode,
    GovernanceFenceNodeConfig, GovernanceFenceNodeWorker, LeaseWorkerObservation,
    NodeSubscriptionObservation,
};

async fn unavailable() -> StatusCode {
    StatusCode::SERVICE_UNAVAILABLE
}

#[derive(Clone)]
struct RequestObservers {
    read: Arc<astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard>,
    control: Arc<astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard>,
}

async fn rollback_guard_middleware(
    State(observers): State<RequestObservers>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let guard = if request.method() == axum::http::Method::GET {
        observers.read
    } else {
        observers.control
    };
    if let Err(error) = guard.check().await {
        tracing::error!(?error, "rollback witness rejected request");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let response = next.run(request).await;
    if let Err(error) = guard.check().await {
        tracing::error!(?error, "rollback witness rejected response");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    response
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
    if startup_components.session_fence.is_none() {
        return Err(anyhow::anyhow!(
            "unified TrustGraph requires session fence node pins"
        ));
    }
    // The governance writer owns all source marker and witness mutations. Its
    // signer comes from a deployment-fixed key file that never reaches the
    // guard, Identity, Gateway or any HTTP caller. Assembling the writer first
    // reconciles one exact lost post-COMMIT response from the committed source
    // before the shared observer compares heads; a stale (rolled-back) source
    // or any unresolved pending reservation still fails this startup with the
    // observer's own rejection reason.
    let governance_rollback = Arc::new(
        astral_db::unified_rollback_request_guard::GovernanceRollback::from_env(
            startup_components.authority.pool().clone(),
            startup_components.authority.database().clone(),
            startup_components.authority.governance_public_key(),
            startup_components.authority.limits().max_bindings,
        )
        .await
        .map_err(|_| anyhow::anyhow!("independent rollback witness is unavailable"))?,
    );
    startup_components
        .authority
        .install_governance_rollback(Arc::clone(&governance_rollback))
        .map_err(|_| anyhow::anyhow!("rollback witness pin does not match governance writer"))?;
    // The read-only observer shares the writer's independently pinned witness
    // and root schedule; it never signs or cancels a reservation.
    startup_components
        .authority
        .install_rollback_request_guard(Arc::clone(governance_rollback.observer()))
        .map_err(|_| anyhow::anyhow!("rollback witness pin does not match runtime guard"))?;
    startup_components.authority.verify_runtime_schema().await?;
    startup_components
        .bootstrap_session_fence()
        .await
        .map_err(|error| anyhow::anyhow!("session fence bootstrap failed: {error}"))?;
    let authority = startup_components.authority;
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
        Some(Ok(node)) => Arc::new(node),
        Some(Err(error)) => {
            return Err(anyhow::anyhow!(
                "session fence node assembly failed: {error}"
            ));
        }
        None => {
            return Err(anyhow::anyhow!(
                "unified TrustGraph requires a session fence node"
            ));
        }
    };
    fence_node
        .ensure_pinned_recovery(Duration::from_secs(30))
        .await
        .map_err(|error| anyhow::anyhow!("initial session fence transition failed: {error}"))?;
    let node_identity =
        NodeIdentity::try_from_parts(config.region_id.clone(), fence_node.node_id().to_string())
            .map_err(|error| anyhow::anyhow!("invalid session fence node identity: {error}"))?;
    let fence_connection = Arc::new(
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
    );
    let session = startup_components
        .session_fence
        .as_ref()
        .map(|pins| pins.session.clone())
        .unwrap_or_else(|| unreachable!("session fence pins were required"));
    let mut fence_worker = Some(
        GovernanceFenceNodeWorker::start_with_full_session_fence(FullSessionWorkerConfig {
            node: Arc::clone(&fence_node),
            session: session.clone(),
            authority: Arc::clone(&authority),
            connection: &fence_connection,
            identity: &node_identity,
            prefetch: 8,
            timeout: astral_common::unified_runtime::unified_authority_timeout()?
                .min(Duration::from_secs(30)),
            limits: ContentMirrorLimits::new(4096, 4 * 1024 * 1024, Duration::from_secs(30))
                .map_err(|error| {
                    anyhow::anyhow!("session fence capture limits invalid: {error}")
                })?,
        })
        .await
        .map_err(|error| anyhow::anyhow!("session fence worker startup failed: {error}"))?,
    );
    let fence_observation = fence_worker
        .as_ref()
        .map(|worker: &GovernanceFenceNodeWorker| worker.observation());
    let session_fence_lease_valid_for = Duration::from_secs(4);
    let session_fence_lease_timeout = Duration::from_secs(3);
    let session_fence_lease_interval = Duration::from_millis(500);
    let mut lease_worker = {
        let worker = fence_worker
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("session fence worker is missing"))?;
        let ownership = authority
            .recover_owned_session_fence_node(&fence_node, worker)
            .await
            .map_err(|error| anyhow::anyhow!("session fence recovery failed at {error:#}"))?;
        fence_node
            .renew_owned_mixed_candidate_service_lease(
                &ownership,
                &session,
                &fence_node.fence_service_lease_epoch().map_err(|error| {
                    anyhow::anyhow!("missing post-recovery lease epoch: {error}")
                })?,
                session_fence_lease_valid_for,
                session_fence_lease_timeout,
            )
            .await
            .map_err(|error| {
                anyhow::anyhow!("initial mixed session fence lease failed: {error}")
            })?;
        Some(
            GovernanceFenceLeaseWorker::start_owned(
                Arc::clone(&fence_node),
                ownership,
                &session,
                worker,
                session_fence_lease_valid_for,
                session_fence_lease_timeout,
                session_fence_lease_interval,
            )
            .await
            .map_err(|error| anyhow::anyhow!("session fence lease worker failed: {error}"))?,
        )
    };
    let lease_observation = lease_worker
        .as_ref()
        .map(|worker: &GovernanceFenceLeaseWorker| worker.observation());
    let delivery = crate::service::unified_bootstrap_authority::GovernanceDelivery {
        committed: Arc::default(),
        membership: startup_components
            .session_fence
            .as_ref()
            .expect("required pins")
            .membership
            .clone(),
        region: config.region_id.clone(),
        owner: fence_node.node_id(),
        publisher: Arc::new(
            astral_mq::unified_governance_fence::LapinGovernanceFencePublisher::new(
                fence_connection.create_channel().await?,
            )
            .await?,
        ),
        rollback: Some(Arc::clone(&governance_rollback)),
    };
    // Apply the per-request database witness to the durable routes before
    // merging the typed memory handlers. No URI or header can opt out.
    let observers = RequestObservers {
        read: Arc::new(
            governance_rollback
                .read_observer(authority.read_pool().clone())
                .await
                .map_err(|_| anyhow::anyhow!("independent rollback witness is unavailable"))?,
        ),
        control: Arc::clone(governance_rollback.observer()),
    };
    let (memory, mut partition_worker) = authority
        .clone()
        .partition_read_router(Arc::clone(&fence_node), session)
        .map_err(|_| anyhow::anyhow!("partition reader unavailable"))?;
    let app: Router = routes
        .layer(axum::middleware::from_fn_with_state(observers,rollback_guard_middleware))
        .merge(memory)
        .layer(axum::Extension(delivery.clone()))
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
        result = &mut partition_worker => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("partition reader stopped: {result:?}; HTTP drain outcome: {drain:?}"))
        }
        _ = delivery.run(&authority) => Err(anyhow::anyhow!("governance relay stopped")),
    };
    if !partition_worker.is_finished() {
        partition_worker.abort();
        let _ = partition_worker.await;
    }
    let lease_stopped = match lease_worker.take() {
        Some(worker) => worker.shutdown().await,
        None => Ok(()),
    };
    let fence_stopped = match fence_worker.take() {
        Some(worker) => worker.shutdown().await,
        None => Ok(()),
    };
    // Preserve the first failing worker. Shutdown of a failed subscription
    // can independently report an unknown acknowledgement outcome.
    if let Err(error) = served.as_ref() {
        tracing::error!(%error, "unified TrustGraph stopped serving");
    }
    if lease_stopped.is_err() || fence_stopped.is_err() {
        anyhow::bail!("TrustGraph worker shutdown failed, serving={served:?}, lease={lease_stopped:?}, subscription={fence_stopped:?}");
    }
    if tokio::time::timeout(Duration::from_secs(4_200), producers_drained)
        .await
        .is_err()
    {
        return Err(anyhow::anyhow!(
            "unified TrustGraph producer drain timed out; outcome unknown"
        ));
    }
    served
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
