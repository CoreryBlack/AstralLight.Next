//! Identity service wiring for unified sessions and identity creation.
//!
//! The writer and broker remain external. Unmigrated routes do not fall back
//! to the legacy authorization path, and startup is not a readiness proof.

use std::{future::IntoFuture, sync::Arc, time::Duration};

use astral_common::config::{AppConfig, JwtValidationRole, MessageTransport};
use astral_mq::config::NodeIdentity;
use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Router,
};
use lapin::Connection;

use super::{
    auth::unified::{
        relay_enabled_from_env, CredentialFenceWorker, SessionBarrierRelayState,
        SessionBarrierRelayWorker, SessionFenceConsumerWorker, SessionFenceRelayRunner,
        SessionFenceRelayWorker,
    },
    unified_identity_authority, unified_login_http, wait_unified_relay_death,
    IdentityRabbitConnectionGuard,
};

async fn wait_session_fence_consumer_death(
    consumer: &mut Option<SessionFenceConsumerWorker>,
) -> String {
    match consumer.as_mut() {
        Some(consumer) => consumer.wait_unexpected_exit().await,
        None => "session fence consumer missing".to_owned(),
    }
}

async fn wait_credential_fence_death(worker: &mut Option<CredentialFenceWorker>) -> String {
    match worker.as_mut() {
        Some(worker) => worker.wait_unexpected_exit().await,
        None => "credential fence worker missing".to_owned(),
    }
}

async fn wait_session_barrier_relay_block<T>(
    worker: &mut Option<SessionBarrierRelayWorker<T>>,
) -> String
where
    T: astral_mq::unified_session_barrier::SessionBarrierTransport + Send + Sync + 'static,
{
    let Some(worker) = worker else {
        return "session barrier relay missing".to_owned();
    };
    let mut observation = worker.observation();
    loop {
        match *observation.borrow_and_update() {
            SessionBarrierRelayState::Blocked => {
                return "session barrier relay requires reconciliation".to_owned();
            }
            SessionBarrierRelayState::Failed => return "session barrier relay failed".to_owned(),
            _ => {}
        }
        if observation.changed().await.is_err() {
            return "session barrier relay observation stopped".to_owned();
        }
    }
}

async fn unavailable() -> StatusCode {
    StatusCode::SERVICE_UNAVAILABLE
}

async fn rollback_guard_middleware(
    State(guard): State<
        Arc<astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard>,
    >,
    request: Request<Body>,
    next: Next,
) -> Response {
    if guard.check().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let response = next.run(request).await;
    if guard.check().await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    response
}

/// Explicit self-service credential revocation on the unified distributed
/// Identity runtime; ordinary startup remains closed.
pub async fn run_unified_with_credential_revocation_and_shutdown_and_drain<F, D>(
    addr: &str,
    shutdown: F,
    producers_drained: D,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
    D: std::future::Future<Output = ()> + Send + 'static,
{
    // Even an explicit host choice must reject a malformed environment value.
    let _ =
        astral_common::unified_login_transport::unified_credential_revocation_enabled_from_env()?;
    anyhow::ensure!(
        astral_common::unified_runtime::unified_distributed_runtime_enabled()?,
        "credential revocation requires the unified distributed runtime"
    );
    let config = Arc::new(AppConfig::from_files_for(
        "application",
        JwtValidationRole::Identity,
    )?);
    run(config, addr, shutdown, producers_drained, true).await
}

pub(super) async fn run<F, D>(
    config: Arc<AppConfig>,
    addr: &str,
    shutdown: F,
    producers_drained: D,
    credential_revocation: bool,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
    D: std::future::Future<Output = ()> + Send + 'static,
{
    if config.message_transport()? != MessageTransport::Rabbit
        || !relay_enabled_from_env().map_err(anyhow::Error::msg)?
    {
        return Err(anyhow::anyhow!(
            "unified distributed Identity requires the Rabbit relay"
        ));
    }
    let default_metrics =
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 9103)).to_string();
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
    let login = unified_login_http::from_env(&config, credential_revocation)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unified login is required"))?;
    let creation = unified_identity_authority::startup::from_env(&config, true)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unified identity creation is required"))?;
    let rollback_guard = Arc::new(
        astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard::from_env(
            login.pool.clone(),
            login.authority.clone(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("independent rollback witness is unavailable"))?,
    );
    // Reserve the listener before the relay preflight can publish; a bound
    // socket alone is not readiness and handlers do not run until assembly.
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let connection = Arc::new(
        tokio::time::timeout(
            Duration::from_secs(10),
            Connection::connect(
                &config.rabbitmq_url,
                lapin::ConnectionProperties::default().enable_auto_recover(),
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("unified Identity broker connection timed out"))?
        .map_err(|_| anyhow::anyhow!("unified Identity broker unavailable"))?,
    );
    let connection_owner = IdentityRabbitConnectionGuard::new(connection.clone());
    let channel = tokio::time::timeout(Duration::from_secs(10), connection.create_channel())
        .await
        .map_err(|_| anyhow::anyhow!("unified Identity broker channel timed out"))?
        .map_err(|_| anyhow::anyhow!("unified Identity broker channel unavailable"))?;
    let publisher = Arc::new(
        tokio::time::timeout(
            Duration::from_secs(10),
            astral_mq::unified_session_fence::LapinSessionFencePublisher::new(channel.clone()),
        )
        .await
        .map_err(|_| anyhow::anyhow!("unified Identity publisher setup timed out"))?
        .map_err(|_| anyhow::anyhow!("unified Identity publisher unavailable"))?,
    );
    let owner = format!("{}-{}", config.node_id, uuid::Uuid::new_v4().simple()).into_bytes();
    let runner = SessionFenceRelayRunner::new(
        login.pool.clone(),
        login.authority.clone(),
        publisher.clone(),
        owner,
        Duration::from_secs(30),
        Duration::from_secs(30),
    )?;
    let node = NodeIdentity::try_from_parts(config.region_id.clone(), config.node_id.clone())
        .map_err(anyhow::Error::msg)?;
    // Establish this node's durable queue before the relay preflight can
    // publish a previously committed message. This is not a cluster-wide
    // membership proof; other nodes still require independent provisioning.
    let mut consumer = Some(
        SessionFenceConsumerWorker::start(
            login.pool.clone(),
            login.authority.clone(),
            connection.clone(),
            node.clone(),
            login.revoked.clone(),
            Duration::from_secs(30),
        )
        .await
        .map_err(anyhow::Error::msg)?,
    );
    let mut worker = Some(
        SessionFenceRelayWorker::start(runner, publisher)
            .await
            .map_err(anyhow::Error::msg)?,
    );
    let mut credential_worker = Some(
        CredentialFenceWorker::start(
            login.pool.clone(),
            login.authority.clone(),
            connection.clone(),
            node,
            login.revoked.clone(),
        )
        .await
        .map_err(anyhow::Error::msg)?,
    );
    let barrier_publisher = if login.session_barrier.relay_enabled {
        Some(
            tokio::time::timeout(
                Duration::from_secs(10),
                astral_mq::unified_session_barrier::LapinSessionBarrierPublisher::new(
                    channel.clone(),
                ),
            )
            .await
            .map_err(|_| anyhow::anyhow!("session barrier publisher setup timed out"))?
            .map_err(|_| anyhow::anyhow!("session barrier publisher unavailable"))?,
        )
    } else {
        None
    };
    let mut barrier_relay = if let (true, Some(authorities), Some(publisher)) = (
        login.session_barrier.relay_enabled,
        login.session_barrier.authorities.clone(),
        barrier_publisher,
    ) {
        Some(
            SessionBarrierRelayWorker::start(
                login.service.clone(),
                (*authorities).clone(),
                Arc::new(publisher),
            )
            .await
            .map_err(|error| anyhow::anyhow!("session barrier relay startup failed: {error}"))?,
        )
    } else {
        None
    };
    let app: Router = Router::new()
        .merge(login.router)
        .merge(creation)
        .fallback(unavailable)
        .layer(axum::middleware::from_fn(
            astral_common::error::global_exception_handler,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::info_span!("http_request", method = %request.method(), path = %request.uri().path())
            },
        ))
        .layer(axum::middleware::from_fn_with_state(
            rollback_guard,
            rollback_guard_middleware,
        ));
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
            Err(_) => Err(anyhow::anyhow!("unified Identity HTTP drain timed out; outcome unknown")),
        },
        reason = wait_unified_relay_death(&mut worker) => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("unified Identity relay stopped: {reason}; HTTP drain outcome: {drain:?}"))
        }
        reason = wait_session_fence_consumer_death(&mut consumer) => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("unified Identity session fence consumer stopped: {reason}; HTTP drain outcome: {drain:?}"))
        }
        reason = wait_session_barrier_relay_block(&mut barrier_relay) => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("session barrier relay stopped: {reason}; HTTP drain outcome: {drain:?}"))
        }
        reason = wait_credential_fence_death(&mut credential_worker) => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("unified Identity credential fence worker stopped: {reason}; HTTP drain outcome: {drain:?}"))
        }
    };
    let stopped = match worker.take() {
        Some(worker) => worker.shutdown_join().await,
        None => Err("unified Identity relay missing".to_owned()),
    };
    let consumer_stopped = match consumer.take() {
        Some(consumer) => consumer.shutdown_join().await,
        None => Err("unified Identity session fence consumer missing".to_owned()),
    };
    let credential_stopped = match credential_worker.take() {
        Some(worker) => worker.shutdown_join().await,
        None => Err("unified Identity credential fence worker missing".to_owned()),
    };
    let barrier_relay_stopped = match barrier_relay.take() {
        Some(worker) => worker.shutdown().await,
        None => Ok(()),
    };
    let barrier = tokio::time::timeout(Duration::from_secs(4_200), producers_drained).await;
    let closed = connection_owner
        .shutdown("unified Identity runtime shutdown")
        .await;
    if barrier.is_err() {
        return Err(anyhow::anyhow!(
            "unified Identity producer drain timed out; outcome unknown"
        ));
    }
    served?;
    stopped.map_err(anyhow::Error::msg)?;
    consumer_stopped.map_err(anyhow::Error::msg)?;
    credential_stopped.map_err(anyhow::Error::msg)?;
    barrier_relay_stopped.map_err(anyhow::Error::msg)?;
    closed.map_err(anyhow::Error::msg)
}
