//! Identity service wiring for unified sessions and identity creation.
//!
//! The writer and broker remain external. Unmigrated routes do not fall back
//! to the legacy authorization path, and startup is not a readiness proof.

use astral_common::unified_runtime::endpoint::serve_hosted;
use std::{sync::Arc, time::Duration};

use super::{unified_identity_authority, unified_login_http};
use astral_common::config::{AppConfig, MessageTransport};
use axum::Router;
pub(super) fn routes(login: Router, creation: Router) -> Router {
    astral_common::unified_runtime::scoped_requests(login.merge(creation))
}

type HostedStartup = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

pub async fn run_hosted<F>(
    config: Arc<AppConfig>,
    ready: tokio::sync::oneshot::Sender<Router>,
    startup: HostedStartup,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    astral_common::unified_runtime::require_unified_runtime()?;
    let credential_revocation =
        astral_common::unified_login_transport::unified_credential_revocation_enabled_from_env()?;
    if config.message_transport()? != MessageTransport::Rabbit {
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
    let preflight = astral_generation::Id::from_bytes(*uuid::Uuid::new_v4().as_bytes());
    let login_check = astral_generation::Phase::start("bootstrap_login", preflight);
    let login = unified_login_http::from_env(&config, credential_revocation)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unified login is required"))?;
    login_check.finish();
    let creation = unified_identity_authority::startup::from_env(&config, true, Some(&login))
        .await?
        .ok_or_else(|| anyhow::anyhow!("unified identity creation is required"))?;
    {
        let (validated, membership) = startup;
        validated
            .send(())
            .map_err(|_| anyhow::anyhow!("generation bootstrap cancelled"))?;
        membership
            .await
            .map_err(|_| anyhow::anyhow!("generation owner stopped before Identity startup"))?
    };
    let app: Router = routes(login.router, creation)
        .fallback(astral_common::unified_runtime::retired_request)
        .layer(axum::middleware::from_fn(
            astral_common::error::global_exception_handler,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::info_span!("http_request", method = %request.method(), path = %request.uri().path())
            },
        ));
    let (drain_started, mut drain_rx) = tokio::sync::oneshot::channel();
    let server = serve_hosted(ready, app, async move {
        shutdown.await;
        let _ = drain_started.send(());
    });
    tokio::pin!(server);
    tokio::select! {
      result=&mut server=>result.map_err(anyhow::Error::from),
      _=&mut drain_rx=>tokio::time::timeout(Duration::from_secs(30),&mut server).await.map_err(|_|anyhow::anyhow!("identity drain timed out"))?.map_err(anyhow::Error::from),
    }
}
