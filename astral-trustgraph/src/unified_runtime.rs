//! TrustGraph service wiring for the external-writer unified authorization path.
//!
//! Unmigrated routes remain unavailable. Starting this runtime does not prove
//! cluster membership, complete route coverage or production readiness.

use astral_common::unified_runtime::endpoint::serve_hosted;
use std::{sync::Arc, time::Duration};

use astral_common::config::{AppConfig, MessageTransport};
use axum::Router;
use lapin::Connection;

use super::unified_routes;
#[path = "unified_runtime/archive.rs"]
mod archive;
use crate::service::unified_bootstrap_authority::{
    startup, CandidateUnifiedSdkBusinessRegistry, UnifiedSdkBusinessRegistrationConfig,
};
use crate::service::unified_governance_fence_node::{
    GovernanceFenceNode, GovernanceFenceNodeConfig,
};

pub struct HostedSdk {
    pub registrations: Vec<UnifiedSdkBusinessRegistrationConfig>,
    pub preflight_budget: Duration,
}

pub async fn run_hosted<F>(
    config: Arc<AppConfig>,
    ready: tokio::sync::oneshot::Sender<Router>,
    identity: crate::service::unified_bootstrap_authority::HostedIdentity,
    sdk: Option<HostedSdk>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    astral_common::unified_runtime::require_unified_runtime()?;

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
    let boot = astral_generation::Id::from_bytes(*identity.0.as_bytes());
    let bootstrap = astral_generation::Phase::start("bootstrap_config", boot);
    let startup_components = startup::from_env_with_components(&config, true)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unified authorization manifest is required"))?;
    if startup_components.session_fence.is_none() {
        return Err(anyhow::anyhow!(
            "unified TrustGraph requires session fence node pins"
        ));
    }
    bootstrap.finish();
    let witness = astral_generation::Phase::start("bootstrap_witness", boot);
    let rejoin = startup::rejoining();
    let archive_guard = if rejoin {
        Arc::new(astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard::archive_from_env(
            startup_components.authority.pool().clone(),startup_components.authority.database().clone()
        ).await?)
    } else {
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
            .map_err(|_| {
                anyhow::anyhow!("rollback witness pin does not match governance writer")
            })?;

        Arc::clone(governance_rollback.observer())
    };
    // The read-only observer shares the writer's independently pinned witness
    // and root schedule; it never signs or cancels a reservation.
    startup_components
        .authority
        .install_rollback_request_guard(Arc::clone(&archive_guard))
        .map_err(|_| anyhow::anyhow!("rollback witness pin does not match runtime guard"))?;
    witness.finish();
    let schema = astral_generation::Phase::start("bootstrap_schema", boot);
    // Reject an invalid deployment before this boot can register, spend
    // a recovery slot or create a WAL with the cluster's genesis identity.
    let cold_registry = if rejoin {
        None
    } else {
        let ((), registry) = tokio::try_join!(
            startup_components.authority.verify_runtime_schema(),
            startup_components.authority.startup_registry(),
        )?;
        Some(registry)
    };
    schema.finish();
    let transport = astral_generation::Phase::start("bootstrap_transport", boot);
    let connect = || async {
        Ok::<_, anyhow::Error>(Arc::new(
            tokio::time::timeout(
                Duration::from_secs(10),
                Connection::connect(&config.rabbitmq_url, lapin::ConnectionProperties::default()),
            )
            .await
            .map_err(|_| anyhow::anyhow!("session fence broker connection timed out"))?
            .map_err(|_| anyhow::anyhow!("session fence broker unavailable"))?,
        ))
    };
    // A delayed durable publication must not withhold Raft heartbeats
    // or priority restrictions behind the same TCP receive window.
    let (control_connection, priority_connection, data_connection) =
        tokio::try_join!(connect(), connect(), connect())?;
    let pins = startup_components
        .session_fence
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing generation pins"))?;
    transport.finish();
    let open = astral_generation::Phase::start("bootstrap_raft", boot);
    // No named lock, SQL election or previous reader lease. Only the
    // exact pinned boot with the committed recovery slot may materialize.
    let cluster = pins
        .open_control(
            astral_generation::Transport {
                decisions: &control_connection,
                restrictions: priority_connection,
                contents: data_connection,
            },
            identity.0,
        )
        .await?;
    let prepared = async {
        // Startup may have spent time on transport and schema checks. Never
        // reserve a recovery slot on the strength of the earlier preflight.
        anyhow::ensure!(
            astral_authorization_root::memory_v1_policy_time::PolicyTime::sample_host().is_some(),
            "trusted kernel time lost before generation recovery"
        );
        cluster.acquire_recovery().await?;
        open.finish();
        let routing = astral_generation::Phase::start("bootstrap_routes", boot);
        let authority = startup_components.authority;
        let peer = if rejoin {
            Some(authority.restore_from_member(&cluster).await?)
        } else {
            None
        };
        let registry = cold_registry
            .or_else(|| peer.as_ref().map(|root| root.root().registry().clone()))
            .ok_or_else(|| anyhow::anyhow!("missing verified registry"))?;
        anyhow::ensure!(
            registry.lookup("identity_users", "create")
                == astral_types::unified_authorization::RegistryLookup::Active,
            "inactive identity registration"
        );
        if sdk.is_some() || astral_common::unified_gateway::unified_sdk_mapping_enabled_from_env()?
        {
            authority.pin_sdk_writer(&registry).await?;
        }
        let mapping = startup::sdk_mapping_from_env(authority.clone(), &registry).await?;
        let mut routes = unified_routes(authority.clone(), &registry)?;
        routes = routes.merge(authority.clone().monitor_router().await?);
        if let Some(mapping) = mapping {
            routes = routes.merge(mapping.router());
        }

        if let Some(sdk) = sdk {
            let registry = CandidateUnifiedSdkBusinessRegistry::from_configs(
                authority.clone(),
                sdk.registrations,
                sdk.preflight_budget,
            )
            .await
            .map_err(anyhow::Error::msg)?;
            routes = routes.merge(Arc::new(registry).router());
        }
        routing.finish();
        let recovery_pin = astral_generation::Phase::start("bootstrap_recovery_pin", boot);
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
        recovery_pin.finish();
        let observers_ready = astral_generation::Phase::start("bootstrap_observers", boot);
        // Recover is exclusive with active decisions and new proposals. The
        // linearizable prefix identifies this boot only. Service admission still
        // requires independent root reconstruction and Join at that same root.
        let checkpoint = pins.fence.recovery_checkpoint()?;
        let observed = std::time::Instant::now();
        let prefix = cluster.barrier().await?;
        anyhow::ensure!(
            prefix.recovering() == Some(cluster.instance())
                && prefix.active().next().is_none()
                && pins.fence.recovery_requests_drained(&checkpoint)?,
            "recovery ownership changed"
        );
        use sha2::{Digest, Sha256};
        let proof = Sha256::new()
            .chain_update(b"astral:recovery:v3")
            .chain_update(cluster.cluster_id())
            .chain_update(identity.0.as_bytes())
            .chain_update(cluster.instance().node.to_be_bytes())
            .chain_update(prefix.position().to_be_bytes())
            .chain_update(prefix.root().unwrap_or_default())
            .finalize()
            .into();
        pins.fence
            .install_recovery_window(&checkpoint, observed, Duration::from_secs(4))?;
        pins.fence.record_recovery_completed(
            &checkpoint,
            checkpoint.next_local_generation()?,
            &proof,
        )?;
        let control = astral_generation::Control::attach(cluster.clone(), &pins.fence)?;
        observers_ready.finish();
        let (memory, replica_worker) = authority
            .clone()
            .replica_router(fence_node.clone(), control.clone(), peer, identity, routes)
            .await
            .map_err(|e| anyhow::anyhow!("replica startup failed: {e:#}"))?;
        Ok::<_, anyhow::Error>((authority, control, memory, replica_worker))
    }
    .await;
    let (authority, control, memory, replica_worker) = match prepared {
        Ok(parts) => parts,
        Err(error) => {
            let _ = pins.fence.isolate();
            // Eligibility loss cannot discard an earlier boot's confirmed
            // local work. Only broker-confirmed frames leave the WAL.
            let flush = async {
                let connection = connect().await?;
                cluster.flush_archive(&connection).await?;
                Ok::<_, anyhow::Error>(())
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(30), flush).await,
                Ok(Ok(()))
            ) {
                tracing::warn!("isolated archive handoff incomplete, retaining unconfirmed frames");
            }
            cluster.shutdown().await?;
            return Err(error);
        }
    };
    tokio::pin!(replica_worker);
    let app: Router = memory
        .layer(axum::Extension(pins.membership.clone()))
        .fallback(astral_common::unified_runtime::retired_request);
    let app = astral_common::unified_runtime::scoped_requests(app)
        .layer(axum::middleware::from_fn(
            astral_common::error::global_exception_handler,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::info_span!("http_request", method = %request.method(), path = %request.uri().path())
            },
        ));

    let (stop, stop_rx) = tokio::sync::oneshot::channel();
    let (drain_started, mut drain_rx) = tokio::sync::oneshot::channel();
    let server = serve_hosted(ready, app, async move {
        tokio::select! {
            _ = shutdown => {},
            _ = stop_rx => {},
        }
        let _ = drain_started.send(());
    });
    tokio::pin!(server);
    let archive = archive::run(
        &cluster,
        &config.rabbitmq_url,
        authority.pool(),
        authority.database(),
        &archive_guard,
    );
    tokio::pin!(archive);
    let served = tokio::select! {
        _ = &mut archive => Err(anyhow::anyhow!("archive supervisor terminated")),
        result = &mut server => result.map_err(anyhow::Error::from),
        _ = &mut drain_rx => match tokio::time::timeout(Duration::from_secs(30), &mut server).await {
            Ok(result) => result.map_err(anyhow::Error::from),
            Err(_) => Err(anyhow::anyhow!("unified TrustGraph HTTP drain timed out; outcome unknown")),
        },
        result = &mut replica_worker => {
            let _ = stop.send(());
            let drain = tokio::time::timeout(Duration::from_secs(30), &mut server).await;
            Err(anyhow::anyhow!("replica supervisor stopped: {result:?}, HTTP drain: {drain:?}"))
        }
    };
    let _ = control.owner().fence().isolate();
    if let Err(error) = served.as_ref() {
        tracing::error!(%error, "unified TrustGraph stopped serving");
    }
    // A crashed/ambiguous boot stays on the holder list. Only clean exit
    // with every local result settled may relinquish the service slot.
    let departure = if served.is_ok() {
        control.depart().await
    } else {
        Err(astral_generation::Error::Isolated)
    };
    cluster.shutdown().await?;
    served?;
    departure?;
    Ok(())
}
