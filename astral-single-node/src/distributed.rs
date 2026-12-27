//! The only external listener is Gateway. Neither hosted authority can
//! independently become reachable while its sibling is bootstrapping.
use anyhow::{Context, Result};
use astral_common::config::{AppConfig, JwtValidationRole, MessageTransport};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    task::JoinSet,
};
use uuid::Uuid;

fn bind_instance(issuer: &mut String, boot: Uuid) -> Result<()> {
    anyhow::ensure!(
        !issuer.is_empty() && issuer.trim() == issuer && issuer.len() <= 479,
        "invalid issuer for local sessions"
    );
    issuer.push('/');
    issuer.push_str(&boot.simple().to_string());
    Ok(())
}

async fn stopped(mut signal: watch::Receiver<()>) {
    let _ = signal.changed().await;
}

pub use astral_trustgraph::runtime::HostedSdk;

/// Compose the deployed node and its reviewed, application-owned SDK
/// executors. The caller cannot inject a separate permission authority.
pub async fn serve(
    mut config: AppConfig,
    addr: &str,
    sdk: Option<HostedSdk>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    anyhow::ensure!(
        config.message_transport()? == MessageTransport::Rabbit,
        "distributed node requires RabbitMQ"
    );
    astral_common::unified_runtime::require_unified_runtime()?;
    config.validate_runtime_for(JwtValidationRole::Identity)?;
    let sdk_enabled = sdk.is_some();
    config.validate_runtime_for(JwtValidationRole::Gateway)?;
    // Embedded SDK hosts enter here without going through the CLI.
    let mut shutdown = Box::pin(shutdown);
    tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        result = crate::trusted_time::wait() => result?,
    }
    let boot = Uuid::new_v4();
    bind_instance(&mut config.jwt.access.issuer, boot)?;
    bind_instance(&mut config.jwt.refresh.issuer, boot)?;
    let (stop, rx) = watch::channel(());
    let (identity_tx, raw_identity_rx) = oneshot::channel();
    let (membership_tx, membership_rx) = oneshot::channel();
    let (validated, validation) = oneshot::channel();
    let (wrapped_tx, identity_rx) = oneshot::channel();
    let (policy_tx, policy_rx) = oneshot::channel();
    let mut owners = JoinSet::new();
    let config = Arc::new(config);
    owners.spawn(astral_identity::runtime::run_hosted(
        config.clone(),
        identity_tx,
        (validated, membership_rx),
        stopped(rx.clone()),
    ));
    let policy_config = config.clone();
    owners.spawn(async move {
        // Invalid Identity deployments must fail before attempting to
        // acquire a durable recovery slot in the voting group.
        validation.await.context("identity preflight stopped")?;
        astral_trustgraph::runtime::run_hosted(
            policy_config,
            policy_tx,
            (boot, membership_tx, raw_identity_rx, wrapped_tx),
            sdk,
            stopped(rx),
        )
        .await
    });
    let serving = async {
        let (identity, policy) =
            tokio::try_join!(identity_rx, policy_rx).context("hosted authority failed to start")?;
        astral_gateway::runtime::run_hosted(
            (*config).clone(),
            addr,
            identity,
            policy,
            sdk_enabled,
            shutdown,
        )
        .await
    };
    let outcome = tokio::select! {
        biased;
        exit=owners.join_next()=>Err(anyhow::anyhow!("hosted authority stopped: {exit:?}")),
        result=serving=>result,
    };
    drop(stop);
    let drain = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(joined) = owners.join_next().await {
            joined??;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("hosted services did not drain")?;
    match (outcome, drain) {
        (Err(exit), Err(owner)) => Err(owner.context(format!("{exit:#}"))),
        (outcome, drain) => outcome.and(drain),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn issuer_is_unique_per_process_and_distinct_per_profile() {
        let mut a = "access".to_string();
        let mut b = a.clone();
        let mut refresh = "refresh".to_string();
        let boot = Uuid::new_v4();
        bind_instance(&mut a, boot).unwrap();
        bind_instance(&mut b, Uuid::new_v4()).unwrap();
        bind_instance(&mut refresh, boot).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, refresh);
        assert!(bind_instance(&mut "a".repeat(480), boot).is_err());
    }
}
