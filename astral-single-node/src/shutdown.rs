//! One process signal owner. Installation errors prevent startup. A
//! closed signal stream requests a drain but is reported after cleanup.
use anyhow::{Context, Result};
use std::{future::Future, pin::Pin};
use tokio::sync::oneshot;

type Stop = Pin<Box<dyn Future<Output = ()> + Send>>;

pub(super) async fn supervised<F>(serve: impl FnOnce(Stop) -> F) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    #[cfg(unix)]
    let trigger = {
        use tokio::signal::unix::{signal, SignalKind};
        let mut interrupt = signal(SignalKind::interrupt()).context("install interrupt handler")?;
        let mut terminate =
            signal(SignalKind::terminate()).context("install termination handler")?;
        async move {
            tokio::select! {
                value=interrupt.recv()=>value.context("interrupt stream closed"),
                value=terminate.recv()=>value.context("termination stream closed"),
            }
        }
    };
    #[cfg(not(unix))]
    let trigger = async {
        tokio::signal::ctrl_c()
            .await
            .context("interrupt signal unavailable")
    };
    run(trigger, serve).await
}

async fn run<F>(
    trigger: impl Future<Output = Result<()>> + Send + 'static,
    serve: impl FnOnce(Stop) -> F,
) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    let (tx, mut rx) = oneshot::channel();
    let result = serve(Box::pin(async move {
        let _ = tx.send(trigger.await);
    }))
    .await;
    match rx.try_recv() {
        Ok(Err(signal)) => match result {
            Ok(()) => Err(signal),
            Err(e) => Err(e.context(format!("shutdown signal failed: {signal:#}"))),
        },
        _ => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn signal_failure_reaches_the_owner_after_drain_even_if_shutdown_also_fails() {
        for failure in [false, true] {
            let mut drained = false;
            let result = run(async { anyhow::bail!("signal lost") }, |shutdown| async {
                shutdown.await;
                drained = true;
                anyhow::ensure!(!failure, "drain failed");
                Ok(())
            })
            .await;
            let message = format!("{:#}", result.unwrap_err());
            assert!(drained && message.contains("signal lost"));
            assert_eq!(message.contains("drain failed"), failure);
        }
        run(async { Ok(()) }, |shutdown| async {
            shutdown.await;
            Ok(())
        })
        .await
        .unwrap();
    }
}
