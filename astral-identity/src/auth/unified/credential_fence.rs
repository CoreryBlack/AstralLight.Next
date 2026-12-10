//! Credential-wide fence publisher and node consumer, owned as one runtime.
//! Neither message delivery nor a cached denial proves authorization.

use super::RevokedSessionSet;
use astral_db::UnifiedDatabaseAuthority;
use astral_mq::{
    config::NodeIdentity,
    unified_credential_fence::{LapinCredentialFencePublisher, LapinCredentialFenceSubscription},
};
use sqlx::MySqlPool;
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinHandle};
use uuid::Uuid;

#[path = "credential_fence/consumer.rs"]
mod consumer;
#[path = "credential_fence/relay.rs"]
mod relay;
#[path = "credential_fence/source.rs"]
mod source;

#[derive(Clone, Copy, Debug, thiserror::Error)]
enum FenceError {
    #[error("credential fence source or receipt conflicts")]
    Conflict,
    #[error("credential fence durable state needs operator reconciliation")]
    Blocked,
    #[error("credential fence durable outcome is unknown")]
    Unknown,
}

/// Owns and supervises both halves. Dropping aborts; graceful shutdown first
/// stops admission and then closes the subscription with unacknowledged work.
pub struct CredentialFenceWorker {
    stop: watch::Sender<bool>,
    join: Option<JoinHandle<Result<(), String>>>,
    terminal_error: Option<String>,
}

impl CredentialFenceWorker {
    pub async fn start(
        pool: MySqlPool,
        authority: UnifiedDatabaseAuthority,
        connection: Arc<lapin::Connection>,
        node: NodeIdentity,
        revoked: Arc<RevokedSessionSet>,
    ) -> Result<Self, String> {
        relay::preflight(&pool, &authority)
            .await
            .map_err(|error| format!("credential fence preflight failed: {error}"))?;
        let owner = format!("{}-{}", node.node(), Uuid::new_v4().simple()).into_bytes();
        if owner.len() > 255 {
            return Err("credential fence owner too long".into());
        }
        let subscription = tokio::time::timeout(
            Duration::from_secs(10),
            LapinCredentialFenceSubscription::connect(&connection, &node, 1),
        )
        .await
        .map_err(|_| "credential fence subscription timed out".to_owned())?
        .map_err(|error| format!("credential fence subscription unavailable: {error}"))?;
        let publisher_result: Result<_, String> = async {
            let channel =
                tokio::time::timeout(Duration::from_secs(10), connection.create_channel())
                    .await
                    .map_err(|_| "credential fence publisher channel timed out".to_owned())?
                    .map_err(|error| {
                        format!("credential fence publisher channel unavailable: {error}")
                    })?;
            let publisher = tokio::time::timeout(
                Duration::from_secs(10),
                LapinCredentialFencePublisher::new(channel),
            )
            .await
            .map_err(|_| "credential fence publisher timed out".to_owned())?
            .map_err(|error| format!("credential fence publisher unavailable: {error}"))?;
            Ok(Arc::new(publisher))
        }
        .await;
        let publisher = match publisher_result {
            Ok(publisher) => publisher,
            Err(error) => {
                let _ = tokio::time::timeout(Duration::from_secs(5), subscription.close()).await;
                return Err(error);
            }
        };
        let (stop, receiver) = watch::channel(false);
        let task_stop = stop.clone();
        let join = tokio::spawn(async move {
            let consume = consumer::run(
                pool.clone(),
                authority.clone(),
                node,
                revoked,
                owner.clone(),
                subscription,
                receiver.clone(),
            );
            let publish = relay::run(pool, authority, publisher, owner, receiver.clone());
            tokio::pin!(consume, publish);
            tokio::select! {
                result = &mut consume => {
                    let stopping = *receiver.borrow();
                    let _ = task_stop.send(true);
                    let other = tokio::time::timeout(Duration::from_secs(35), &mut publish).await.map_err(|_| "credential fence relay shutdown timed out; outcome unknown".to_owned())?;
                    result?; other?;
                    if stopping { Ok(()) } else { Err("credential fence consumer stopped unexpectedly".into()) }
                }
                result = &mut publish => {
                    let stopping = *receiver.borrow();
                    let _ = task_stop.send(true);
                    let other = tokio::time::timeout(Duration::from_secs(35), &mut consume).await.map_err(|_| "credential fence consumer shutdown timed out; outcome unknown".to_owned())?;
                    result?; other?;
                    if stopping { Ok(()) } else { Err("credential fence relay stopped unexpectedly".into()) }
                }
            }
        });
        Ok(Self {
            stop,
            join: Some(join),
            terminal_error: None,
        })
    }

    pub async fn wait_unexpected_exit(&mut self) -> String {
        let Some(join) = self.join.as_mut() else {
            return self
                .terminal_error
                .clone()
                .unwrap_or_else(|| "credential fence owner missing".into());
        };
        let result = join.await;
        self.join.take();
        let reason = match result {
            Ok(Ok(())) => "credential fence worker stopped unexpectedly".to_owned(),
            Ok(Err(error)) => error,
            Err(_) => "credential fence worker task failed".to_owned(),
        };
        self.terminal_error = Some(reason.clone());
        reason
    }

    pub async fn shutdown_join(mut self) -> Result<(), String> {
        let _ = self.stop.send(true);
        let Some(join) = self.join.as_mut() else {
            return Err(self
                .terminal_error
                .clone()
                .unwrap_or_else(|| "credential fence owner missing".into()));
        };
        let result = match tokio::time::timeout(Duration::from_secs(40), &mut *join).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("credential fence worker task failed".to_owned()),
            Err(_) => {
                join.abort();
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut *join).await;
                Err("credential fence shutdown timed out; outcome unknown".to_owned())
            }
        };
        self.join.take();
        result
    }
}

impl Drop for CredentialFenceWorker {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}
