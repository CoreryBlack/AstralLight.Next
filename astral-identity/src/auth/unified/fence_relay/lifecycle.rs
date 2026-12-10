//! Owned lifecycle for the unified session-fence publisher.
//!
//! Local observations never prove cluster membership, backlog completion, or
//! authorization freshness. An uncertain durable outcome is not replayed.

use std::{sync::Arc, time::Duration};

use astral_mq::unified_session_fence::LapinSessionFencePublisher;
use tokio::{sync::watch, task::JoinHandle};

use super::{SessionFenceRelayError, SessionFenceRelayRunner, SessionFenceRelayTick};

const MAX_CONSECUTIVE_FAILURES: u8 = 3;
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const JOIN_DEADLINE: Duration = Duration::from_secs(35);

/// An observation of this publisher only, not platform readiness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayObservation {
    Starting,
    LastTickUnblocked,
    Degraded,
    Failed,
    Stopped,
}

#[async_trait::async_trait]
trait RelayDriver: Send + 'static {
    fn transport_connected(&self) -> bool;
    async fn tick(&mut self) -> Result<SessionFenceRelayTick, SessionFenceRelayError>;
}

struct RabbitRelayDriver {
    runner: SessionFenceRelayRunner<LapinSessionFencePublisher>,
    publisher: Arc<LapinSessionFencePublisher>,
}

#[async_trait::async_trait]
impl RelayDriver for RabbitRelayDriver {
    fn transport_connected(&self) -> bool {
        self.publisher.channel_connected()
    }

    async fn tick(&mut self) -> Result<SessionFenceRelayTick, SessionFenceRelayError> {
        self.runner.run_once().await
    }
}

struct Liveness;

impl Liveness {
    fn start() -> Self {
        metrics::gauge!("astral_unified_session_fence_relay_live").set(1.0);
        Self
    }
}

impl Drop for Liveness {
    fn drop(&mut self) {
        metrics::gauge!("astral_unified_session_fence_relay_live").set(0.0);
        metrics::gauge!("astral_unified_session_fence_relay_last_tick_unblocked").set(0.0);
    }
}

fn observe(sender: &watch::Sender<RelayObservation>, value: RelayObservation) {
    metrics::gauge!("astral_unified_session_fence_relay_last_tick_unblocked").set(
        if value == RelayObservation::LastTickUnblocked {
            1.0
        } else {
            0.0
        },
    );
    sender.send_replace(value);
}

async fn run_loop(
    mut driver: impl RelayDriver,
    mut stop: watch::Receiver<bool>,
    observation: watch::Sender<RelayObservation>,
    interval: Duration,
) -> Result<(), &'static str> {
    let _liveness = Liveness::start();
    let mut failures = 0_u8;
    loop {
        if *stop.borrow() {
            observe(&observation, RelayObservation::Stopped);
            return Ok(());
        }
        let result = if driver.transport_connected() {
            driver.tick().await
        } else {
            Err(SessionFenceRelayError::Unknown)
        };
        match result {
            Ok(report) if report.durable_blocked || report.blocked > 0 => {
                observe(&observation, RelayObservation::Failed);
                return Err("session fence requires operator reconciliation");
            }
            Ok(report) => {
                failures = 0;
                observe(
                    &observation,
                    if report.uncertain == 0 && driver.transport_connected() {
                        RelayObservation::LastTickUnblocked
                    } else {
                        RelayObservation::Degraded
                    },
                );
            }
            Err(_) => {
                failures = failures.saturating_add(1);
                observe(&observation, RelayObservation::Degraded);
                metrics::counter!("astral_unified_session_fence_relay_failure_total").increment(1);
                if failures >= MAX_CONSECUTIVE_FAILURES {
                    observe(&observation, RelayObservation::Failed);
                    return Err("session fence relay exhausted its retry budget");
                }
            }
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    observe(&observation, RelayObservation::Stopped);
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(interval) => {}
        }
    }
}

/// Keeps the loop owned on every exit path; dropping it aborts the task.
pub(crate) struct SessionFenceRelayWorker {
    stop: watch::Sender<bool>,
    observation: watch::Receiver<RelayObservation>,
    join: Option<JoinHandle<Result<(), &'static str>>>,
    terminal_error: Option<String>,
}

impl SessionFenceRelayWorker {
    pub(crate) async fn start(
        runner: SessionFenceRelayRunner<LapinSessionFencePublisher>,
        publisher: Arc<LapinSessionFencePublisher>,
    ) -> Result<Self, &'static str> {
        let mut driver = RabbitRelayDriver { runner, publisher };
        preflight(&mut driver).await?;
        Ok(Self::spawn_driver(driver, POLL_INTERVAL))
    }

    fn spawn_driver(driver: impl RelayDriver, interval: Duration) -> Self {
        let (stop, receiver) = watch::channel(false);
        let (observation, observed) = watch::channel(RelayObservation::Starting);
        let join = tokio::spawn(run_loop(driver, receiver, observation, interval));
        Self {
            stop,
            observation: observed,
            join: Some(join),
            terminal_error: None,
        }
    }

    /// A closed channel or an old successful tick is not a readiness proof.
    pub(crate) fn observation(&self) -> watch::Receiver<RelayObservation> {
        self.observation.clone()
    }

    /// Cancellation while waiting leaves the join handle owned by `self`.
    pub(crate) async fn wait_unexpected_exit(&mut self) -> String {
        let Some(join) = self.join.as_mut() else {
            return self
                .terminal_error
                .clone()
                .unwrap_or_else(|| "session fence relay owner missing".into());
        };
        let outcome = join.await;
        self.join.take();
        let reason = match outcome {
            Ok(Ok(())) => "session fence relay stopped unexpectedly".to_owned(),
            Ok(Err(reason)) => reason.to_owned(),
            Err(_) => "session fence relay task failed".to_owned(),
        };
        self.terminal_error = Some(reason.clone());
        reason
    }

    /// Stop admission only after the in-flight bounded tick finishes. A timed
    /// out or cancelled shutdown leaves durable attempts to be reconciled.
    pub(crate) async fn shutdown_join(mut self) -> Result<(), String> {
        let _ = self.stop.send(true);
        let Some(join) = self.join.as_mut() else {
            return Err(self
                .terminal_error
                .clone()
                .unwrap_or_else(|| "session fence relay owner missing".into()));
        };
        let result = match tokio::time::timeout(JOIN_DEADLINE, &mut *join).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(reason))) => Err(reason.to_owned()),
            Ok(Err(_)) => Err("session fence relay task failed".to_owned()),
            Err(_) => {
                join.abort();
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut *join).await;
                Err("session fence relay shutdown timed out; outcome unknown".to_owned())
            }
        };
        self.join.take();
        result
    }
}

async fn preflight(driver: &mut impl RelayDriver) -> Result<(), &'static str> {
    if !driver.transport_connected() {
        return Err("unified session fence publisher disconnected");
    }
    let report = driver
        .tick()
        .await
        .map_err(|_| "unified session fence preflight outcome unknown")?;
    if report.durable_blocked || report.blocked > 0 || report.uncertain > 0 {
        return Err("unified session fence preflight requires reconciliation");
    }
    if !driver.transport_connected() {
        return Err("unified session fence publisher disconnected");
    }
    Ok(())
}

impl Drop for SessionFenceRelayWorker {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

pub(crate) fn relay_enabled_from_env() -> Result<bool, &'static str> {
    match std::env::var("ASTRAL_UNIFIED_SESSION_FENCE_RELAY_ENABLED") {
        Ok(value) => parse_relay_enabled(Some(&value)),
        Err(std::env::VarError::NotPresent) => parse_relay_enabled(None),
        Err(_) => Err("ASTRAL_UNIFIED_SESSION_FENCE_RELAY_ENABLED must be true or false"),
    }
}

fn parse_relay_enabled(value: Option<&str>) -> Result<bool, &'static str> {
    match value {
        Some("true") => Ok(true),
        Some("false") | None => Ok(false),
        _ => Err("ASTRAL_UNIFIED_SESSION_FENCE_RELAY_ENABLED must be true or false"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use super::*;

    struct DisconnectedDriver {
        checks: Arc<AtomicUsize>,
    }

    #[test]
    fn relay_flag_is_strict_and_defaults_off() {
        assert_eq!(parse_relay_enabled(None), Ok(false));
        assert_eq!(parse_relay_enabled(Some("false")), Ok(false));
        assert_eq!(parse_relay_enabled(Some("true")), Ok(true));
        assert!(parse_relay_enabled(Some("TRUE")).is_err());
        assert!(parse_relay_enabled(Some(" true ")).is_err());
    }

    #[async_trait::async_trait]
    impl RelayDriver for DisconnectedDriver {
        fn transport_connected(&self) -> bool {
            self.checks.fetch_add(1, Ordering::SeqCst);
            false
        }

        async fn tick(&mut self) -> Result<SessionFenceRelayTick, SessionFenceRelayError> {
            panic!("a disconnected publisher must not dispatch");
        }
    }

    struct BlockingDriver {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl RelayDriver for BlockingDriver {
        fn transport_connected(&self) -> bool {
            true
        }

        async fn tick(&mut self) -> Result<SessionFenceRelayTick, SessionFenceRelayError> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(SessionFenceRelayTick::default())
        }
    }

    struct BlockedDriver;

    #[async_trait::async_trait]
    impl RelayDriver for BlockedDriver {
        fn transport_connected(&self) -> bool {
            true
        }

        async fn tick(&mut self) -> Result<SessionFenceRelayTick, SessionFenceRelayError> {
            Ok(SessionFenceRelayTick {
                durable_blocked: true,
                ..Default::default()
            })
        }
    }

    #[tokio::test]
    async fn disconnected_publisher_stops_after_bounded_retries() {
        let checks = Arc::new(AtomicUsize::new(0));
        let mut worker = SessionFenceRelayWorker::spawn_driver(
            DisconnectedDriver {
                checks: checks.clone(),
            },
            Duration::from_millis(1),
        );
        let observation = worker.observation();
        let reason = tokio::time::timeout(Duration::from_secs(1), worker.wait_unexpected_exit())
            .await
            .unwrap();
        assert!(reason.contains("retry budget"));
        assert_eq!(checks.load(Ordering::SeqCst), 3);
        assert_eq!(*observation.borrow(), RelayObservation::Failed);
        assert!(worker.shutdown_join().await.is_err());
    }

    #[tokio::test]
    async fn durable_blockage_stops_the_owner_without_replaying() {
        let mut worker =
            SessionFenceRelayWorker::spawn_driver(BlockedDriver, Duration::from_millis(1));
        let observation = worker.observation();
        let reason = tokio::time::timeout(Duration::from_secs(1), worker.wait_unexpected_exit())
            .await
            .unwrap();
        assert!(reason.contains("reconciliation"));
        assert_eq!(*observation.borrow(), RelayObservation::Failed);
    }

    #[tokio::test]
    async fn preflight_rejects_a_durable_blockage() {
        let error = preflight(&mut BlockedDriver).await.unwrap_err();
        assert!(error.contains("reconciliation"));
    }

    #[tokio::test]
    async fn shutdown_waits_for_the_inflight_tick() {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let worker = SessionFenceRelayWorker::spawn_driver(
            BlockingDriver {
                started: started.clone(),
                release: release.clone(),
            },
            Duration::from_millis(1),
        );
        let observation = worker.observation();
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        let mut shutdown = Box::pin(worker.shutdown_join());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut shutdown)
                .await
                .is_err()
        );
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*observation.borrow(), RelayObservation::Stopped);
    }

    #[tokio::test]
    #[ignore = "requires explicitly guarded, run-owned MySQL and RabbitMQ"]
    async fn relay_lifecycle_starts_stops_and_detects_real_broker_disconnect() {
        use std::{net::IpAddr, str::FromStr};

        use astral_db::UnifiedDatabaseAuthority;
        use lapin::{uri::AMQPUri, Connection, ConnectionProperties};
        use sqlx::{mysql::MySqlConnectOptions, mysql::MySqlPoolOptions, Row};

        assert_eq!(
            std::env::var("RUST_INTEGRATION_REQUIRED").as_deref(),
            Ok("1")
        );
        let database = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap();
        let run = std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap();
        let server = std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
        let schema_sha = std::env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap();
        assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
        assert!(!run.is_empty() && run.len() <= 64 && schema_sha.len() == 64);
        let url = std::env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap();
        assert!(!url.contains('?') && !url.contains('#'));
        let options = MySqlConnectOptions::from_str(&url).unwrap();
        assert!(
            options.get_host() == "localhost"
                || options
                    .get_host()
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        );
        assert!(options.get_socket().is_none());
        assert_eq!(options.get_database(), Some(database.as_str()));
        let pool = MySqlPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .unwrap();
        let marker = sqlx::query("SELECT CAST(@@server_uuid AS CHAR) AS server_uuid,run_id,artifact_sha256,run_state FROM unified_auth_schema_run WHERE run_id=?")
            .bind(run.as_bytes())
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(marker.try_get::<String, _>("server_uuid").unwrap(), server);
        assert_eq!(
            marker.try_get::<Vec<u8>, _>("run_id").unwrap(),
            run.as_bytes()
        );
        assert_eq!(
            hex::encode(marker.try_get::<Vec<u8>, _>("artifact_sha256").unwrap()),
            schema_sha
        );
        assert_eq!(
            marker.try_get::<Vec<u8>, _>("run_state").unwrap(),
            b"APPLIED"
        );
        let authority = UnifiedDatabaseAuthority::new(server.parse().unwrap(), database).unwrap();

        let rabbit_url = std::env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
        let uri: AMQPUri = rabbit_url.parse().unwrap();
        assert!(
            uri.authority.host == "localhost"
                || uri
                    .authority
                    .host
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        );
        let connection = Connection::connect(&rabbit_url, ConnectionProperties::default())
            .await
            .unwrap();
        let publisher = Arc::new(
            LapinSessionFencePublisher::new(connection.create_channel().await.unwrap())
                .await
                .unwrap(),
        );
        let new_runner = || {
            SessionFenceRelayRunner::new(
                pool.clone(),
                authority.clone(),
                publisher.clone(),
                b"relay-lifecycle-test".to_vec(),
                Duration::from_secs(30),
                Duration::from_secs(30),
            )
            .unwrap()
        };
        let worker = SessionFenceRelayWorker::start(new_runner(), publisher.clone())
            .await
            .unwrap();
        let mut observation = worker.observation();
        tokio::time::timeout(Duration::from_secs(30), async {
            while *observation.borrow() != RelayObservation::LastTickUnblocked {
                observation.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        worker.shutdown_join().await.unwrap();
        assert_eq!(*observation.borrow(), RelayObservation::Stopped);

        let mut worker = SessionFenceRelayWorker::start(new_runner(), publisher.clone())
            .await
            .unwrap();
        let observation = worker.observation();
        connection
            .close(200, "test disconnect".into())
            .await
            .unwrap();
        let reason = tokio::time::timeout(Duration::from_secs(30), worker.wait_unexpected_exit())
            .await
            .unwrap();
        assert!(reason.contains("retry budget"));
        assert_eq!(*observation.borrow(), RelayObservation::Failed);
        assert!(worker.shutdown_join().await.is_err());
        pool.close().await;
    }
}
