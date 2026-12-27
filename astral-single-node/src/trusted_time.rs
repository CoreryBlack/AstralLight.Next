//! Cold-start gate only. No listener, WAL, database connection or recovery
//! slot is held while the kernel is converging. Every live owner rechecks time.
use anyhow::{ensure, Result};
use astral_authorization_root::memory_v1_policy_time::PolicyTime;
use std::time::Duration;
use tokio::time::{sleep_until, Instant};

const STARTUP_BUDGET: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(1);

/// Use the same synchronized kernel sample and process backstep latch as
/// production admission. A remote timestamp or service status cannot qualify.
pub fn check() -> Result<()> {
    ensure!(
        PolicyTime::sample_host().is_some(),
        "trusted kernel time unavailable"
    );
    Ok(())
}

/// This is a deployment precondition only. It issues no serving capability.
pub async fn wait() -> Result<()> {
    wait_with(STARTUP_BUDGET, RETRY, || check().is_ok()).await
}

async fn wait_with(
    budget: Duration,
    retry: Duration,
    mut ready: impl FnMut() -> bool,
) -> Result<()> {
    let start = Instant::now();
    let deadline = start + budget;
    let mut attempts = 0_u32;
    loop {
        ensure!(
            Instant::now() < deadline,
            "trusted kernel time not ready within {budget:?}"
        );
        attempts += 1;
        if ready() && Instant::now() < deadline {
            tracing::info!(
                attempts,
                elapsed_ms = start.elapsed().as_millis(),
                "trusted kernel time ready"
            );
            return Ok(());
        }
        if attempts == 1 || attempts.is_multiple_of(30) {
            tracing::warn!(
                attempts,
                "waiting for synchronized kernel time before admission"
            );
        }
        sleep_until(deadline.min(Instant::now() + retry)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployed_client_is_multisource_slew_only_and_has_no_network_listeners() {
        use std::collections::BTreeSet;
        let mut servers = BTreeSet::new();
        let mut settings = std::collections::BTreeMap::new();
        for line in include_str!("../../scripts/chrony.conf").lines() {
            let line = line.split('#').next().unwrap().trim();
            if line.is_empty() {
                continue;
            }
            let (directive, arguments) = line.split_once(' ').unwrap_or((line, ""));
            if directive == "server" {
                let (host, options) = arguments.split_once(' ').unwrap();
                assert!(servers.insert(host));
                assert_eq!(options, "iburst minpoll 6 maxpoll 8");
            } else {
                assert!(settings.insert(directive, arguments).is_none());
            }
        }
        assert_eq!(servers.len(), 4);
        for (name, value) in [
            ("minsources", "2"),
            ("maxdistance", "0.4"),
            ("maxslewrate", "500"),
            ("port", "0"),
            ("cmdport", "0"),
        ] {
            assert_eq!(settings.get(name), Some(&value));
        }
        for forbidden in [
            "makestep",
            "initstepslew",
            "local",
            "pool",
            "include",
            "confdir",
            "sourcedir",
        ] {
            assert!(!settings.contains_key(forbidden));
        }
    }

    #[tokio::test]
    async fn convergence_is_required_and_the_result_is_not_cached() {
        let mut probes = 0;
        wait_with(Duration::from_secs(2), Duration::from_millis(1), || {
            probes += 1;
            probes == 3
        })
        .await
        .unwrap();
        assert_eq!(probes, 3);
        assert!(
            wait_with(Duration::from_millis(5), Duration::from_millis(1), || false)
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn no_late_sample_or_unbounded_sleep_on_timeout() {
        let mut probes = 0;
        let outcome = wait_with(Duration::from_millis(10), RETRY, || {
            probes += 1;
            probes > 1
        })
        .await;
        assert!(outcome.is_err());
        assert_eq!(probes, 1);
    }
}
