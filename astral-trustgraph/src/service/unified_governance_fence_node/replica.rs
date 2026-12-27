//! The cold image is verified before the instance can submit JOIN.
use super::GovernanceFenceNode;
use astral_db::memory_v1_candidate_loader::{headroom, CaptureBudget};
use std::time::Duration;

impl GovernanceFenceNode {
    pub(crate) fn check_replica_owner(&self) -> anyhow::Result<()> {
        if !self.fence.requires_generation()
            || self.fence.isolate_on_qualification_loss().ok() != Some(false)
            || self.fence.is_isolated().ok() != Some(false)
        {
            anyhow::bail!("replica owner is no longer eligible");
        }
        Ok(())
    }

    /// Wait only before capture. There is no database transaction or
    /// candidate yet, and a retry can never replay an installation.
    pub(crate) async fn replica_budget(&self) -> anyhow::Result<CaptureBudget> {
        sample_budget(|| self.check_replica_owner(), headroom::capture_budget).await
    }
}

// Short-lived pressure can exhaust the immediately available pages while
// another request releases its old root. Never reuse a prior observation.
async fn sample_budget(
    mut owner: impl FnMut() -> anyhow::Result<()>,
    mut probe: impl FnMut() -> Option<CaptureBudget>,
) -> anyhow::Result<CaptureBudget> {
    let mut delays = [25, 50, 100, 200, 400].into_iter();
    loop {
        owner()?;
        if let Some(budget) = probe().filter(|b| b.max_rows > 0 && b.max_bytes > 0) {
            return Ok(budget);
        }
        let Some(delay) = delays.next() else {
            anyhow::bail!("replica memory headroom unavailable after bounded resampling");
        };
        tracing::debug!(delay_ms = delay, "waiting for replica memory headroom");
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transient_pressure_resamples_owner_and_never_reuses_zero_capacity() {
        let mut checks = 0;
        let mut samples = [
            None,
            Some(CaptureBudget {
                max_rows: 0,
                max_bytes: 1,
            }),
            Some(CaptureBudget {
                max_rows: 8,
                max_bytes: 512,
            }),
        ]
        .into_iter();
        let budget = sample_budget(
            || {
                checks += 1;
                Ok(())
            },
            || samples.next().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!((checks, budget.max_rows, budget.max_bytes), (3, 8, 512));
    }

    #[tokio::test]
    async fn ownership_loss_interrupts_resampling_before_capture() {
        let mut eligible = true;
        let mut samples = 0;
        let result = sample_budget(
            || {
                anyhow::ensure!(eligible, "isolated");
                eligible = false;
                Ok(())
            },
            || {
                samples += 1;
                None
            },
        )
        .await;
        assert_eq!(result.unwrap_err().to_string(), "isolated");
        assert_eq!(samples, 1);
    }

    #[tokio::test]
    async fn persistent_pressure_has_a_finite_budget_and_fails_closed() {
        let mut samples = 0;
        assert!(sample_budget(
            || Ok(()),
            || {
                samples += 1;
                None
            }
        )
        .await
        .is_err());
        assert_eq!(samples, 6);
    }
}
