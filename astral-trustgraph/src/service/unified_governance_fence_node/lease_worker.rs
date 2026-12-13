//! Bound the candidate renewal task to one owned node subscription.
//!
//! This task never opens isolation or proves deployment readiness.

use super::{
    GovernanceFenceNode, GovernanceFenceNodeError, GovernanceFenceNodeOwnership,
    GovernanceFenceNodeWorker, NodeSubscriptionObservation,
};
use astral_db::unified_governance_fence::SessionFenceVerifier;
use policy_engine::unified_request_fence::{
    LocalRequestFence, LocalServiceLeaseEpoch, MAX_LOCAL_SERVICE_LEASE,
};
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinHandle};

const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseWorkerObservation {
    Renewing,
    Maintaining,
    Failed,
    Stopped,
}

#[async_trait::async_trait]
trait Renewal: Send + 'static {
    async fn renew(&mut self) -> Result<(), ()>;
}
#[cfg(any(test, feature = "test-support"))]
struct NodeRenewal {
    node: Arc<GovernanceFenceNode>,
    epoch: LocalServiceLeaseEpoch,
    valid_for: Duration,
    timeout: Duration,
}
struct OwnedNodeRenewal {
    node: Arc<GovernanceFenceNode>,
    ownership: Arc<GovernanceFenceNodeOwnership>,
    session: SessionFenceVerifier,
    epoch: LocalServiceLeaseEpoch,
    valid_for: Duration,
    timeout: Duration,
}
#[cfg(any(test, feature = "test-support"))]
#[async_trait::async_trait]
impl Renewal for NodeRenewal {
    async fn renew(&mut self) -> Result<(), ()> {
        self.node
            .renew_candidate_service_lease(&self.epoch, self.valid_for, self.timeout)
            .await
            .map_err(|_| ())
    }
}
#[async_trait::async_trait]
impl Renewal for OwnedNodeRenewal {
    async fn renew(&mut self) -> Result<(), ()> {
        self.node
            .renew_owned_mixed_candidate_service_lease(
                &self.ownership,
                &self.session,
                &self.epoch,
                self.valid_for,
                self.timeout,
            )
            .await
            .map_err(|_| ())
    }
}

fn consuming(observation: &watch::Receiver<NodeSubscriptionObservation>) -> bool {
    let state = *observation.borrow();
    state == NodeSubscriptionObservation::Consuming && observation.has_changed().is_ok()
}

fn consuming_and_mark(observation: &mut watch::Receiver<NodeSubscriptionObservation>) -> bool {
    let state = *observation.borrow_and_update();
    state == NodeSubscriptionObservation::Consuming && observation.has_changed().is_ok()
}

struct IsolationGuard {
    fence: Arc<LocalRequestFence>,
    observation: watch::Sender<LeaseWorkerObservation>,
    finished: bool,
}

struct UnsettledStart {
    fence: Arc<LocalRequestFence>,
    complete: bool,
}
impl Drop for UnsettledStart {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.fence.isolate();
        }
    }
}
impl Drop for IsolationGuard {
    fn drop(&mut self) {
        let _ = self.fence.isolate();
        if !self.finished {
            self.observation
                .send_replace(LeaseWorkerObservation::Failed);
        }
        metrics::gauge!("astral_unified_node_lease_worker_live").set(0.0);
    }
}

async fn run<R: Renewal>(
    mut renewal: R,
    fence: Arc<LocalRequestFence>,
    mut subscription: watch::Receiver<NodeSubscriptionObservation>,
    mut stop: watch::Receiver<bool>,
    observation: watch::Sender<LeaseWorkerObservation>,
    interval: Duration,
) -> Result<(), ()> {
    let mut guard = IsolationGuard {
        fence: Arc::clone(&fence),
        observation: observation.clone(),
        finished: false,
    };
    metrics::gauge!("astral_unified_node_lease_worker_live").set(1.0);
    let outcome = run_loop(
        &mut renewal,
        &mut subscription,
        &mut stop,
        &observation,
        interval,
    )
    .await;
    let _ = fence.isolate();
    observation.send_replace(if outcome.is_ok() {
        LeaseWorkerObservation::Stopped
    } else {
        LeaseWorkerObservation::Failed
    });
    guard.finished = true;
    outcome
}

async fn run_loop<R: Renewal>(
    renewal: &mut R,
    subscription: &mut watch::Receiver<NodeSubscriptionObservation>,
    stop: &mut watch::Receiver<bool>,
    observation: &watch::Sender<LeaseWorkerObservation>,
    interval: Duration,
) -> Result<(), ()> {
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        if !consuming_and_mark(subscription) {
            return Err(());
        }
        observation.send_replace(LeaseWorkerObservation::Renewing);
        let attempt = renewal.renew();
        tokio::pin!(attempt);
        loop {
            tokio::select! {
                biased;
                changed = stop.changed() => if changed.is_err() || *stop.borrow() { return Ok(()); },
                result = &mut attempt => { result?; if !consuming_and_mark(subscription) { return Err(()); } break; },
                changed = subscription.changed() => {
                    if changed.is_err() || !consuming_and_mark(subscription) { return Err(()); }
                },
            }
        }
        observation.send_replace(LeaseWorkerObservation::Maintaining);
        let delay = tokio::time::sleep(interval);
        tokio::pin!(delay);
        loop {
            tokio::select! {
                biased;
                changed = stop.changed() => if changed.is_err() || *stop.borrow() { return Ok(()); },
                _ = &mut delay => break,
                changed = subscription.changed() => {
                    if changed.is_err() || !consuming_and_mark(subscription) { return Err(()); }
                },
            }
        }
    }
}

/// Owns one bounded renewal task. Stopping or dropping it isolates the fence.
pub struct GovernanceFenceLeaseWorker {
    fence: Arc<LocalRequestFence>,
    stop: watch::Sender<bool>,
    observation: watch::Receiver<LeaseWorkerObservation>,
    join: Option<JoinHandle<Result<(), ()>>>,
}
impl GovernanceFenceLeaseWorker {
    /// Use the session-bound ownership check for every renewal. Recovery must
    /// separately establish the initial deadline, content, membership and
    /// request coverage under the same owner before calling this method.
    pub async fn start_owned(
        node: Arc<GovernanceFenceNode>,
        ownership: Arc<GovernanceFenceNodeOwnership>,
        session: &SessionFenceVerifier,
        subscription: &GovernanceFenceNodeWorker,
        valid_for: Duration,
        timeout: Duration,
        interval: Duration,
    ) -> Result<Self, GovernanceFenceNodeError> {
        if !session.matches_membership(node.membership())
            || !subscription.belongs_to(&node)
            || valid_for > MAX_LOCAL_SERVICE_LEASE
            || valid_for < Duration::from_secs(1)
            || interval < Duration::from_millis(100)
            || interval > Duration::from_secs(1)
            || timeout.is_zero()
            || timeout
                .checked_add(interval)
                .is_none_or(|budget| budget >= valid_for)
        {
            return Err(GovernanceFenceNodeError::Invalid);
        }
        let mut guard = UnsettledStart {
            fence: Arc::clone(&node.fence),
            complete: false,
        };
        let mut subscription_state = subscription.observation();
        // The subscription observes release on its next health check. Do not
        // admit traffic before the same live consumer reports readiness.
        tokio::time::timeout(
            timeout,
            subscription_state
                .wait_for(|state| *state != NodeSubscriptionObservation::WaitingRecovery),
        )
        .await
        .map_err(|_| GovernanceFenceNodeError::Unknown)?
        .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        if !consuming(&subscription_state) {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        tokio::time::timeout(timeout, ownership.check(&node))
            .await
            .map_err(|_| GovernanceFenceNodeError::Unknown)??;
        if !consuming(&subscription_state) || !subscription.belongs_to(&node) {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        let epoch = node
            .fence
            .service_lease_epoch()
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        let fence = Arc::clone(&node.fence);
        let worker = Self::spawn(
            fence,
            OwnedNodeRenewal {
                node,
                ownership,
                session: session.clone(),
                epoch,
                valid_for,
                timeout,
            },
            subscription_state,
            interval,
        );
        guard.complete = true;
        Ok(worker)
    }

    /// Test-only worker without a session ownership proof. Start only against
    /// the exact live subscription for this node, after a
    /// separate recovery owner established local service. No restart or retry
    /// follows an unknown renewal; the node stays isolated for reconciliation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn start(
        node: Arc<GovernanceFenceNode>,
        subscription: &GovernanceFenceNodeWorker,
        valid_for: Duration,
        timeout: Duration,
        interval: Duration,
    ) -> Result<Self, GovernanceFenceNodeError> {
        if !subscription.belongs_to(&node)
            || valid_for > MAX_LOCAL_SERVICE_LEASE
            || valid_for < Duration::from_secs(1)
            || interval < Duration::from_millis(100)
            || interval > Duration::from_secs(1)
            || timeout.is_zero()
            || timeout
                .checked_add(interval)
                .is_none_or(|budget| budget >= valid_for)
        {
            return Err(GovernanceFenceNodeError::Invalid);
        }
        let subscription_state = subscription.observation();
        if !consuming(&subscription_state) {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        let epoch = node
            .fence
            .service_lease_epoch()
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        let fence = Arc::clone(&node.fence);
        Ok(Self::spawn(
            fence,
            NodeRenewal {
                node,
                epoch,
                valid_for,
                timeout,
            },
            subscription_state,
            interval,
        ))
    }
    fn spawn<R: Renewal>(
        fence: Arc<LocalRequestFence>,
        renewal: R,
        subscription: watch::Receiver<NodeSubscriptionObservation>,
        interval: Duration,
    ) -> Self {
        let (stop, stop_rx) = watch::channel(false);
        let (sender, observation) = watch::channel(LeaseWorkerObservation::Renewing);
        let join = tokio::spawn(run(
            renewal,
            Arc::clone(&fence),
            subscription,
            stop_rx,
            sender,
            interval,
        ));
        Self {
            fence,
            stop,
            observation,
            join: Some(join),
        }
    }
    pub fn observation(&self) -> watch::Receiver<LeaseWorkerObservation> {
        self.observation.clone()
    }
    pub async fn shutdown(mut self) -> Result<(), GovernanceFenceNodeError> {
        let _ = self.stop.send(true);
        self.fence
            .isolate()
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        let join = self
            .join
            .as_mut()
            .ok_or(GovernanceFenceNodeError::Unknown)?;
        let outcome = tokio::time::timeout(CLOSE_TIMEOUT, &mut *join).await;
        if outcome.is_err() {
            join.abort();
        }
        let result = match outcome {
            Ok(Ok(Ok(()))) => Ok(()),
            _ => Err(GovernanceFenceNodeError::Unknown),
        };
        self.join.take();
        result
    }
}
impl Drop for GovernanceFenceLeaseWorker {
    fn drop(&mut self) {
        let _ = self.fence.isolate();
        let _ = self.stop.send(true);
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

#[cfg(test)]
mod tests;
