//! Own the broker subscription and isolate the local node on loss of ownership.

use std::{
    num::NonZeroU64,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use astral_types::unified_authorization::AuthorizationId;

use astral_db::unified_content_mirror::{ContentMirrorLimits, ContentPublicationBudget};
use astral_db::unified_governance_fence::SessionFenceVerifier;
use astral_mq::{
    config::NodeIdentity,
    unified_governance_fence::{
        GovernanceFenceBrokerDelivery, GovernanceFenceNoticePhase,
        LapinGovernanceFenceSubscription, UnifiedGovernanceFenceNotice,
    },
    unified_session_barrier::{SessionBarrierNoticePhase, UnifiedSessionBarrierNotice},
};
use policy_engine::unified_request_fence::LocalRequestFence;
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

use super::{GovernanceFenceNode, GovernanceFenceNodeError, PendingPublishedDelivery};
use crate::service::unified_bootstrap_authority::UnifiedBootstrapSelfAuthority;

const HEALTH_INTERVAL: Duration = Duration::from_millis(250);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_CONTENT_BYTES: usize = 512 * 1024 * 1024;
const MAX_PENDING_CONTENT_ROWS: usize = 1_000_000;

/// Consumer observation only; none of these states proves node readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeSubscriptionObservation {
    WaitingRecovery,
    Consuming,
    Failed,
    Stopped,
}

trait Health: Clone + Send + Sync + 'static {
    fn connected(&self) -> bool;
}
#[derive(Clone)]
struct RabbitHealth {
    channel: lapin::ChannelStatus,
    connection: lapin::ConnectionStatus,
}
impl Health for RabbitHealth {
    fn connected(&self) -> bool {
        self.channel.connected() && self.connection.connected()
    }
}

#[async_trait::async_trait]
trait Driver: Send + 'static {
    type Delivery: Send;
    async fn next(&mut self) -> Result<Option<Self::Delivery>, ()>;
    async fn handle(&mut self, delivery: Self::Delivery, timeout: Duration) -> Result<(), ()>;
    async fn close(&mut self) -> Result<(), ()>;
}

struct RabbitDriver {
    subscription: Option<LapinGovernanceFenceSubscription>,
    node: Arc<GovernanceFenceNode>,
    session: Option<SessionFenceVerifier>,
    session_publication: Option<SessionPublicationHandoff>,
    publication: Option<PublicationHandoff>,
}
struct PublicationHandoff {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    limits: ContentMirrorLimits,
    budget: ContentPublicationBudget,
    sender: mpsc::Sender<PendingPublishedDelivery>,
}
struct SessionPublicationHandoff {
    authority: Arc<UnifiedBootstrapSelfAuthority>,
    limits: ContentMirrorLimits,
    budget: ContentPublicationBudget,
}
#[async_trait::async_trait]
impl Driver for RabbitDriver {
    type Delivery = GovernanceFenceBrokerDelivery;
    async fn next(&mut self) -> Result<Option<Self::Delivery>, ()> {
        match self.subscription.as_mut().ok_or(())?.next_delivery().await {
            Some(Ok(delivery)) => Ok(Some(delivery)),
            Some(Err(_)) => Err(()),
            None => Ok(None),
        }
    }
    async fn handle(&mut self, delivery: Self::Delivery, timeout: Duration) -> Result<(), ()> {
        if let Ok(notice) = UnifiedSessionBarrierNotice::decode(delivery.bytes()) {
            if notice.payload().phase != SessionBarrierNoticePhase::Prepare {
                return Err(());
            }
            let Some(session) = self.session.as_ref() else {
                return Err(());
            };
            let started = std::time::Instant::now();
            let result = match notice.payload().phase {
                SessionBarrierNoticePhase::Prepare => {
                    self.node
                        .consume_session_prepare_delivery(session, delivery, timeout)
                        .await
                }
                SessionBarrierNoticePhase::Published => {
                    let handoff = self.session_publication.as_ref().ok_or(())?;
                    let bounds =
                        crate::service::unified_bootstrap_authority::FenceContentBounds::new(
                            handoff.limits,
                            handoff.budget,
                        );
                    self.node
                        .consume_session_published_delivery(
                            Arc::clone(&handoff.authority),
                            session,
                            delivery,
                            bounds,
                            timeout,
                        )
                        .await
                }
                SessionBarrierNoticePhase::Abort => Err(GovernanceFenceNodeError::Unknown),
            };
            metrics::histogram!("astral_unified_session_prepare_delivery_seconds")
                .record(started.elapsed().as_secs_f64());
            metrics::counter!("astral_unified_session_prepare_delivery_total", "outcome" => if result.is_ok() { "fenced" } else { "unavailable" }).increment(1);
            return result.map_err(|_| ());
        }
        if UnifiedGovernanceFenceNotice::decode(delivery.bytes())
            .is_ok_and(|notice| notice.payload().phase == GovernanceFenceNoticePhase::Published)
        {
            let started = std::time::Instant::now();
            let result = async {
                let handoff = self.publication.as_ref().ok_or(())?;
                let pending = self
                    .node
                    .begin_published_delivery(
                        Arc::clone(&handoff.authority),
                        delivery,
                        handoff.limits,
                        handoff.budget,
                        timeout,
                    )
                    .await
                    .map_err(|_| ())?;
                handoff.sender.try_send(pending).map_err(|_| ())
            }
            .await;
            metrics::histogram!("astral_unified_governance_published_handoff_seconds")
                .record(started.elapsed().as_secs_f64());
            metrics::counter!("astral_unified_governance_published_handoff_total", "outcome" => if result.is_ok() { "pending" } else { "unavailable" }).increment(1);
            return result;
        }
        self.node
            .consume_prepare_delivery(delivery, timeout)
            .await
            .map_err(|_| ())
    }
    async fn close(&mut self) -> Result<(), ()> {
        match self.subscription.take() {
            Some(subscription) => subscription.close().await.map_err(|_| ()),
            None => Ok(()),
        }
    }
}

/// Even panic, cancellation or task abort invokes this synchronous fail-closed
/// transition. An unavailable fence writer already blocks its readers.
struct IsolationGuard {
    fence: Arc<LocalRequestFence>,
    observation: watch::Sender<NodeSubscriptionObservation>,
    finished: bool,
}
impl Drop for IsolationGuard {
    fn drop(&mut self) {
        let _ = self.fence.isolate();
        if !self.finished {
            self.observation
                .send_replace(NodeSubscriptionObservation::Failed);
        }
        metrics::gauge!("astral_unified_governance_node_consumer_live").set(0.0);
    }
}

async fn run<D: Driver, H: Health>(
    mut driver: D,
    health: H,
    fence: Arc<LocalRequestFence>,
    mut stop: watch::Receiver<bool>,
    observation: watch::Sender<NodeSubscriptionObservation>,
    message_timeout: Duration,
) -> Result<(), ()> {
    let mut guard = IsolationGuard {
        fence: Arc::clone(&fence),
        observation: observation.clone(),
        finished: false,
    };
    metrics::gauge!("astral_unified_governance_node_consumer_live").set(1.0);
    let outcome = run_loop(
        &mut driver,
        &health,
        &fence,
        &mut stop,
        &observation,
        message_timeout,
    )
    .await;
    // Isolation precedes broker close and any potentially slow teardown.
    let _ = fence.isolate();
    observation.send_replace(if outcome.is_ok() {
        NodeSubscriptionObservation::Stopped
    } else {
        NodeSubscriptionObservation::Failed
    });
    let closed = tokio::time::timeout(CLOSE_TIMEOUT, driver.close()).await;
    if !matches!(closed, Ok(Ok(()))) {
        return Err(());
    }
    guard.finished = true;
    outcome
}

async fn run_loop<D: Driver, H: Health>(
    driver: &mut D,
    health: &H,
    fence: &LocalRequestFence,
    stop: &mut watch::Receiver<bool>,
    observation: &watch::Sender<NodeSubscriptionObservation>,
    message_timeout: Duration,
) -> Result<(), ()> {
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        if !health.connected() {
            return Err(());
        }
        fence.isolate_if_service_lease_expired().map_err(|_| ())?;
        if fence.is_isolated().map_err(|_| ())? {
            observation.send_replace(NodeSubscriptionObservation::WaitingRecovery);
            tokio::select! {
                changed = stop.changed() => if changed.is_err() || *stop.borrow() { return Ok(()); },
                _ = tokio::time::sleep(HEALTH_INTERVAL) => {},
            }
            continue;
        }
        observation.send_replace(NodeSubscriptionObservation::Consuming);
        let delivery = tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { return Ok(()); }
                continue;
            },
            _ = tokio::time::sleep(HEALTH_INTERVAL) => continue,
            result = driver.next() => result?.ok_or(())?,
        };
        if !health.connected()
            || fence.isolate_if_service_lease_expired().map_err(|_| ())?
            || fence.is_isolated().map_err(|_| ())?
        {
            return Err(());
        }
        let handling = driver.handle(delivery, message_timeout);
        tokio::pin!(handling);
        loop {
            tokio::select! {
                changed = stop.changed() => if changed.is_err() || *stop.borrow() { return Ok(()); },
                _ = tokio::time::sleep(HEALTH_INTERVAL) => {
                    if !health.connected()
                        || fence.isolate_if_service_lease_expired().map_err(|_| ())?
                        || fence.is_isolated().map_err(|_| ())?
                    {
                        return Err(());
                    }
                },
                result = &mut handling => {
                    result?;
                    if !health.connected()
                        || fence.isolate_if_service_lease_expired().map_err(|_| ())?
                        || fence.is_isolated().map_err(|_| ())?
                    {
                        return Err(());
                    }
                    break;
                },
            }
        }
    }
}

/// Owns exactly one consumer task. Merely connecting never clears isolation;
/// a separate recovery owner must first prove local/database consistency.
impl GovernanceFenceNode {
    pub fn node_id(&self) -> AuthorizationId {
        self.node
    }
    pub(crate) fn membership(&self) -> &astral_types::unified_authorization::FenceMembership {
        &self.membership
    }
    pub(crate) fn incarnation(&self) -> AuthorizationId {
        self.incarnation
    }
    pub(crate) fn fence_isolate(&self) -> Result<(), GovernanceFenceNodeError> {
        self.fence
            .isolate()
            .map_err(|_| GovernanceFenceNodeError::Unknown)
    }
    pub(crate) fn fence_requires_service_lease(&self) -> bool {
        self.fence.requires_service_lease()
    }
    pub(crate) fn fence_service_lease_epoch(
        &self,
    ) -> Result<
        policy_engine::unified_request_fence::LocalServiceLeaseEpoch,
        GovernanceFenceNodeError,
    > {
        self.fence
            .service_lease_epoch()
            .map_err(|_| GovernanceFenceNodeError::Unknown)
    }
    pub(crate) fn runtime_generation(&self) -> NonZeroU64 {
        let generation = self.runtime_generation.load(Ordering::Acquire);
        NonZeroU64::new(generation).expect("fence node generation is never zero")
    }
    pub(crate) fn advance_runtime_generation(
        &self,
        next: u64,
    ) -> Result<(), GovernanceFenceNodeError> {
        if next == 0
            || self
                .runtime_generation
                .load(Ordering::Acquire)
                .checked_add(1)
                != Some(next)
        {
            return Err(GovernanceFenceNodeError::Unknown);
        }
        self.runtime_generation.store(next, Ordering::Release);
        Ok(())
    }
}

pub struct GovernanceFenceNodeWorker {
    fence: Arc<LocalRequestFence>,
    node_owner: Option<Arc<()>>,
    stop: watch::Sender<bool>,
    observation: watch::Receiver<NodeSubscriptionObservation>,
    join: Option<JoinHandle<Result<(), ()>>>,
}

pub struct FullSessionWorkerConfig<'a> {
    pub node: Arc<GovernanceFenceNode>,
    pub session: SessionFenceVerifier,
    pub authority: Arc<UnifiedBootstrapSelfAuthority>,
    pub connection: &'a lapin::Connection,
    pub identity: &'a NodeIdentity,
    pub prefetch: u16,
    pub timeout: Duration,
    pub limits: ContentMirrorLimits,
    pub budget: ContentPublicationBudget,
}

struct GovernanceWorkerStart<'a> {
    node: Arc<GovernanceFenceNode>,
    session: Option<SessionFenceVerifier>,
    session_publication: Option<SessionPublicationHandoff>,
    connection: &'a lapin::Connection,
    identity: &'a NodeIdentity,
    prefetch: u16,
    timeout: Duration,
    publication: Option<PublicationHandoff>,
}

impl GovernanceFenceNodeWorker {
    pub async fn start(
        node: Arc<GovernanceFenceNode>,
        connection: &lapin::Connection,
        identity: &NodeIdentity,
        prefetch: u16,
        timeout: Duration,
    ) -> Result<Self, GovernanceFenceNodeError> {
        Self::start_inner(GovernanceWorkerStart {
            node,
            session: None,
            session_publication: None,
            connection,
            identity,
            prefetch,
            timeout,
            publication: None,
        })
        .await
    }

    /// Start a bounded candidate-publication handoff. PUBLISHED deliveries
    /// remain unacknowledged until a future durable application owner handles
    /// them. Dropping a handed-off delivery isolates the node.
    /// Start the same subscription with the pinned Identity session verifier.
    /// Published session notices remain unsettled until the content owner is
    /// wired into this worker; they therefore fail closed for recovery.
    pub async fn start_with_session_fence(
        node: Arc<GovernanceFenceNode>,
        session: SessionFenceVerifier,
        connection: &lapin::Connection,
        identity: &NodeIdentity,
        prefetch: u16,
        timeout: Duration,
    ) -> Result<Self, GovernanceFenceNodeError> {
        Self::start_inner(GovernanceWorkerStart {
            node,
            session: Some(session),
            session_publication: None,
            connection,
            identity,
            prefetch,
            timeout,
            publication: None,
        })
        .await
    }

    /// Start the complete session lifecycle consumer. Both PREPARE and
    /// PUBLISHED deliveries settle only after durable database reconciliation.
    pub async fn start_with_full_session_fence(
        config: FullSessionWorkerConfig<'_>,
    ) -> Result<Self, GovernanceFenceNodeError> {
        let FullSessionWorkerConfig {
            node,
            session,
            authority,
            connection,
            identity,
            prefetch,
            timeout,
            limits,
            budget,
        } = config;
        if !node.matches_content_owner(&authority) {
            return Err(GovernanceFenceNodeError::Invalid);
        }
        Self::start_inner(GovernanceWorkerStart {
            node,
            session: Some(session),
            session_publication: Some(SessionPublicationHandoff {
                authority,
                limits,
                budget,
            }),
            connection,
            identity,
            prefetch,
            timeout,
            publication: None,
        })
        .await
    }

    pub async fn start_with_candidate_publication(
        node: Arc<GovernanceFenceNode>,
        authority: Arc<UnifiedBootstrapSelfAuthority>,
        connection: &lapin::Connection,
        identity: &NodeIdentity,
        prefetch: u16,
        timeout: Duration,
        bounds: crate::service::unified_bootstrap_authority::FenceContentBounds,
    ) -> Result<(Self, mpsc::Receiver<PendingPublishedDelivery>), GovernanceFenceNodeError> {
        let limits = bounds.limits;
        let budget = bounds.publication;
        if !(1..=64).contains(&prefetch)
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
            || timeout > authority.published_content_timeout()
            || usize::from(prefetch)
                .checked_mul(limits.max_bytes())
                .is_none_or(|total| total > MAX_PENDING_CONTENT_BYTES)
            || usize::from(prefetch)
                .checked_mul(limits.max_rows())
                .is_none_or(|total| total > MAX_PENDING_CONTENT_ROWS)
            || !node.matches_content_owner(&authority)
        {
            return Err(GovernanceFenceNodeError::Invalid);
        }
        let (sender, receiver) = mpsc::channel(usize::from(prefetch));
        let publication = PublicationHandoff {
            authority,
            limits,
            budget,
            sender,
        };
        let worker = Self::start_inner(GovernanceWorkerStart {
            node,
            session: None,
            session_publication: None,
            connection,
            identity,
            prefetch,
            timeout,
            publication: Some(publication),
        })
        .await?;
        Ok((worker, receiver))
    }

    async fn start_inner(
        config: GovernanceWorkerStart<'_>,
    ) -> Result<Self, GovernanceFenceNodeError> {
        let GovernanceWorkerStart {
            node,
            session,
            session_publication,
            connection,
            identity,
            prefetch,
            timeout,
            publication,
        } = config;
        super::validate_timeout(timeout)?;
        node.fence
            .isolate()
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        let subscription = tokio::time::timeout(
            timeout,
            LapinGovernanceFenceSubscription::connect(connection, identity, prefetch),
        )
        .await
        .map_err(|_| GovernanceFenceNodeError::Unknown)?
        .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        let health = RabbitHealth {
            channel: subscription.channel_status(),
            connection: connection.status().clone(),
        };
        if !health.connected() {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, subscription.close()).await;
            return Err(GovernanceFenceNodeError::Unknown);
        }
        // Invalidate any checkpoint acquired while the subscription was opening.
        if node.fence.isolate().is_err() {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, subscription.close()).await;
            return Err(GovernanceFenceNodeError::Unknown);
        }
        let fence = Arc::clone(&node.fence);
        let node_owner = Arc::clone(&node.owner);
        let driver = RabbitDriver {
            subscription: Some(subscription),
            node,
            session,
            session_publication,
            publication,
        };
        Ok(Self::spawn(
            fence,
            Some(node_owner),
            driver,
            health,
            timeout,
        ))
    }

    fn spawn<D: Driver, H: Health>(
        fence: Arc<LocalRequestFence>,
        node_owner: Option<Arc<()>>,
        driver: D,
        health: H,
        message_timeout: Duration,
    ) -> Self {
        let (stop, receiver) = watch::channel(false);
        let (sender, observation) = watch::channel(NodeSubscriptionObservation::WaitingRecovery);
        let join = tokio::spawn(run(
            driver,
            health,
            Arc::clone(&fence),
            receiver,
            sender,
            message_timeout,
        ));
        Self {
            fence,
            node_owner,
            stop,
            observation,
            join: Some(join),
        }
    }

    pub fn observation(&self) -> watch::Receiver<NodeSubscriptionObservation> {
        self.observation.clone()
    }

    pub(super) fn belongs_to(&self, node: &GovernanceFenceNode) -> bool {
        Arc::ptr_eq(&self.fence, &node.fence)
            && self
                .node_owner
                .as_ref()
                .is_some_and(|owner| Arc::ptr_eq(owner, &node.owner))
            && self.join.as_ref().is_some_and(|join| !join.is_finished())
    }

    /// Stop admissions synchronously, then wait for the consumer to close.
    /// Timeout or cancellation never reopens the fence.
    pub async fn shutdown(mut self) -> Result<(), GovernanceFenceNodeError> {
        self.fence
            .isolate()
            .map_err(|_| GovernanceFenceNodeError::Unknown)?;
        let _ = self.stop.send(true);
        let join = self
            .join
            .as_mut()
            .ok_or(GovernanceFenceNodeError::Unknown)?;
        let outcome =
            tokio::time::timeout(CLOSE_TIMEOUT + Duration::from_secs(1), &mut *join).await;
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

impl Drop for GovernanceFenceNodeWorker {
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
