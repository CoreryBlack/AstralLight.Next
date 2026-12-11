use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{mpsc, Notify};

#[derive(Clone)]
struct FakeHealth(Arc<AtomicBool>);
impl Health for FakeHealth {
    fn connected(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

struct FakeDriver {
    rx: mpsc::Receiver<()>,
    handling: Arc<Notify>,
    closed: Arc<AtomicBool>,
    fence: Arc<LocalRequestFence>,
}
#[async_trait::async_trait]
impl Driver for FakeDriver {
    type Delivery = ();
    async fn next(&mut self) -> Result<Option<()>, ()> {
        Ok(self.rx.recv().await)
    }
    async fn handle(&mut self, _: (), _: Duration) -> Result<(), ()> {
        self.handling.notify_one();
        std::future::pending().await
    }
    async fn close(&mut self) -> Result<(), ()> {
        assert_eq!(self.fence.is_isolated(), Ok(true));
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

async fn wait_for(
    observation: &mut watch::Receiver<NodeSubscriptionObservation>,
    expected: NodeSubscriptionObservation,
) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if *observation.borrow_and_update() == expected {
                break;
            }
            observation.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
}

fn fixture() -> (
    Arc<LocalRequestFence>,
    FakeHealth,
    FakeDriver,
    mpsc::Sender<()>,
    Arc<Notify>,
    Arc<AtomicBool>,
) {
    let fence = Arc::new(LocalRequestFence::new(8, 8).unwrap());
    let health = FakeHealth(Arc::new(AtomicBool::new(true)));
    let (tx, rx) = mpsc::channel(1);
    let handling = Arc::new(Notify::new());
    let closed = Arc::new(AtomicBool::new(false));
    let driver = FakeDriver {
        rx,
        handling: Arc::clone(&handling),
        closed: Arc::clone(&closed),
        fence: Arc::clone(&fence),
    };
    (fence, health, driver, tx, handling, closed)
}

#[tokio::test]
async fn subscription_stays_isolated_until_external_recovery_and_detects_disconnect() {
    let (fence, health, driver, tx, handling, closed) = fixture();
    let worker = GovernanceFenceNodeWorker::spawn(
        Arc::clone(&fence),
        None,
        driver,
        health.clone(),
        Duration::from_secs(2),
    );
    let mut observation = worker.observation();
    wait_for(
        &mut observation,
        NodeSubscriptionObservation::WaitingRecovery,
    )
    .await;
    tx.send(()).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(400), handling.notified())
            .await
            .is_err()
    );
    assert!(fence.is_isolated().unwrap());
    health.0.store(false, Ordering::Release);
    wait_for(&mut observation, NodeSubscriptionObservation::Failed).await;
    assert!(worker.shutdown().await.is_err());
    assert!(closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn disconnect_during_processing_isolates_before_consumer_closes() {
    let (fence, health, driver, tx, handling, closed) = fixture();
    let worker = GovernanceFenceNodeWorker::spawn(
        Arc::clone(&fence),
        None,
        driver,
        health.clone(),
        Duration::from_secs(2),
    );
    let mut observation = worker.observation();
    assert!(fence.is_isolated().unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    // Test fixture only; production recovery must prove content first.
    fence.record_externally_reconciled(&checkpoint).unwrap();
    wait_for(&mut observation, NodeSubscriptionObservation::Consuming).await;
    tx.send(()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), handling.notified())
        .await
        .unwrap();
    health.0.store(false, Ordering::Release);
    wait_for(&mut observation, NodeSubscriptionObservation::Failed).await;
    assert!(fence.is_isolated().unwrap());
    assert!(worker.shutdown().await.is_err());
    assert!(closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn external_isolation_cancels_a_pending_delivery() {
    let (fence, health, driver, tx, handling, closed) = fixture();
    let worker = GovernanceFenceNodeWorker::spawn(
        Arc::clone(&fence),
        None,
        driver,
        health,
        Duration::from_secs(2),
    );
    let mut observation = worker.observation();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    wait_for(&mut observation, NodeSubscriptionObservation::Consuming).await;
    tx.send(()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), handling.notified())
        .await
        .unwrap();
    fence.isolate().unwrap();
    wait_for(&mut observation, NodeSubscriptionObservation::Failed).await;
    assert!(fence.is_isolated().unwrap());
    assert!(worker.shutdown().await.is_err());
    assert!(closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn shutdown_cancels_a_pending_delivery_and_keeps_node_isolated() {
    let (fence, health, driver, tx, handling, closed) = fixture();
    let worker = GovernanceFenceNodeWorker::spawn(
        Arc::clone(&fence),
        None,
        driver,
        health,
        Duration::from_secs(2),
    );
    let mut observation = worker.observation();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    wait_for(&mut observation, NodeSubscriptionObservation::Consuming).await;
    tx.send(()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), handling.notified())
        .await
        .unwrap();
    worker.shutdown().await.unwrap();
    assert!(fence.is_isolated().unwrap());
    assert!(closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn dropping_owner_immediately_isolates_local_requests() {
    let (fence, health, driver, _tx, _handling, _closed) = fixture();
    let worker = GovernanceFenceNodeWorker::spawn(
        Arc::clone(&fence),
        None,
        driver,
        health,
        Duration::from_secs(2),
    );
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    drop(worker);
    assert!(fence.is_isolated().unwrap());
}

#[tokio::test]
async fn expired_service_lease_isolates_even_while_delivery_is_pending() {
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(8, 8).unwrap());
    let health = FakeHealth(Arc::new(AtomicBool::new(true)));
    let (tx, rx) = mpsc::channel(1);
    let handling = Arc::new(Notify::new());
    let closed = Arc::new(AtomicBool::new(false));
    let driver = FakeDriver {
        rx,
        handling: Arc::clone(&handling),
        closed: Arc::clone(&closed),
        fence: Arc::clone(&fence),
    };
    let worker = GovernanceFenceNodeWorker::spawn(
        Arc::clone(&fence),
        None,
        driver,
        health,
        Duration::from_secs(2),
    );
    let mut observation = worker.observation();
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence
        .install_recovery_service_lease(
            &checkpoint,
            std::time::Instant::now(),
            Duration::from_secs(1),
        )
        .unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    wait_for(&mut observation, NodeSubscriptionObservation::Consuming).await;
    tx.send(()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), handling.notified())
        .await
        .unwrap();
    wait_for(&mut observation, NodeSubscriptionObservation::Failed).await;
    assert!(fence.is_isolated().unwrap());
    assert!(worker.shutdown().await.is_err());
    assert!(closed.load(Ordering::Acquire));
}
