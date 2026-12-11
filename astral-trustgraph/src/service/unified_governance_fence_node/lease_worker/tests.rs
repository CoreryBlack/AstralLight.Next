use super::*;
use tokio::sync::mpsc;

struct FakeRenewal {
    calls: mpsc::UnboundedSender<()>,
    pending: bool,
}
#[async_trait::async_trait]
impl Renewal for FakeRenewal {
    async fn renew(&mut self) -> Result<(), ()> {
        self.calls.send(()).map_err(|_| ())?;
        if self.pending {
            std::future::pending().await
        } else {
            Ok(())
        }
    }
}

fn ready_fence() -> Arc<LocalRequestFence> {
    let fence = Arc::new(LocalRequestFence::new(8, 8).unwrap());
    let checkpoint = fence.recovery_checkpoint().unwrap();
    fence.record_externally_reconciled(&checkpoint).unwrap();
    fence
}

#[test]
fn interrupted_owned_worker_start_isolates_the_fence() {
    let fence = ready_fence();
    drop(UnsettledStart {
        fence: Arc::clone(&fence),
        complete: false,
    });
    assert_eq!(fence.is_isolated(), Ok(true));
}

#[test]
fn reading_and_marking_subscription_state_never_accepts_closed_or_failed_sender() {
    let (sender, mut receiver) = watch::channel(NodeSubscriptionObservation::Consuming);
    assert!(consuming_and_mark(&mut receiver));
    sender.send_replace(NodeSubscriptionObservation::Failed);
    assert!(!consuming_and_mark(&mut receiver));
    sender.send_replace(NodeSubscriptionObservation::Consuming);
    assert!(consuming_and_mark(&mut receiver));
    drop(sender);
    assert!(!consuming_and_mark(&mut receiver));
}

async fn wait_for(
    receiver: &mut watch::Receiver<LeaseWorkerObservation>,
    expected: LeaseWorkerObservation,
) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if *receiver.borrow_and_update() == expected {
                break;
            }
            receiver.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn subscription_failure_cancels_pending_renewal_and_isolates() {
    let fence = ready_fence();
    let (subscription, receiver) = watch::channel(NodeSubscriptionObservation::Consuming);
    let (calls, mut seen) = mpsc::unbounded_channel();
    let worker = GovernanceFenceLeaseWorker::spawn(
        Arc::clone(&fence),
        FakeRenewal {
            calls,
            pending: true,
        },
        receiver,
        Duration::from_millis(200),
    );
    let mut observation = worker.observation();
    tokio::time::timeout(Duration::from_secs(3), seen.recv())
        .await
        .unwrap()
        .unwrap();
    subscription.send_replace(NodeSubscriptionObservation::Failed);
    wait_for(&mut observation, LeaseWorkerObservation::Failed).await;
    assert!(fence.is_isolated().unwrap());
    assert!(worker.shutdown().await.is_err());
}

#[tokio::test]
async fn subscription_sender_loss_isolates_after_successful_renewal() {
    let fence = ready_fence();
    let (subscription, receiver) = watch::channel(NodeSubscriptionObservation::Consuming);
    let (calls, mut seen) = mpsc::unbounded_channel();
    let worker = GovernanceFenceLeaseWorker::spawn(
        Arc::clone(&fence),
        FakeRenewal {
            calls,
            pending: false,
        },
        receiver,
        Duration::from_millis(200),
    );
    let mut observation = worker.observation();
    tokio::time::timeout(Duration::from_secs(3), seen.recv())
        .await
        .unwrap()
        .unwrap();
    wait_for(&mut observation, LeaseWorkerObservation::Maintaining).await;
    drop(subscription);
    wait_for(&mut observation, LeaseWorkerObservation::Failed).await;
    assert!(fence.is_isolated().unwrap());
    assert!(worker.shutdown().await.is_err());
}

#[tokio::test]
async fn shutdown_or_drop_isolates_before_returning() {
    let fence = ready_fence();
    let (_subscription, receiver) = watch::channel(NodeSubscriptionObservation::Consuming);
    let (calls, mut seen) = mpsc::unbounded_channel();
    let worker = GovernanceFenceLeaseWorker::spawn(
        Arc::clone(&fence),
        FakeRenewal {
            calls,
            pending: true,
        },
        receiver,
        Duration::from_millis(200),
    );
    tokio::time::timeout(Duration::from_secs(3), seen.recv())
        .await
        .unwrap()
        .unwrap();
    worker.shutdown().await.unwrap();
    assert!(fence.is_isolated().unwrap());

    let fence = ready_fence();
    let (_subscription, receiver) = watch::channel(NodeSubscriptionObservation::Consuming);
    let (calls, _seen) = mpsc::unbounded_channel();
    let worker = GovernanceFenceLeaseWorker::spawn(
        Arc::clone(&fence),
        FakeRenewal {
            calls,
            pending: true,
        },
        receiver,
        Duration::from_millis(200),
    );
    drop(worker);
    assert!(fence.is_isolated().unwrap());
}
