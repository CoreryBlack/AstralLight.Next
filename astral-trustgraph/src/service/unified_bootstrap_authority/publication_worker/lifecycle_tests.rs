use super::*;
use tokio::sync::oneshot;

fn worker(task: JoinHandle<()>, ready: Arc<AtomicBool>) -> UnifiedPublicationWorker {
    let (stop, _) = watch::channel(false);
    UnifiedPublicationWorker {
        stop,
        stopping: Arc::new(AtomicBool::new(false)),
        ready,
        task: Some(task),
        terminal_error: None,
    }
}

#[tokio::test]
async fn unexpected_worker_exit_remains_a_shutdown_failure() {
    let ready = Arc::new(AtomicBool::new(true));
    let task_ready = ready.clone();
    let task = tokio::spawn(async move {
        let _liveness = WorkerLiveness(task_ready);
        panic!("isolated publication worker failure");
    });
    let mut owner = worker(task, ready.clone());
    assert_eq!(
        owner.wait_unexpected_exit().await,
        "unified publication worker failed"
    );
    assert!(!ready.load(Ordering::Acquire));
    assert_eq!(
        owner.shutdown(Duration::from_secs(1)).await,
        Err("unified publication worker failed")
    );
}

#[tokio::test]
async fn dropping_owner_aborts_worker_and_clears_liveness() {
    struct NotifyDrop(Option<oneshot::Sender<()>>);
    impl Drop for NotifyDrop {
        fn drop(&mut self) {
            if let Some(done) = self.0.take() {
                let _ = done.send(());
            }
        }
    }
    let ready = Arc::new(AtomicBool::new(true));
    let task_ready = ready.clone();
    let (started, start) = oneshot::channel();
    let (ended, end) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _liveness = WorkerLiveness(task_ready);
        let _done = NotifyDrop(Some(ended));
        let _ = started.send(());
        std::future::pending::<()>().await;
    });
    let owner = worker(task, ready.clone());
    start.await.unwrap();
    drop(owner);
    tokio::time::timeout(Duration::from_secs(1), end)
        .await
        .unwrap()
        .unwrap();
    assert!(!ready.load(Ordering::Acquire));
}
