//! Separate actor and business reads, then verify local delivery independently
//! of AMQP failures. Table locks are confined to disposable test databases.
use super::*;
use sqlx::Executor;

impl Probe<'_> {
    // A row lock still permits a consistent nonlocking SELECT. On the
    // disposable authority only, exclude both kinds of reads. A control
    // query on another connection must wait and then resume after UNLOCK.
    pub(super) async fn read_while_locked(
        &self,
        event: &'static str,
        locked: &'static str,
        select: &'static str,
        target: AuthorizationId,
        read: impl std::future::Future<Output = [u16; 4]>,
    ) {
        let mut owner = self.pool.acquire().await.unwrap();
        owner.close_on_drop();
        let mut observer = self.pool.acquire().await.unwrap();
        observer.close_on_drop();
        tokio::time::timeout(Duration::from_secs(3), owner.execute(locked))
            .await
            .expect("temporary authority lock timed out")
            .unwrap();
        let control = sqlx::query_scalar::<_, u64>(select)
            .bind(target.as_bytes().as_slice())
            .fetch_one(&mut *observer);
        tokio::pin!(control);
        let started = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                result = &mut control => panic!("unlocked control query: {result:?}"),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            let statuses = read.await;
            assert!(futures_util::poll!(&mut control).is_pending());
            statuses
        })
        .await;
        let elapsed = started.elapsed();
        if result.is_err() {
            // Limit diagnostics to the disposable test schema. Never record
            // statement text, parameters or connection identifiers.
            let waiting = sqlx::query_as::<_, (String, String)>(
                "SELECT STATE, INFO FROM information_schema.PROCESSLIST
                 WHERE DB=DATABASE() AND ID<>CONNECTION_ID() AND STATE LIKE '%lock%'
                 AND INFO IS NOT NULL LIMIT 16",
            )
            .fetch_all(self.pool);
            if let Ok(Ok(rows)) = tokio::time::timeout(Duration::from_millis(500), waiting).await {
                for (state, sql) in rows {
                    let tables: Vec<_> = sql
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .filter(|name| {
                            name.starts_with("unified_auth_") || name.starts_with("memory_")
                        })
                        .collect();
                    eprintln!(
                        "CLUSTER {}",
                        json!({"event":"wait_on_tables","probe":event,"tables":tables,"state":state})
                    );
                }
            }
        }
        owner.execute("UNLOCK TABLES").await.unwrap();
        let value = tokio::time::timeout(Duration::from_secs(3), &mut control)
            .await
            .expect("control query did not resume")
            .unwrap();
        assert_eq!(value, 1);
        let statuses = result.expect("ordinary HTTP read waited for authority tables");
        println!(
            "CLUSTER {}",
            json!({"event":event,"control_value":value,
            "control_waited":true,"http":statuses,"elapsed_ms":elapsed.as_millis()})
        );
        assert_eq!(statuses, [200; 4]);
    }

    pub(super) async fn witness_gap(&self) {
        assert_eq!(self.both().await, [200, 200]);
        let baseline = self.persistence_head().await;
        let mut witness = self.c.witness.pool.acquire().await.unwrap();
        witness.close_on_drop();
        tokio::time::timeout(
            Duration::from_secs(3),
            witness.execute("LOCK TABLES unified_witness_head WRITE"),
        )
        .await
        .unwrap()
        .unwrap();
        let start = Instant::now();
        let reads = tokio::time::timeout(Duration::from_secs(10), async {
            let mut samples = 0;
            while start.elapsed() < Duration::from_secs(6) {
                assert_eq!(self.both().await, [200, 200]);
                samples += 2;
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            samples
        })
        .await;
        witness.execute("UNLOCK TABLES").await.unwrap();
        drop(witness);
        let samples = reads.expect("qualified read waited for witness");
        assert_eq!(baseline, self.persistence_head().await);
        assert_eq!(self.both().await, [200, 200]);
        println!(
            "CLUSTER {}",
            json!({"event":"witness_gap","samples":samples,"elapsed_ns":start.elapsed().as_nanos()})
        );
    }
}
