//! Separate actor and business reads, then verify lease expiry independently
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
                        .filter(|name| name.starts_with("unified_auth_"))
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

    async fn current_epoch(&self, tenant: AuthorizationId) -> u64 {
        sqlx::query_scalar(
            "SELECT writer_epoch FROM unified_auth_partition_lease WHERE tenant_id=?",
        )
        .bind(tenant.as_bytes().as_slice())
        .fetch_one(self.pool)
        .await
        .unwrap()
    }

    pub(super) async fn witness_gap(&self, tenant: AuthorizationId) {
        assert_eq!(self.both().await, [200, 200]);
        let old = self.current_epoch(tenant).await;
        let mut witness = self.c.witness.pool.acquire().await.unwrap();
        witness.close_on_drop();
        tokio::time::timeout(
            Duration::from_secs(3),
            witness.execute("LOCK TABLES unified_witness_head WRITE"),
        )
        .await
        .expect("temporary witness lock timed out")
        .unwrap();
        let start = Instant::now();
        let observations = tokio::time::timeout(Duration::from_secs(7), async {
            let immediate = tokio::time::timeout(Duration::from_secs(1), self.both())
                .await
                .expect("a hot allow waited for the independent witness");
            assert_eq!(immediate, [200, 200]);
            let mut stopped = [None; 2];
            let mut samples = 2;
            while start.elapsed() < Duration::from_millis(4500) {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let issued = start.elapsed().as_millis();
                let statuses = self.both().await;
                samples += 2;
                for (node, code) in statuses.into_iter().enumerate() {
                    match code {
                        200 => assert!(
                            stopped[node].is_none() && issued < 4000,
                            "node {node} served an allow after expiry or withdrawal"
                        ),
                        503 => {
                            stopped[node].get_or_insert(start.elapsed().as_millis());
                        }
                        other => {
                            panic!("unexpected status {other} while the witness was unavailable")
                        }
                    }
                }
            }
            assert_eq!(self.both().await, [503, 503]);
            assert!(stopped.iter().all(Option::is_some));
            (samples + 2, stopped)
        })
        .await;
        witness.execute("UNLOCK TABLES").await.unwrap();
        drop(witness);
        let (samples, stopped) = observations.expect("lease expiry probe timed out");
        let released = Instant::now();
        for url in self.urls {
            let response =
                initialized_get(self.client.get(url).bearer_auth(self.access), false).await;
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            assert_eq!(
                response.json::<Value>().await.unwrap()["userId"],
                self.user.to_string()
            );
        }
        let new = self.current_epoch(tenant).await;
        assert!(new > old, "a lapsed writer epoch must not be resurrected");
        assert_eq!(self.both().await, [200, 200]);
        println!(
            "CLUSTER {}",
            json!({"event":"witness_gap","epochs":[old,new],"first_503_ms":stopped,
            "samples":samples,"recovered_ms":released.elapsed().as_millis(),"http":[[200,200],[503,503],[200,200]]})
        );
    }
}
