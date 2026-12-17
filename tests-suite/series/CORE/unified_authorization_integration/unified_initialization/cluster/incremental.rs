//! Warm the two independent indexes, redeliver the exact confirmed notice,
//! then require another real revocation through both consumers and a restart.
use super::*;
use astral_mq::unified_governance_fence::{
    GovernanceFencePublishOutcome, GovernanceFenceTransport, LapinGovernanceFencePublisher,
};

impl Probe<'_> {
    async fn duplicate(&self, phase: &str) {
        let wire: Vec<u8> = sqlx::query_scalar(
            "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND notice_kind=?",
        )
        .bind(self.batch.as_bytes().as_slice())
        .bind(phase)
        .fetch_one(self.pool)
        .await
        .unwrap();
        let gates = [&self.c.first, &self.c.gate];
        let baseline = gates.map(|gate| gate.deliveries(&wire));
        assert!(baseline.iter().all(|n| *n > 0));
        let conn = Connection::connect(&self.c.broker, ConnectionProperties::default())
            .await
            .unwrap();
        let publisher = LapinGovernanceFencePublisher::new(conn.create_channel().await.unwrap())
            .await
            .unwrap();
        assert_eq!(
            publisher.publish_canonical(&wire).await,
            GovernanceFencePublishOutcome::Confirmed
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            while gates
                .iter()
                .zip(baseline)
                .any(|(gate, prior)| gate.deliveries(&wire) <= prior)
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("both consumers must receive the duplicate");
        conn.close(200, "done".into()).await.unwrap();
        println!(
            "CLUSTER {}",
            json!({"event":"duplicate","phase":phase,"batch":self.batch.to_string(),"before":baseline,"after":gates.map(|g|g.deliveries(&wire))})
        );
    }

    pub(in super::super) async fn incremental(&mut self, spec: &UnifiedInitialSpec) {
        assert_eq!(self.both().await, [200, 200]);
        println!(
            "CLUSTER {}",
            json!({"event":"baseline","profile":"delta","http":[200,200],"budget_ms":BUDGET.as_millis(),"rule_set":self.rule.to_string()})
        );
        let mut content: Value = serde_json::from_str(&spec.rule_content).unwrap();
        let item = &mut self.change["changes"][0];
        let timestamp = item["action"]["timestamp"].as_str().unwrap().to_owned();
        content["rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["ruleId"] == "read-user-card")
            .unwrap()["effect"] = "DENY".into();
        let v2 = content.to_string();
        let hash = hex::encode(rule_set_version_digest(
            b"v2",
            v2.as_bytes(),
            timestamp.as_bytes(),
        ));
        item["action"]["content"] = v2.into();
        item["action"]["hash"] = hash.clone().into();
        let pressure = env::var("CASE3A_PARTITION").as_deref() == Ok("pressure");
        let before = self.observed_term(spec.tenant_id).await;
        let start = Instant::now();
        let accepted = self.send(start).await;
        while !self.receipt(0, "APPLIED").await || !self.receipt(1, "APPLIED").await {
            assert!(start.elapsed() < BUDGET, "v2 not applied");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !pressure {
            // No HTTP read on either node until the idle owner has published
            // the new term. A follower must not need traffic on the writer.
            let idle = Instant::now();
            loop {
                let next = self.observed_term(spec.tenant_id).await;
                if next.3 == before.3 + 1 {
                    assert_eq!(
                        (&next.0, &next.1, next.2),
                        (&before.0, &before.1, before.2 + 1)
                    );
                    println!(
                        "CLUSTER {}",
                        json!({"event":"idle_publisher","source":next.3,"epoch":next.2,
                        "wait_ms":idle.elapsed().as_millis(),"from_202_ms":start.elapsed().as_millis()-accepted})
                    );
                    break;
                }
                assert!(
                    idle.elapsed() < Duration::from_secs(2),
                    "idle publisher stalled after APPLIED"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        // APPLIED is durable before both local fences have been released.
        loop {
            let statuses = self.both().await;
            if statuses == [200, 200] {
                break;
            }
            assert!(
                statuses.iter().all(|s| matches!(s, 200 | 503)) && start.elapsed() < BUDGET,
                "v2 release failed: {statuses:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!(
            "CLUSTER {}",
            json!({"event":"v2_visible","from_202_ms":start.elapsed().as_millis()-accepted})
        );
        self.distribution("read-user-card").await;
        let (a, b) = self.checkpoint(spec, 2, "warm").await;
        assert_eq!(a, b);
        let first = self.batch;
        let middle = if pressure {
            self.warm_details(2).await;
            Some(self.observed_term(spec.tenant_id).await)
        } else {
            None
        };
        self.duplicate("PREPARE").await;
        self.duplicate("PUBLISHED").await;
        self.batch = id();
        self.change["batchId"] = json!(self.batch);
        let item = &mut self.change["changes"][0];
        item["operationId"] = json!(id());
        item["messageId"] = json!(id());
        item["expectedRuleSet"]["generation"] = 2.into();
        item["expectedRuleSet"]["currentVersion"] = "v2".into();
        item["expectedRuleSet"]["currentHash"] = hash.into();
        content["rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["ruleId"] == "profile")
            .unwrap()["effect"] = "DENY".into();
        let v3 = content.to_string();
        item["action"]["version"] = "v3".into();
        item["action"]["hash"] = hex::encode(rule_set_version_digest(
            b"v3",
            v3.as_bytes(),
            timestamp.as_bytes(),
        ))
        .into();
        item["action"]["content"] = v3.into();
        item["action"]["confirmation"]["confirmationId"] = json!(id());
        let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
            .fetch_one(self.pool)
            .await
            .unwrap();
        item["action"]["confirmation"]["confirmedAt"] = now.to_string().into();
        println!(
            "CLUSTER {}",
            json!({"event":"next_batch","batch":self.batch.to_string()})
        );
        tokio::time::timeout(BUDGET, self.revoke("healthy"))
            .await
            .expect("v3 revocation exceeded budget");
        if let Some(second) = middle {
            let first = before;
            let third = self.observed_term(spec.tenant_id).await;
            for (previous, next) in [(&first, &second), (&second, &third)] {
                println!(
                    "CLUSTER {}",
                    json!({"event":"term_change","epoch":next.2,"source":next.3,
                    "same_owner":previous.0==next.0 && previous.1==next.1,"issuance_gap_us":next.4-previous.4})
                );
                assert_eq!((&previous.0, &previous.1), (&next.0, &next.1));
                assert_eq!((previous.2 + 1, previous.3 + 1), (next.2, next.3));
                assert!(next.4 > previous.4);
            }
        }
        let (a, b) = self.checkpoint(spec, 3, "after_duplicate").await;
        assert_eq!(a, b);
        assert_eq!(a.0, 3);
        for batch in [first, self.batch] {
            let (rows,nodes):(i64,i64)=sqlx::query_as("SELECT COUNT(*),COUNT(DISTINCT node_id) FROM unified_auth_gf_ack_history WHERE batch_id=? AND ack_phase='APPLIED'").bind(batch.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
            assert_eq!((rows, nodes), (2, 2));
            let audits:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_operation o JOIN unified_auth_governance_audit a USING(operation_id) WHERE o.batch_id=?").bind(batch.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
            assert_eq!(audits, 1);
            println!(
                "CLUSTER {}",
                json!({"event":"unique_effect","batch":batch.to_string(),"applied":rows,"nodes":nodes,"audits":audits})
            );
        }
    }

    pub(in super::super) async fn recovered(
        &self,
        mut node: Service,
        addr: std::net::SocketAddr,
        inc: Uuid,
        spec: &UnifiedInitialSpec,
    ) {
        let start = Instant::now();
        node.ready(addr).await;
        let (generation,state,actual):(u64,String,Vec<u8>)=sqlx::query_as("SELECT node_generation,CAST(node_state AS CHAR),incarnation_id FROM unified_auth_gf_member WHERE node_id=?")
            .bind(self.members[0].0.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
        assert_eq!(actual, inc.as_bytes());
        assert_eq!(generation, 5);
        assert_eq!(state, "READY");
        let (a, b) = self.checkpoint(spec, 3, "restart").await;
        assert_eq!(a, b);
        assert_eq!(a.0, 3);
        for i in 0..2 {
            let read = initialized_get(
                self.client.get(self.urls[i]).bearer_auth(self.access),
                i == 0,
            )
            .await;
            assert_eq!(read.status(), reqwest::StatusCode::FORBIDDEN);
        }
        for _ in 0..3 {
            assert_eq!(self.both().await, [403, 403]);
        }
        println!(
            "CLUSTER {}",
            json!({"event":"recovered","node_generation":generation,"state":state,"http":[403,403],"elapsed_ms":start.elapsed().as_millis()})
        );
        node.stop().await;
    }
}
