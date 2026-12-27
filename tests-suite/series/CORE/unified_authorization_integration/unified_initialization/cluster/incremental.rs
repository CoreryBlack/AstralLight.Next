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

        content["rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["ruleId"] == "read-user-card")
            .unwrap()["effect"] = "DENY".into();
        let v2 = content.to_string();
        item["action"]["content"] = v2.clone().into();
        let pressure = env::var("CASE3A_PARTITION").as_deref() == Ok("pressure");
        let before = self.persistence_head().await;
        let start = Instant::now();
        let accepted = self.send(start).await;
        while !self.receipt(0, "APPLIED").await || !self.receipt(1, "APPLIED").await {
            assert!(start.elapsed() < BUDGET, "v2 not applied");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !pressure {
            let next = self.persistence_head().await;
            assert_eq!(next.0, before.0 + 1);
            assert_ne!(next.1, before.1);
            println!(
                "CLUSTER {}",
                json!({"event":"idle_installed","witnessed":next.0,"elapsed_ns":start.elapsed().as_nanos()})
            );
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
        self.distribution(&["read-user-card"]).await;
        let (a, b) = self.checkpoint(spec, 2, "warm").await;
        assert_eq!(a, b);
        let first = self.batch;
        let middle = if pressure {
            self.warm_details(2).await;
            Some(self.persistence_head().await)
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
        let timestamp:Vec<u8>=sqlx::query_scalar("SELECT timestamp_bytes FROM memory_rule_set_version WHERE rule_set_id=? AND version_bytes=?").bind(spec.rule_set_id.as_bytes().as_slice()).bind(b"v2".as_slice()).fetch_one(self.pool).await.unwrap();
        item["expectedRuleSet"]["currentHash"] =
            hex::encode(rule_set_version_digest(b"v2", v2.as_bytes(), &timestamp)).into();
        content["rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["ruleId"] == "profile")
            .unwrap()["effect"] = "DENY".into();
        let v3 = content.to_string();
        item["action"]["version"] = "v3".into();
        item["action"]["content"] = v3.into();
        item["action"]["confirmation"]["confirmationId"] = json!(id());

        println!(
            "CLUSTER {}",
            json!({"event":"next_batch","batch":self.batch.to_string()})
        );
        tokio::time::timeout(BUDGET, self.revoke("healthy"))
            .await
            .expect("v3 revocation exceeded budget");
        if let Some(second) = middle {
            let first = before;
            let third = self.persistence_head().await;
            for (previous, next) in [(&first, &second), (&second, &third)] {
                println!(
                    "CLUSTER {}",
                    json!({"event":"witnessed_change","previous":previous.0,"next":next.0})
                );
                assert_eq!(previous.0 + 1, next.0);
                assert_ne!(previous.1, next.1);
            }
        }
        let (a, b) = self.checkpoint(spec, 3, "after_duplicate").await;
        assert_eq!(a, b);
        assert_eq!(a.0, 3);
        for batch in [first, self.batch] {
            let (rows,nodes):(i64,i64)=sqlx::query_as("SELECT COUNT(*),COUNT(DISTINCT node_id) FROM unified_auth_gf_ack_history WHERE batch_id=? AND ack_phase='APPLIED'").bind(batch.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
            assert_eq!((rows, nodes), (3, 3));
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
        inc: Uuid,
        spec: &UnifiedInitialSpec,
        fresh: &str,
    ) {
        let start = Instant::now();
        let (generation,state,actual):(u64,String,Vec<u8>)=sqlx::query_as("SELECT node_generation,CAST(node_state AS CHAR),incarnation_id FROM unified_auth_gf_member WHERE node_id=?")
            .bind(self.members[0].0.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
        assert_eq!(actual, inc.as_bytes());
        assert_eq!(generation, 5);
        assert_eq!(state, "READY");
        let (a, b) = self.checkpoint(spec, 3, "restart").await;
        assert_eq!(a, b);
        assert_eq!(a.0, 3);
        for _ in 0..3 {
            assert_eq!(self.read(0, fresh).await, 403);
            assert_eq!(self.get(1).await, 403);
        }
        println!(
            "CLUSTER {}",
            json!({"event":"recovered","node_generation":generation,"state":state,"http":[403,403],"elapsed_ms":start.elapsed().as_millis()})
        );
    }
}
