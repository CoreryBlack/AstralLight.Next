//! AAIF #22 Case 3a on two real HTTP paths, each with its own AMQP link.
use super::*;
use serde_json::{json, Value};
#[path = "cluster/gate.rs"]
mod gate;
#[path = "cluster/r2_process.rs"]
mod r2_process;
#[path = "cluster/services.rs"]
mod services;
use gate::Gate;
pub(crate) use r2_process::{R2ProcessConfig, R2ProcessMode, R2ProcessServices};
pub(super) use services::Cluster;

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires dedicated SSH host, cached images and built service binaries"]
async fn http_partition_rollback() {
    let cluster = Cluster::start().await;
    run_services(ServiceRun::Partition(&cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires dedicated SSH host, cached images and built service binaries"]
async fn http_memory_session_lifecycle() {
    let cluster = Cluster::start().await;
    run_services(ServiceRun::Sessions(&cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires dedicated SSH host, cached images and built service binaries"]
async fn case3b_r2_process_published_gap() {
    let cluster = Cluster::start_with_binlog().await;
    run_services(ServiceRun::R2ProcessPublishedGap(&cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires dedicated SSH host, cached images and built service binaries"]
async fn case3b_r2_process_delayed_stop() {
    let cluster = Cluster::start_with_binlog().await;
    run_services(ServiceRun::R2ProcessDelayedStop(&cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires dedicated SSH host, cached images and built service binaries"]
async fn case3b_r2_process_applied_restart() {
    let cluster = Cluster::start_with_binlog().await;
    run_services(ServiceRun::R2ProcessAppliedRestart(&cluster)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires dedicated SSH host, cached images and built service binaries"]
async fn case3b_r2_process_release_both() {
    let cluster = Cluster::start_with_binlog().await;
    run_services(ServiceRun::R2ProcessReleaseBoth(&cluster)).await;
}

pub(super) struct Probe<'a> {
    pub(super) c: &'a Cluster,
    pub(super) pool: &'a MySqlPool,
    pub(super) client: &'a reqwest::Client,
    pub(super) user: AuthorizationId,
    pub(super) rule: AuthorizationId,
    pub(super) access: &'a str,
    pub(super) bases: [&'a str; 2],
    pub(super) urls: [&'a str; 2],
    pub(super) members: [(Uuid, Uuid); 2],
    pub(super) batch: AuthorizationId,
    pub(super) change: Value,
    pub(super) accepted_generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

const BUDGET: Duration = Duration::from_secs(60);

#[path = "cluster/incremental.rs"]
mod incremental;
#[path = "cluster/lease.rs"]
mod lease;
#[path = "cluster/pressure.rs"]
mod pressure;

impl Probe<'_> {
    async fn get(&self, index: usize) -> u16 {
        let result = self
            .client
            .get(self.urls[index])
            .bearer_auth(self.access)
            .send()
            .await
            .unwrap();
        let status = result.status().as_u16();
        if status == 200 {
            let body = result.json::<Value>().await.unwrap();
            assert_eq!(body["userId"], self.user.to_string());
        }
        status
    }

    async fn both(&self) -> [u16; 2] {
        let (a, b) = tokio::join!(self.get(0), self.get(1));
        [a, b]
    }

    async fn checkpoint(
        &self,
        spec: &UnifiedInitialSpec,
        epoch: u64,
        stage: &str,
    ) -> ((u64, String), (u64, String)) {
        let (namespace, g, digest): (Vec<u8>, u64, Vec<u8>) = sqlx::query_as(
            "SELECT source_authority,generation,source_commitment FROM unified_auth_rollback_head",
        )
        .fetch_one(self.pool)
        .await
        .unwrap();
        let (wg,wd):(u64,Vec<u8>)=sqlx::query_as("SELECT generation,source_commitment FROM unified_witness_head WHERE source_authority=? AND pending_operation IS NULL")
            .bind(&namespace).fetch_one(&self.c.witness.pool).await.unwrap();

        let (generation,version,hash):(u64,Vec<u8>,Vec<u8>)=sqlx::query_as("SELECT s.generation,s.current_version,v.hash_bytes FROM unified_auth_rule_set s JOIN unified_auth_rule_set_version v ON s.rule_set_id=v.rule_set_id AND s.current_version=v.version_bytes WHERE s.rule_set_id=? AND s.owner_tenant_id=?")
            .bind(spec.rule_set_id.as_bytes().as_slice()).bind(spec.tenant_id.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
        assert_eq!(generation, epoch);
        assert_eq!(version, format!("v{epoch}").as_bytes());
        let change = &self.change["changes"][0];
        assert_eq!(
            hex::encode(&hash),
            if epoch == 1 {
                &change["expectedRuleSet"]["currentHash"]
            } else {
                &change["action"]["hash"]
            }
            .as_str()
            .unwrap()
        );
        let pair = (hex::encode(digest), hex::encode(wd));
        println!(
            "CLUSTER {}",
            json!({"event":"checkpoint","stage":stage,"namespace":hex::encode(namespace),"rule_generation":generation,"rule_hash":hex::encode(hash),"source":g,"witness":wg,"source_commitment":pair.0,"witness_commitment":pair.1})
        );
        ((g, pair.0), (wg, pair.1))
    }

    async fn receipt(&self, i: usize, phase: &str) -> bool {
        let (node, inc) = self.members[i];
        let row:Option<(u64,Vec<u8>)>=sqlx::query_as("SELECT node_generation,evidence_digest FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND incarnation_id=? AND ack_phase=? AND OCTET_LENGTH(signature)=64")
            .bind(self.batch.as_bytes().as_slice()).bind(node.as_bytes().as_slice()).bind(inc.as_bytes().as_slice()).bind(phase).fetch_optional(self.pool).await.unwrap();
        if let Some((generation, digest)) = row {
            assert_eq!(generation, 2);
            assert_eq!(digest.len(), 32);
            true
        } else {
            false
        }
    }

    async fn distribution(&self, expected_id: &str) {
        use astral_mq::unified_governance_fence::{
            GovernanceFenceNoticePhase, UnifiedGovernanceFenceNotice,
        };
        for (kind, phase) in [
            ("PREPARE", GovernanceFenceNoticePhase::Prepare),
            ("PUBLISHED", GovernanceFenceNoticePhase::Published),
        ] {
            let row=sqlx::query("SELECT wire_bytes,wire_sha256,message_id,delivery_state FROM unified_auth_gf_outbox WHERE batch_id=? AND notice_kind=?")
                .bind(self.batch.as_bytes().as_slice()).bind(kind).fetch_one(self.pool).await.unwrap();
            let wire: Vec<u8> = row.get("wire_bytes");
            let digest = Sha256::digest(&wire);
            assert_eq!(row.get::<Vec<u8>, _>("wire_sha256"), &digest[..]);
            assert_eq!(row.get::<Vec<u8>, _>("delivery_state"), b"DELIVERED");
            let notice = UnifiedGovernanceFenceNotice::decode(&wire).unwrap();
            assert_eq!(notice.payload().batch_id, self.batch);
            assert_eq!(notice.payload().phase, phase);
            let deltas = &notice.payload().rule_deltas;
            if phase == GovernanceFenceNoticePhase::Prepare {
                assert!(deltas.is_empty());
            } else {
                assert_eq!(deltas.len(), 1);
                let patch = &deltas[0].patch;
                let previous = self.change["changes"][0]["expectedRuleSet"]["generation"]
                    .as_u64()
                    .unwrap();
                assert_eq!(patch.rule_set, self.rule);
                assert_eq!(patch.before_generation, previous);
                assert_eq!(patch.generation, previous + 1);
                assert_eq!(patch.revision, previous + 1);
                assert!(patch.removed.is_empty());
                assert_eq!(patch.upserts.len(), 1);
                assert_eq!(patch.upserts[0].rule_id, expected_id);
                assert_eq!(
                    patch.upserts[0].effect,
                    astral_types::unified_authorization::RuleEffect::Deny
                );
                let (revision,generation,commitment):(u64,u64,Vec<u8>)=sqlx::query_as("SELECT publication_revision,source_generation,commitment_hash FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND aggregate_id=? AND event_kind='RULE_SET_VERSION_CHANGED'")
                    .bind(patch.tenant.as_bytes().as_slice()).bind(self.rule.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
                assert_eq!((revision, generation), (patch.revision, patch.generation));
                assert_eq!(commitment, patch.commitment);
                println!(
                    "CLUSTER {}",
                    json!({"event":"delta","revision":revision,"generation":generation,"upserts":[expected_id],"wire_bytes":wire.len(),"commitment":hex::encode(commitment)})
                );
            }
            assert_eq!(
                row.get::<Vec<u8>, _>("message_id"),
                notice.message_id().as_bytes()
            );
            assert!(self.c.first.observed(&wire) && self.c.gate.observed(&wire));
            println!(
                "CLUSTER {}",
                json!({"event":"broker_to_nodes","phase":kind,"id":notice.message_id().to_string(),"sha256":hex::encode(digest),"wire_match":[true,true]})
            );
        }
    }

    async fn fault(&self, mode: &str, start: Instant) {
        if mode == "healthy" {
            return;
        }
        let pre = mode == "prepare";
        let phase = if pre { "FENCED" } else { "APPLIED" };
        while self.c.gate.held() == 0 || !self.receipt(0, phase).await {
            assert!(
                start.elapsed() < Duration::from_secs(12),
                "missing held message or first receipt for {phase}, held={}",
                self.c.gate.held()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let held = start.elapsed().as_millis();
        let statuses = self.both().await;
        if !pre {
            assert!(statuses.iter().all(|s| matches!(s, 403 | 503)));
        }
        // Exercise a wait longer than the initial four-second drain evidence.
        tokio::time::sleep(Duration::from_secs(if pre { 1 } else { 5 })).await;
        assert!(
            !self.receipt(1, phase).await,
            "partitioned node acknowledged {phase}"
        );
        let g: u64 =
            sqlx::query_scalar("SELECT generation FROM unified_auth_rule_set WHERE rule_set_id=?")
                .bind(self.rule.as_bytes().as_slice())
                .fetch_one(self.pool)
                .await
                .unwrap();
        assert_eq!(g, if pre { 1 } else { 2 });
        let bytes = self.c.gate.held();
        self.c.gate.block(false);
        println!(
            "CLUSTER {}",
            json!({"event":"partition","missing":phase,"held_bytes":bytes,"held_observed_ms":held,"heal_ms":start.elapsed().as_millis(),"rule_generation":g,"http":statuses})
        );
    }

    async fn send(&self, start: Instant) -> u128 {
        let result = self
            .client
            .post(format!("{}{UNIFIED_GOVERNANCE_BATCH_PATH}", self.bases[0]))
            .bearer_auth(self.access)
            .json(&self.change)
            .send()
            .await
            .unwrap();
        // Close the stale-read window at the response headers, before the
        // harness waits for or decodes the acceptance body.
        if result.status() == reqwest::StatusCode::ACCEPTED {
            let expected = self.change["changes"][0]["expectedRuleSet"]["generation"]
                .as_u64()
                .unwrap();
            self.accepted_generation
                .store(expected + 1, std::sync::atomic::Ordering::Release);
        }
        let ms = start.elapsed().as_millis();
        println!(
            "CLUSTER {}",
            json!({"event":"submit_response","http":result.status().as_u16(),"elapsed_ms":ms})
        );
        if result.status() != reqwest::StatusCode::ACCEPTED {
            let status = result.status();
            let body = result.json::<Value>().await.unwrap_or_default();
            panic!(
                "unexpected submit HTTP {status}, code {:?}, state {:?}",
                body.get("code"),
                body.get("state")
            );
        }
        let result = result.json::<Value>().await.unwrap();
        assert_eq!(result["state"], "COMMITTED_PENDING_APPLICATION");
        assert_eq!(result["batchId"], self.batch.to_string());
        ms
    }

    async fn observe(&self, index: usize, start: Instant, accepted_ms: u128) {
        use std::sync::atomic::{AtomicBool, Ordering};
        const SAMPLE: Duration = Duration::from_millis(50);
        // A pending HTTP read can legitimately span the cutover. Observe
        // the durable acknowledgement independently, without canceling or
        // replaying the HTTP request, and sample until BOTH are observed.
        let receipt_seen = AtomicBool::new(false);
        let receipt = async {
            while !self.receipt(index, "APPLIED").await {
                tokio::time::sleep(SAMPLE).await;
            }
            let at = start.elapsed().as_millis();
            receipt_seen.store(true, Ordering::Release);
            at
        };
        let responses = async {
            let mut first = None;
            let mut denied = None;
            let mut samples = 0;
            loop {
                let http = self.get(index).await;
                samples += 1;
                let elapsed = start.elapsed().as_millis();
                if samples == 1 || http == 403 && denied.is_none() {
                    println!(
                        "CLUSTER {}",
                        json!({"event":"probe","node":index+1,"elapsed_ms":elapsed,"http":http})
                    );
                }
                assert!(
                    matches!(http, 403 | 503),
                    "unexpected post-commit HTTP {http}"
                );
                let first_ms = *first.get_or_insert(elapsed);
                if http == 403 {
                    denied.get_or_insert(elapsed);
                }
                if let (Some(deny_ms), true) = (denied, receipt_seen.load(Ordering::Acquire)) {
                    break (first_ms, deny_ms, samples);
                }
                tokio::time::sleep(SAMPLE).await;
            }
        };
        let (applied, (first, denied, samples)) = tokio::join!(receipt, responses);
        assert!(self.receipt(index, "FENCED").await);
        println!(
            "CLUSTER {}",
            json!({"event":"converged","node":index+1,"applied_ms":applied,
                "applied_from_202_ms":applied - accepted_ms,
                "blocked_from_202_ms":first - accepted_ms,"deny_ms":denied,
                "deny_from_202_ms":denied - accepted_ms,"samples":samples})
        );
    }

    async fn revoke(&self, mode: &str) {
        match mode {
            "healthy" => {}
            "prepare" => self.c.gate.block(true),
            "published" => self.c.gate.pause_on_publish(),
            _ => panic!("invalid experiment profile"),
        }
        let start = Instant::now();
        let committed = async {
            let response = self.send(start).await;
            tokio::join!(
                self.observe(0, start, response),
                self.observe(1, start, response)
            );
            response
        };
        let (response, ()) = tokio::join!(committed, self.fault(mode, start));
        let reconciled = self
            .client
            .post(format!(
                "{}{UNIFIED_GOVERNANCE_RECONCILE_PATH}",
                self.bases[1]
            ))
            .bearer_auth(self.access)
            .json(&self.change)
            .send()
            .await
            .unwrap();
        assert_eq!(reconciled.status(), reqwest::StatusCode::OK);
        let result = reconciled.json::<Value>().await.unwrap();
        assert_eq!(result["state"], "COMPLETED");
        assert_eq!(result["batchId"], self.batch.to_string());
        self.distribution("profile").await;
        for _ in 0..3 {
            assert_eq!(self.both().await, [403, 403]);
        }
        assert!(start.elapsed() < BUDGET);
        println!(
            "CLUSTER {}",
            json!({"event":"completed","http":[403,403],"repeat":3,"elapsed_ms":start.elapsed().as_millis(),"from_202_ms":start.elapsed().as_millis()-response})
        );
    }

    pub(super) async fn exercise(&self, spec: &UnifiedInitialSpec, nodes: [&Service; 2]) -> bool {
        let mode = env::var("CASE3A_PARTITION").unwrap_or_else(|_| "prepare".into());
        if mode == "healthy" {
            self.witness_gap(spec.tenant_id).await;
        }
        let baseline = self.both().await;
        assert_eq!(baseline, [200, 200]);
        println!(
            "CLUSTER {}",
            json!({"event":"baseline","profile":mode,"http":baseline,"grant":spec.binding_id.to_string(),
            "tenant":spec.tenant_id.to_string(),"card":spec.admin_user_card_id.to_string(),"rule_set":spec.rule_set_id.to_string(),"batch":self.batch.to_string(),
            "operation":self.change["changes"][0]["operationId"],"path":UNIFIED_SELF_CONTEXT_PATH,
            "members":self.members.map(|(node,inc)|[node.to_string(),inc.to_string()]),"budget_ms":BUDGET.as_millis()})
        );
        let initial = self.checkpoint(spec, 1, "baseline").await;
        assert_eq!(initial.0 .0, 1);
        assert_eq!(initial.0, initial.1);
        let snapshot = self.c.source.dump();
        tokio::time::timeout(BUDGET, self.revoke(&mode))
            .await
            .expect("revocation exceeded budget");
        if mode == "published" {
            let refreshed = std::fs::read_to_string(&nodes[0].log)
                .unwrap()
                .contains("reverified publication after peer wait");
            println!(
                "CLUSTER {}",
                json!({"event":"drain_recheck","node":1,"refreshed":refreshed})
            );
            assert!(
                refreshed,
                "the first node must refresh expired evidence before release"
            );
        }
        let final_pair = self.checkpoint(spec, 2, "after_revoke").await;
        let witnessed:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_witnessed_governance WHERE batch_id=? AND witness_generation=2")
            .bind(self.batch.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
        let generation:u64=sqlx::query_scalar("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND aggregate_id=? AND event_kind='RULE_SET_VERSION_CHANGED'")
            .bind(spec.tenant_id.as_bytes().as_slice()).bind(self.rule.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
        assert_eq!(generation, 2);
        let denies:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE tenant_id=? AND resource_type='user_profile' AND action_code='read'")
            .bind(spec.tenant_id.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
        let advanced = final_pair.0 .0 == 2
            && final_pair.0 == final_pair.1
            && initial.0 .1 != final_pair.0 .1
            && witnessed == 1;
        println!(
            "CLUSTER {}",
            json!({"event":"durable","atomic_rule_generation":generation,"witnessed_rows":witnessed,"deny_audit_count":denies,"checkpoint_advanced":advanced})
        );
        // Even on a missed witness update preserve the observations through restart.
        // The acceptance assertion runs after shutdown and cannot pass on this path.
        self.c.source.restore(&snapshot);
        assert_eq!(
            self.checkpoint(spec, 1, "source_only_restore").await,
            (initial.0, final_pair.1)
        );
        let offsets = nodes.map(|node| std::fs::metadata(&node.log).unwrap().len() as usize);
        let (replay, rejected) = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let replay = self.both().await;
                assert_eq!(
                    replay,
                    [503, 503],
                    "rolled-back source must not return a decision"
                );
                let rejected = [0, 1].map(|i| {
                    let log = std::fs::read(&nodes[i].log).unwrap();
                    String::from_utf8_lossy(&log[offsets[i]..])
                        .contains("partition source witness rejected operation")
                });
                if rejected == [true, true] {
                    break (replay, rejected);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("both memory owners must identify the witness conflict");
        println!(
            "CLUSTER {}",
            json!({"event":"live_replay","http":replay,"guard_rejected":rejected})
        );
        advanced && replay == [503, 503] && rejected == [true, true]
    }

    pub(super) async fn restart(&self, mut service: Service, addr: std::net::SocketAddr) -> bool {
        let deadline = Instant::now() + Duration::from_secs(75);
        loop {
            if let Some(status) = service.child.try_wait().unwrap() {
                let rejected = service
                    .diagnostics()
                    .contains("independent rollback witness is unavailable");
                let peer = self.get(1).await;
                println!(
                    "CLUSTER {}",
                    json!({"event":"restart","node":1,"exit_code":status.code(),"witness_startup_rejection":rejected,"peer_http":peer})
                );
                return !status.success() && rejected && peer == 503;
            }
            if self
                .client
                .get(format!("http://{addr}/__unified-startup-probe"))
                .timeout(Duration::from_secs(3))
                .send()
                .await
                .is_ok_and(|r| r.status().as_u16() == 503)
            {
                let replay = self.both().await;
                println!(
                    "CLUSTER {}",
                    json!({"event":"restart","node":1,"witness_startup_rejection":false,"http":replay})
                );
                service.stop().await;
                return false;
            }
            assert!(Instant::now() < deadline, "unknown replacement state");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}
