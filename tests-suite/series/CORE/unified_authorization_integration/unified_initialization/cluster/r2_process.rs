//! Case 3b R2 real production-process replacement experiments.
//!
//! Uses the complete production binaries, automatic witness guard, owned
//! recovery, resident governance relay, subscriptions and lease workers.
//! The test-side AMQP gate holds PUBLISHED delivery after source/witness
//! commit so the old process can be stopped with its participant FENCED and
//! APPLIED=0 before a new incarnation/PID of the same node is started.
use super::*;
use std::{os::unix::process::ExitStatusExt, path::Path, sync::Arc, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum R2ProcessMode {
    PublishedGap,
    DelayedStop,
    AppliedRestart,
    ReleaseBoth,
}

impl R2ProcessMode {
    fn name(self) -> &'static str {
        match self {
            Self::PublishedGap => "published_gap",
            Self::DelayedStop => "delayed_stop",
            Self::AppliedRestart => "applied_restart",
            Self::ReleaseBoth => "release_both",
        }
    }
}

pub(crate) struct R2ProcessServices<'a> {
    pub(crate) first: &'a mut Service,
    pub(crate) second: &'a mut Service,
    pub(crate) identity: &'a mut Service,
    pub(crate) identity_two: &'a mut Service,
    pub(crate) gateway: &'a mut Service,
    pub(crate) gateway_two: &'a mut Service,
}

fn status_json(status: (Option<i32>, Option<i32>, bool)) -> serde_json::Value {
    serde_json::json!({
        "exit_code": status.0,
        "signal": status.1,
        "success": status.2,
    })
}

fn emit(mode: R2ProcessMode, start: Instant, event: &str, extra: serde_json::Value) {
    let mut value = serde_json::json!({
        "experiment": "case-3b-r2-process",
        "event": event,
        "mode": mode.name(),
        "run": env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap_or_default(),
        "t_ms": start.elapsed().as_millis() as u64,
    });
    if let (Some(base), Some(extra)) = (value.as_object_mut(), extra.as_object()) {
        for (key, item) in extra {
            base.insert(key.clone(), item.clone());
        }
    }
    println!("CASE3B_R2_PROCESS {value}");
}

async fn participant_snapshot(
    pool: &MySqlPool,
    batch: AuthorizationId,
    node: Uuid,
) -> serde_json::Value {
    let row = sqlx::query(
        "SELECT CAST(p.participant_state AS CHAR) AS participant_state,p.node_generation,p.incarnation_id,p.fenced_evidence,p.applied_evidence, \
         (SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_gf_ack_history h WHERE h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.ack_phase='FENCED') AS fenced_acks, \
         (SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_gf_ack_history h WHERE h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.ack_phase='APPLIED') AS applied_acks \
         FROM unified_auth_gf_participant p WHERE p.batch_id=? AND p.node_id=?",
    )
    .bind(batch.as_bytes().as_slice())
    .bind(node.as_bytes().as_slice())
    .fetch_optional(pool)
    .await
    .unwrap();
    match row {
        Some(row) => {
            let state: String = row.try_get("participant_state").unwrap();
            let generation: Option<u64> = row.try_get("node_generation").unwrap();
            let incarnation: Option<Vec<u8>> = row.try_get("incarnation_id").unwrap();
            let fenced: Option<Vec<u8>> = row.try_get("fenced_evidence").unwrap();
            let applied: Option<Vec<u8>> = row.try_get("applied_evidence").unwrap();
            let fenced_acks: i64 = row.try_get("fenced_acks").unwrap();
            let applied_acks: i64 = row.try_get("applied_acks").unwrap();
            serde_json::json!({
                "state": state,
                "node_generation": generation,
                "incarnation": incarnation.map(hex::encode),
                "fenced_evidence": fenced.map(hex::encode),
                "applied_evidence": applied.map(hex::encode),
                "fenced_acks": fenced_acks,
                "applied_acks": applied_acks,
            })
        }
        None => serde_json::Value::Null,
    }
}

async fn member_snapshot(pool: &MySqlPool, cluster: Uuid, node: Uuid) -> serde_json::Value {
    let row = sqlx::query(
        "SELECT CAST(node_state AS CHAR) AS node_state,node_generation,incarnation_id,reconciled_digest FROM unified_auth_gf_member WHERE cluster_id=? AND node_id=?",
    )
    .bind(cluster.as_bytes().as_slice())
    .bind(node.as_bytes().as_slice())
    .fetch_optional(pool)
    .await
    .unwrap();
    match row {
        Some(row) => serde_json::json!({
            "state": row.try_get::<String, _>("node_state").unwrap(),
            "node_generation": row.try_get::<u64, _>("node_generation").unwrap(),
            "incarnation": row.try_get::<Option<Vec<u8>>, _>("incarnation_id").unwrap().map(hex::encode),
            "reconciled_digest": row.try_get::<Option<Vec<u8>>, _>("reconciled_digest").unwrap().map(hex::encode),
        }),
        None => serde_json::Value::Null,
    }
}

async fn member_transitions(pool: &MySqlPool, cluster: Uuid, node: Uuid) -> serde_json::Value {
    let rows = sqlx::query(
        "SELECT from_generation,to_generation,CAST(from_state AS CHAR) AS from_state,CAST(to_state AS CHAR) AS to_state,from_incarnation,to_incarnation FROM unified_auth_gf_member_transition WHERE cluster_id=? AND node_id=? AND from_generation>=2 ORDER BY expected_revision",
    )
    .bind(cluster.as_bytes().as_slice())
    .bind(node.as_bytes().as_slice())
    .fetch_all(pool)
    .await
    .unwrap();
    serde_json::Value::Array(
        rows.into_iter()
            .map(|row| {
                serde_json::json!({
                    "from_generation": row.try_get::<u64, _>("from_generation").unwrap(),
                    "to_generation": row.try_get::<u64, _>("to_generation").unwrap(),
                    "from_state": row.try_get::<String, _>("from_state").unwrap(),
                    "to_state": row.try_get::<String, _>("to_state").unwrap(),
                    "from_incarnation": row.try_get::<Option<Vec<u8>>, _>("from_incarnation").unwrap().map(hex::encode),
                    "to_incarnation": row.try_get::<Option<Vec<u8>>, _>("to_incarnation").unwrap().map(hex::encode),
                })
            })
            .collect(),
    )
}

async fn barrier_snapshot(pool: &MySqlPool, batch: AuthorizationId) -> serde_json::Value {
    let row = sqlx::query(
        "SELECT CAST(barrier_state AS CHAR) AS barrier_state,transition_generation FROM unified_auth_gf_barrier WHERE batch_id=?",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_optional(pool)
    .await
    .unwrap();
    match row {
        Some(row) => serde_json::json!({
            "state": row.try_get::<String, _>("barrier_state").unwrap(),
            "transition_generation": row.try_get::<u64, _>("transition_generation").unwrap(),
        }),
        None => serde_json::Value::Null,
    }
}

async fn outbox_snapshot(pool: &MySqlPool, batch: AuthorizationId) -> serde_json::Value {
    let row = sqlx::query(
        "SELECT CAST(notice_kind AS CHAR) AS notice_kind,CAST(delivery_state AS CHAR) AS delivery_state,transition_generation,wire_sha256,message_id,wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND notice_kind='PUBLISHED'",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_optional(pool)
    .await
    .unwrap();
    match row {
        Some(row) => {
            let wire: Vec<u8> = row.try_get("wire_bytes").unwrap();
            let digest: [u8; 32] = Sha256::digest(&wire).into();
            let stored: Vec<u8> = row.try_get("wire_sha256").unwrap();
            let notice =
                astral_mq::unified_governance_fence::UnifiedGovernanceFenceNotice::decode(&wire)
                    .ok();
            serde_json::json!({
                "message_id_text": notice.as_ref().map(|n| n.message_id().to_string()),
                "notice_kind": row.try_get::<String, _>("notice_kind").unwrap(),
                "delivery_state": row.try_get::<String, _>("delivery_state").unwrap(),
                "transition_generation": row.try_get::<u64, _>("transition_generation").unwrap(),
                "message_id": hex::encode(row.try_get::<Vec<u8>, _>("message_id").unwrap()),
                "wire_sha256": hex::encode(&stored),
                "wire_digest_matches": stored.as_slice() == digest.as_slice(),
                "phase": notice.map(|n| format!("{:?}", n.payload().phase)),
                "wire_bytes_len": wire.len(),
            })
        }
        None => serde_json::Value::Null,
    }
}

async fn outbox_wire(pool: &MySqlPool, batch: AuthorizationId) -> Option<Vec<u8>> {
    sqlx::query_scalar(
        "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND notice_kind='PUBLISHED'",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_optional(pool)
    .await
    .unwrap()
}

fn gate_snapshot(gate: &Gate, wire: Option<&[u8]>) -> serde_json::Value {
    serde_json::json!({
        "active_connections": gate.active(),
        "opened_connections": gate.opened(),
        "held_bytes": gate.held(),
        "blocked": gate.blocked(),
        "wire_deliveries": wire.map(|bytes| gate.deliveries(bytes)),
    })
}

async fn ack_applied_count(
    pool: &MySqlPool,
    batch: AuthorizationId,
    node: Uuid,
    incarnation: Uuid,
) -> i64 {
    sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND incarnation_id=? AND ack_phase='APPLIED'",
    )
    .bind(batch.as_bytes().as_slice())
    .bind(node.as_bytes().as_slice())
    .bind(incarnation.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn rule_generation(pool: &MySqlPool, rule: AuthorizationId) -> u64 {
    sqlx::query_scalar("SELECT generation FROM unified_auth_rule_set WHERE rule_set_id=?")
        .bind(rule.as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn http_probe(
    client: &reqwest::Client,
    url: &str,
    access: Option<&str>,
    timeout_ms: u64,
    probe_kind: &str,
) -> serde_json::Value {
    let mut request = client.get(url);
    if let Some(token) = access {
        request = request.bearer_auth(token);
    }
    match tokio::time::timeout(Duration::from_millis(timeout_ms), request.send()).await {
        Ok(Ok(response)) => {
            let status = response.status().as_u16();
            let text = response.text().await.unwrap_or_default();
            let preview = if text.len() > 512 {
                format!("{}...", &text[..512])
            } else {
                text
            };
            serde_json::json!({"probe_kind": probe_kind, "method": "GET", "status": status, "body_preview": preview})
        }
        Ok(Err(error)) => {
            serde_json::json!({"probe_kind": probe_kind, "method": "GET", "error": format!("{error}")})
        }
        Err(_) => serde_json::json!({"probe_kind": probe_kind, "method": "GET", "timeout": true}),
    }
}

async fn http_post_governance(
    client: &reqwest::Client,
    url: &str,
    access: &str,
    body: &serde_json::Value,
    timeout_ms: u64,
) -> serde_json::Value {
    let request = client.post(url).bearer_auth(access).json(body);
    match tokio::time::timeout(Duration::from_millis(timeout_ms), request.send()).await {
        Ok(Ok(response)) => {
            let status = response.status().as_u16();
            let text = response.text().await.unwrap_or_default();
            let preview = if text.len() > 1024 {
                format!("{}...", &text[..1024])
            } else {
                text
            };
            serde_json::json!({"probe_kind": "governance_reconcile_http", "method": "POST", "status": status, "body_preview": preview})
        }
        Ok(Err(error)) => {
            serde_json::json!({"probe_kind": "governance_reconcile_http", "method": "POST", "error": format!("{error}")})
        }
        Err(_) => {
            serde_json::json!({"probe_kind": "governance_reconcile_http", "method": "POST", "timeout": true})
        }
    }
}

fn write_binlog(
    evidence_dir: Option<&Path>,
    run_id: &str,
    start: &(String, u64),
    end: &(String, u64),
    events: &[serde_json::Value],
) -> serde_json::Value {
    if let Some(dir) = evidence_dir {
        let _ = std::fs::create_dir_all(dir);
        let payload = serde_json::json!({
            "run": run_id,
            "start": {"file": start.0, "pos": start.1},
            "end": {"file": end.0, "pos": end.1},
            "events": events,
        });
        let _ = std::fs::write(
            dir.join(format!("binlog-{run_id}.json")),
            serde_json::to_vec_pretty(&payload).unwrap(),
        );
    }
    let xids: Vec<serde_json::Value> = events
        .iter()
        .filter(|event| event["event_type"] == "Xid")
        .map(|event| {
            serde_json::json!({
                "file": event["log_name"],
                "pos": event["pos"],
                "end_log_pos": event["end_log_pos"],
            })
        })
        .collect();
    serde_json::json!({
        "start_file": start.0,
        "start_pos": start.1,
        "end_file": end.0,
        "end_pos": end.1,
        "events": events.len(),
        "xids": xids,
    })
}

fn log_text(service: &Service) -> String {
    let mut text = std::fs::read_to_string(&service.log).unwrap_or_default();
    text.push('\n');
    text.push_str(
        &std::fs::read_to_string(service.log.with_extension("stderr")).unwrap_or_default(),
    );
    text
}

pub(crate) struct R2ProcessConfig<'a> {
    pub(crate) mode: R2ProcessMode,
    pub(crate) payments: &'a crate::snapshot::sdk_policy::payment_process::Payments,
    pub(crate) token_id: &'a str,
    pub(crate) services: R2ProcessServices<'a>,
    pub(crate) temporary: &'a TemporaryFiles,
    pub(crate) restart_manifest: &'a Path,
    pub(crate) variables: &'a [(String, String)],
    pub(crate) redactions: Arc<Vec<String>>,
    pub(crate) fence_cluster: Uuid,
    pub(crate) fence_node_one: Uuid,
    pub(crate) fence_incarnation_one: Uuid,
    pub(crate) fence_incarnation_one_restart: Uuid,
    pub(crate) fence_node_two: Uuid,
    pub(crate) fence_incarnation_two: Uuid,
    pub(crate) trustgraph_addr: std::net::SocketAddr,
    pub(crate) trustgraph_two_addr: std::net::SocketAddr,
    pub(crate) gateway_addr: std::net::SocketAddr,
    pub(crate) gateway_two_addr: std::net::SocketAddr,
    pub(crate) spec: &'a UnifiedInitialSpec,
}
impl Probe<'_> {
    pub(crate) async fn r2_process(&self, config: R2ProcessConfig<'_>) {
        let R2ProcessConfig {
            mode,
            payments,
            token_id,
            services,
            temporary,
            restart_manifest,
            variables,
            redactions,
            fence_cluster,
            fence_node_one,
            fence_incarnation_one,
            fence_incarnation_one_restart,
            fence_node_two,
            fence_incarnation_two,
            trustgraph_addr,
            trustgraph_two_addr,
            gateway_addr,
            gateway_two_addr,
            spec,
        } = config;
        let start = Instant::now();
        let run_id = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap_or_default();
        let evidence_dir = env::var_os("CASE3B_R2_PROCESS_LOG_DIR").map(PathBuf::from);
        let c = self.c;
        let batch = self.batch;
        let old_pid_one = services.first.child.id().expect("node one pid");
        let old_pid_two = services.second.child.id().expect("node two pid");
        let binlog_start = c.source.binlog_status();
        let source_version: String = sqlx::query_scalar("SELECT VERSION()")
            .fetch_one(self.pool)
            .await
            .unwrap();
        let witness_version: String = sqlx::query_scalar("SELECT VERSION()")
            .fetch_one(&c.witness.pool)
            .await
            .unwrap();
        let baseline = self.checkpoint(spec, 1, "r2_baseline").await;
        emit(
            mode,
            start,
            "baseline",
            serde_json::json!({
                "source_mysql_version": source_version,
                "witness_mysql_version": witness_version,
                "batch": batch.to_string(),
                "rule_set": self.rule.to_string(),
                "tenant": spec.tenant_id.to_string(),
                "node_one": fence_node_one.to_string(),
                "node_two": fence_node_two.to_string(),
                "incarnation_one": fence_incarnation_one.to_string(),
                "incarnation_two": fence_incarnation_two.to_string(),
                "old_pid_one": old_pid_one,
                "old_pid_two": old_pid_two,
                "source_checkpoint": {"generation": baseline.0 .0, "commitment": baseline.0 .1},
                "witness_checkpoint": {"generation": baseline.1 .0, "commitment": baseline.1 .1},
                "binlog_start": {"file": binlog_start.0, "pos": binlog_start.1},
                "http_baseline": [
                    http_probe(self.client, self.urls[0], Some(self.access), 3000, "authenticated_self_context_read_probe").await,
                    http_probe(self.client, self.urls[1], Some(self.access), 3000, "authenticated_self_context_read_probe").await,
                ],
            }),
        );

        if mode == R2ProcessMode::AppliedRestart {
            let e = payments
                .probe(self.pool, self.bases[0], self.access, token_id, "Applied")
                .await;
            emit(mode, start, "payment_before", e);
        }
        let held_publish = !matches!(mode, R2ProcessMode::AppliedRestart);
        if held_publish {
            c.first.pause_on_publish();
            c.gate.pause_on_publish();
        }
        let submit_started = Instant::now();
        let accepted_ms = self.send(submit_started).await;

        let gap = if held_publish {
            let deadline = Instant::now() + Duration::from_secs(35);
            let snapshot = loop {
                let held_one = c.first.held();
                let held_two = c.gate.held();
                let barrier = barrier_snapshot(self.pool, batch).await;
                let outbox = outbox_snapshot(self.pool, batch).await;
                let p1 = participant_snapshot(self.pool, batch, fence_node_one).await;
                let p2 = participant_snapshot(self.pool, batch, fence_node_two).await;
                let current = serde_json::json!({
                    "held": [held_one, held_two],
                    "barrier": barrier,
                    "outbox": outbox,
                    "node_one": p1,
                    "node_two": p2,
                });
                let ready = held_one > 0
                    && held_two > 0
                    && current["barrier"]["state"] == "PUBLISHED"
                    && current["barrier"]["transition_generation"] == 3
                    && !outbox.is_null()
                    && current["node_one"]["state"] == "FENCED"
                    && current["node_one"]["applied_acks"] == 0
                    && current["node_two"]["state"] == "FENCED"
                    && current["node_two"]["applied_acks"] == 0;
                if ready {
                    break current;
                }
                if Instant::now() >= deadline {
                    emit(mode, start, "gap_wait_timeout", current.clone());
                    panic!("source/witness committed PUBLISHED gap not reached");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            let wire = outbox_wire(self.pool, batch).await;
            let wire_digest = wire
                .as_ref()
                .map(|bytes| hex::encode(Sha256::digest(bytes)));
            let mut snapshot = snapshot;
            if let Some(object) = snapshot.as_object_mut() {
                object.insert("wire_digest".into(), serde_json::json!(wire_digest));
                object.insert("gate_one".into(), gate_snapshot(&c.first, wire.as_deref()));
                object.insert("gate_two".into(), gate_snapshot(&c.gate, wire.as_deref()));
            }
            let checkpoint = self.checkpoint(spec, 2, "published_pending_applied").await;
            let generation = rule_generation(self.pool, self.rule).await;
            let witnessed: i64 = sqlx::query_scalar(
                "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_witnessed_governance WHERE batch_id=? AND witness_generation=2",
            )
            .bind(batch.as_bytes().as_slice())
            .fetch_one(self.pool)
            .await
            .unwrap();
            let http = [
                http_probe(
                    self.client,
                    self.urls[0],
                    Some(self.access),
                    3000,
                    "authenticated_self_context_read_probe",
                )
                .await,
                http_probe(
                    self.client,
                    self.urls[1],
                    Some(self.access),
                    3000,
                    "authenticated_self_context_read_probe",
                )
                .await,
            ];
            let event = serde_json::json!({
                "accepted_elapsed_ms": accepted_ms,
                "snapshot": snapshot,
                "source_checkpoint": {"generation": checkpoint.0 .0, "commitment": checkpoint.0 .1},
                "witness_checkpoint": {"generation": checkpoint.1 .0, "commitment": checkpoint.1 .1},
                "rule_generation": generation,
                "witnessed_rows": witnessed,
                "http": http,
                "processes": {
                    "node_one_pid": old_pid_one,
                    "node_two_pid": old_pid_two,
                    "node_one_log_len": std::fs::metadata(&services.first.log).map(|m| m.len()).unwrap_or(0),
                    "node_two_log_len": std::fs::metadata(&services.second.log).map(|m| m.len()).unwrap_or(0),
                    "node_one_alive": services.first.child.try_wait().unwrap().is_none(),
                    "node_two_alive": services.second.child.try_wait().unwrap().is_none(),
                },
            });
            emit(mode, start, "published_pending_applied", event);
            assert_eq!(generation, 2);
            assert_eq!(witnessed, 1);
            assert_eq!(checkpoint.0, checkpoint.1);
            snapshot
        } else {
            let deadline = Instant::now() + Duration::from_secs(35);
            let snapshot = loop {
                let p1 = participant_snapshot(self.pool, batch, fence_node_one).await;
                let p2 = participant_snapshot(self.pool, batch, fence_node_two).await;
                let http = [
                    http_probe(
                        self.client,
                        self.urls[0],
                        Some(self.access),
                        3000,
                        "authenticated_self_context_read_probe",
                    )
                    .await,
                    http_probe(
                        self.client,
                        self.urls[1],
                        Some(self.access),
                        3000,
                        "authenticated_self_context_read_probe",
                    )
                    .await,
                ];
                let current = serde_json::json!({
                    "barrier": barrier_snapshot(self.pool, batch).await,
                    "outbox": outbox_snapshot(self.pool, batch).await,
                    "node_one": p1,
                    "node_two": p2,
                    "http": http,
                });
                let ready = current["node_one"]["applied_acks"] == 1
                    && current["node_two"]["applied_acks"] == 1
                    && current["http"][0]["status"] == 403
                    && current["http"][1]["status"] == 403;
                if ready {
                    break current;
                }
                if Instant::now() >= deadline {
                    emit(mode, start, "applied_wait_timeout", current.clone());
                    panic!("both nodes did not reach APPLIED/403 before applied restart");
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            };
            let checkpoint = self.checkpoint(spec, 2, "applied_before_restart").await;
            let generation = rule_generation(self.pool, self.rule).await;
            emit(
                mode,
                start,
                "applied_before_restart",
                serde_json::json!({
                    "accepted_elapsed_ms": accepted_ms,
                    "snapshot": snapshot,
                    "source_checkpoint": {"generation": checkpoint.0 .0, "commitment": checkpoint.0 .1},
                    "witness_checkpoint": {"generation": checkpoint.1 .0, "commitment": checkpoint.1 .1},
                    "rule_generation": generation,
                    "processes": {
                        "node_one_pid": old_pid_one,
                        "node_two_pid": old_pid_two,
                        "node_one_log_len": std::fs::metadata(&services.first.log).map(|m| m.len()).unwrap_or(0),
                        "node_two_log_len": std::fs::metadata(&services.second.log).map(|m| m.len()).unwrap_or(0),
                    },
                }),
            );
            snapshot
        };
        let _ = gap;
        if held_publish {
            let e = payments
                .probe(self.pool, self.bases[0], self.access, token_id, "Unknown")
                .await;
            emit(mode, start, "payment_during_fence", e);
        }
        let release_wire = outbox_wire(self.pool, batch).await;

        if mode == R2ProcessMode::ReleaseBoth {
            let gates_before = serde_json::json!({
                "node_one": gate_snapshot(&c.first, release_wire.as_deref()),
                "node_two": gate_snapshot(&c.gate, release_wire.as_deref()),
            });
            let release_started = Instant::now();
            c.first.block(false);
            c.gate.block(false);
            let unblocked = !c.first.blocked() && !c.gate.blocked();
            let deadline = Instant::now() + Duration::from_secs(35);
            let final_snapshot = loop {
                let p1 = participant_snapshot(self.pool, batch, fence_node_one).await;
                let p2 = participant_snapshot(self.pool, batch, fence_node_two).await;
                let http = [
                    http_probe(
                        self.client,
                        self.urls[0],
                        Some(self.access),
                        1000,
                        "authenticated_self_context_read_probe",
                    )
                    .await,
                    http_probe(
                        self.client,
                        self.urls[1],
                        Some(self.access),
                        1000,
                        "authenticated_self_context_read_probe",
                    )
                    .await,
                ];
                let current = serde_json::json!({
                    "node_one": p1,
                    "node_two": p2,
                    "http": http,
                    "outbox": outbox_snapshot(self.pool, batch).await,
                });
                let ready = current["node_one"]["applied_acks"] == 1
                    && current["node_two"]["applied_acks"] == 1
                    && current["http"][0]["status"] == 403
                    && current["http"][1]["status"] == 403;
                if ready || Instant::now() >= deadline {
                    break current;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            };
            let p1_final = final_snapshot["node_one"].clone();
            let p2_final = final_snapshot["node_two"].clone();
            let converged = p1_final["applied_acks"] == 1
                && p2_final["applied_acks"] == 1
                && final_snapshot["http"][0]["status"] == 403
                && final_snapshot["http"][1]["status"] == 403;
            let ack_one =
                ack_applied_count(self.pool, batch, fence_node_one, fence_incarnation_one).await;
            let ack_two =
                ack_applied_count(self.pool, batch, fence_node_two, fence_incarnation_two).await;
            let gates_after = serde_json::json!({
                "node_one": gate_snapshot(&c.first, release_wire.as_deref()),
                "node_two": gate_snapshot(&c.gate, release_wire.as_deref()),
            });
            let classification = if converged {
                "both_applied"
            } else {
                "not_converged"
            };
            let final_checkpoint = self.checkpoint(spec, 2, "release_both_final").await;
            let final_rule_generation = rule_generation(self.pool, self.rule).await;
            emit(
                mode,
                start,
                "both_released_observed",
                serde_json::json!({
                    "unblocked": unblocked,
                    "gates_before": gates_before,
                    "gates_after_release": gates_after,
                    "release_elapsed_ms": release_started.elapsed().as_millis() as u64,
                    "converged": converged,
                    "classification": classification,
                    "final": final_snapshot,
                    "ack_history_applied": {"node_one": ack_one, "node_two": ack_two},
                    "wire_digest": release_wire.as_ref().map(|bytes| hex::encode(Sha256::digest(bytes))),
                    "rule_generation": final_rule_generation,
                    "source_checkpoint": {"generation": final_checkpoint.0 .0, "commitment": final_checkpoint.0 .1},
                    "witness_checkpoint": {"generation": final_checkpoint.1 .0, "commitment": final_checkpoint.1 .1},
                }),
            );
            assert!(converged);
            let e = payments
                .probe(self.pool, self.bases[1], self.access, token_id, "Denied")
                .await;
            emit(mode, start, "payment_after_release", e);
            assert!(unblocked, "both gates must be really unblocked");
            c.first.block(false);
            c.gate.block(false);
            let second_shutdown = services.second.stop_tolerant().await;
            let gateway_shutdown = services.gateway.stop_tolerant().await;
            let gateway_two_shutdown = services.gateway_two.stop_tolerant().await;
            let identity_shutdown = services.identity.stop_tolerant().await;
            let identity_two_shutdown = services.identity_two.stop_tolerant().await;
            let first_shutdown = services.first.stop_tolerant().await;
            temporary.export_logs();
            emit(
                mode,
                start,
                "cleanup",
                serde_json::json!({
                    "services_stopped": true,
                    "shutdown": {
                        "second": status_json(second_shutdown),
                        "gateway": status_json(gateway_shutdown),
                        "gateway_two": status_json(gateway_two_shutdown),
                        "identity": status_json(identity_shutdown),
                        "identity_two": status_json(identity_two_shutdown),
                        "first": status_json(first_shutdown),
                    },
                    "gates_unblocked": !c.first.blocked() && !c.gate.blocked(),
                    "gate_one": gate_snapshot(&c.first, release_wire.as_deref()),
                    "gate_two": gate_snapshot(&c.gate, release_wire.as_deref()),
                }),
            );
            return;
        }

        if mode == R2ProcessMode::DelayedStop {
            let delay_ms = env::var("CASE3B_R2_DELAY_MS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(5000);
            let delay_started = Instant::now();
            while delay_started.elapsed() < Duration::from_millis(delay_ms) {
                assert!(
                    services.first.child.try_wait().unwrap().is_none(),
                    "old node exited during delay"
                );
                let p1 = participant_snapshot(self.pool, batch, fence_node_one).await;
                assert_eq!(p1["state"], "FENCED");
                assert_eq!(p1["applied_acks"], 0);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            emit(
                mode,
                start,
                "delay_observation",
                serde_json::json!({
                    "delay_ms": delay_ms,
                    "elapsed_ms": delay_started.elapsed().as_millis() as u64,
                    "node_one": participant_snapshot(self.pool, batch, fence_node_one).await,
                    "barrier": barrier_snapshot(self.pool, batch).await,
                    "gate_held": [c.first.held(), c.gate.held()],
                    "gates": {
                        "node_one": gate_snapshot(&c.first, release_wire.as_deref()),
                        "node_two": gate_snapshot(&c.gate, release_wire.as_deref()),
                    },
                    "old_pid_alive": services.first.child.id(),
                }),
            );
        }

        let old_log_len = std::fs::metadata(&services.first.log)
            .map(|m| m.len())
            .unwrap_or(0);
        let kill_started = Instant::now();
        let (old_exit_signal, old_exit_code, exited_ms) = if mode == R2ProcessMode::AppliedRestart {
            services.first.stop_graceful().await;
            let pid_gone = unsafe { libc::kill(i32::try_from(old_pid_one).unwrap(), 0) } != 0;
            assert!(
                pid_gone,
                "old node PID still exists after graceful shutdown"
            );
            (None, Some(0), kill_started.elapsed().as_millis() as u64)
        } else {
            assert!(
                services.first.child.try_wait().unwrap().is_none(),
                "old node not alive before kill"
            );
            let pid = services.first.child.id().unwrap();
            services.first.child.start_kill().expect("kill old node");
            let status = tokio::time::timeout(Duration::from_secs(15), services.first.child.wait())
                .await
                .expect("old node did not exit after kill")
                .unwrap();
            let _pid_gone = unsafe { libc::kill(i32::try_from(pid).unwrap(), 0) } != 0;
            (
                status.signal(),
                status.code(),
                kill_started.elapsed().as_millis() as u64,
            )
        };
        let pid_alive_after = unsafe { libc::kill(i32::try_from(old_pid_one).unwrap(), 0) } == 0;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let p1_after = participant_snapshot(self.pool, batch, fence_node_one).await;
        let late_applied: i64 = sqlx::query_scalar(
            "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND incarnation_id=? AND ack_phase='APPLIED'",
        )
        .bind(batch.as_bytes().as_slice())
        .bind(fence_node_one.as_bytes().as_slice())
        .bind(fence_incarnation_one.as_bytes().as_slice())
        .fetch_one(self.pool)
        .await
        .unwrap();
        let log_len_after_stop = std::fs::metadata(&services.first.log)
            .map(|m| m.len())
            .unwrap_or(0);
        let close_started = Instant::now();
        while close_started.elapsed() < Duration::from_secs(5) && c.first.active() > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let old_tcp_closed = c.first.active() == 0;
        let old_tcp_closed_ms = close_started.elapsed().as_millis() as u64;
        let first_deliveries_before_restart =
            release_wire.as_deref().map(|wire| c.first.deliveries(wire));
        let first_opened_before_restart = c.first.opened();
        emit(
            mode,
            start,
            "old_process_stopped",
            serde_json::json!({
                "old_pid": old_pid_one,
                "exit_signal": old_exit_signal,
                "exit_code": old_exit_code,
                "exited_ms": exited_ms,
                "pid_alive_after": pid_alive_after,
                "old_incarnation": fence_incarnation_one.to_string(),
                "late_applied_acks": late_applied,
                "participant_after_stop": p1_after,
                "barrier": barrier_snapshot(self.pool, batch).await,
                "log_len_before": old_log_len,
                "log_len_after": log_len_after_stop,
                "gate_held": [c.first.held(), c.gate.held()],
                "old_tcp_closed": old_tcp_closed,
                "old_tcp_closed_ms": old_tcp_closed_ms,
                "first_deliveries_before_restart": first_deliveries_before_restart,
                "first_opened_before_restart": first_opened_before_restart,
                "gates": {
                    "node_one": gate_snapshot(&c.first, release_wire.as_deref()),
                    "node_two": gate_snapshot(&c.gate, release_wire.as_deref()),
                },
                "http_node_one": http_probe(self.client, self.urls[0], Some(self.access), 3000, "authenticated_self_context_read_probe").await,
            }),
        );
        assert!(
            old_tcp_closed,
            "old node TCP connection was not observed closed"
        );
        assert!(!pid_alive_after, "old node PID still alive after stop");
        if mode == R2ProcessMode::AppliedRestart {
            assert_eq!(old_exit_code, Some(0));
            assert_eq!(p1_after["state"], "APPLIED");
            assert_eq!(p1_after["applied_acks"], 1);
            assert_eq!(late_applied, 1);
        } else {
            assert_eq!(late_applied, 0, "old node late APPLIED receipt observed");
            assert_eq!(p1_after["state"], "FENCED");
            assert_eq!(p1_after["applied_acks"], 0);
            assert_eq!(old_exit_signal, Some(libc::SIGKILL));
        }

        // Release only the gate for the replaced node; the broker retains the
        // unacknowledged PUBLISHED delivery for the node's durable queue.
        c.first.block(false);

        let mut restart_variables = variables.to_vec();
        if let Some(entry) = restart_variables
            .iter_mut()
            .find(|(key, _)| key == "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST")
        {
            entry.1 = restart_manifest.to_string_lossy().into_owned();
        } else {
            panic!("missing session fence node manifest variable");
        }
        let mut restarted = spawn(
            temporary,
            "trustgraph-restart",
            "astral-trustgraph",
            trustgraph_addr,
            &restart_variables,
            redactions.clone(),
        );
        let new_pid = restarted.child.id().expect("new node pid");
        emit(
            mode,
            start,
            "restart_spawned",
            serde_json::json!({
                "new_pid": new_pid,
                "new_incarnation": fence_incarnation_one_restart.to_string(),
                "manifest_time": start.elapsed().as_millis() as u64,
            }),
        );
        let restart_started = Instant::now();
        let mut observed_http_statuses: Vec<u16> = Vec::new();
        let mut last_probe_error: Option<String> = None;
        let mut child_exit: Option<std::process::ExitStatus> = None;
        let deadline = Instant::now()
            + Duration::from_secs(if mode == R2ProcessMode::AppliedRestart {
                45
            } else {
                35
            });
        let mut applied_http = serde_json::Value::Null;
        let mut new_connection_opened = false;
        let mut new_connection_delivery_observed = false;
        loop {
            if c.first.opened() > first_opened_before_restart || c.first.active() > 0 {
                new_connection_opened = true;
            }
            if release_wire
                .as_deref()
                .zip(first_deliveries_before_restart)
                .is_some_and(|(wire, before)| c.first.deliveries(wire) > before)
            {
                new_connection_delivery_observed = true;
            }
            if let Some(status) = restarted.child.try_wait().unwrap() {
                child_exit = Some(status);
                break;
            }
            if mode == R2ProcessMode::AppliedRestart {
                let member = member_snapshot(self.pool, fence_cluster, fence_node_one).await;
                let read = http_probe(
                    self.client,
                    self.urls[0],
                    Some(self.access),
                    1000,
                    "authenticated_self_context_read_probe",
                )
                .await;
                if member["state"] == "READY"
                    && member["incarnation"]
                        == hex::encode(fence_incarnation_one_restart.as_bytes())
                    && read["status"] == 403
                {
                    applied_http = read;
                    break;
                }
            }
            let probe = http_probe(
                self.client,
                &format!("http://{trustgraph_addr}/__unified-startup-probe"),
                None,
                500,
                "unauthenticated_startup_probe",
            )
            .await;
            if let Some(status) = probe["status"].as_u64() {
                let status = status as u16;
                if !observed_http_statuses.contains(&status) {
                    observed_http_statuses.push(status);
                }
            } else if let Some(error) = probe["error"].as_str() {
                last_probe_error = Some(error.to_string());
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let child_alive = restarted.child.try_wait().unwrap().is_none();
        let restart_log = log_text(&restarted);
        let worker_failure = restart_log.contains("observe_notice")
            || restart_log.contains("governance publication delivery failed");
        let interesting_lines: Vec<String> = restart_log
            .lines()
            .filter(|line| {
                line.contains("observe_notice")
                    || line.contains("governance publication")
                    || line.contains("stopped serving")
                    || line.contains("session fence worker stopped")
                    || line.contains("lease worker stopped")
                    || line.contains("worker failed")
            })
            .map(|line| {
                let mut text = if line.len() > 320 {
                    format!("{}...", &line[..320])
                } else {
                    line.to_string()
                };
                for value in redactions.iter().filter(|value| !value.is_empty()) {
                    text = text.replace(value, "[redacted]");
                }
                text
            })
            .take(30)
            .collect();
        let final_checkpoint = if mode == R2ProcessMode::AppliedRestart {
            self.checkpoint(spec, 2, "after_applied_restart").await
        } else {
            self.checkpoint(spec, 2, "after_restart").await
        };
        let p1_final = participant_snapshot(self.pool, batch, fence_node_one).await;
        let p2_final = participant_snapshot(self.pool, batch, fence_node_two).await;
        let member_final = member_snapshot(self.pool, fence_cluster, fence_node_one).await;
        let transitions = member_transitions(self.pool, fence_cluster, fence_node_one).await;
        let barrier_final = barrier_snapshot(self.pool, batch).await;
        let outbox_final = outbox_snapshot(self.pool, batch).await;
        let recovery_sets: i64 = sqlx::query_scalar(
            "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_gf_recovery_set WHERE cluster_id=? AND node_id=?",
        )
        .bind(fence_cluster.as_bytes().as_slice())
        .bind(fence_node_one.as_bytes().as_slice())
        .fetch_one(self.pool)
        .await
        .unwrap();
        let recovery_claims: i64 = sqlx::query_scalar(
            "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_gf_recovery_claim c JOIN unified_auth_gf_recovery_set s USING(operation_id) WHERE s.cluster_id=? AND s.node_id=? AND c.batch_id=?",
        )
        .bind(fence_cluster.as_bytes().as_slice())
        .bind(fence_node_one.as_bytes().as_slice())
        .bind(batch.as_bytes().as_slice())
        .fetch_one(self.pool)
        .await
        .unwrap();
        let http_after = [
            http_probe(
                self.client,
                self.urls[0],
                Some(self.access),
                3000,
                "authenticated_self_context_read_probe",
            )
            .await,
            http_probe(
                self.client,
                self.urls[1],
                Some(self.access),
                3000,
                "authenticated_self_context_read_probe",
            )
            .await,
        ];
        let reconcile = http_post_governance(
            self.client,
            &format!("{}{UNIFIED_GOVERNANCE_RECONCILE_PATH}", self.bases[1]),
            self.access,
            &self.change,
            5000,
        )
        .await;
        let startup_probe_after = http_probe(
            self.client,
            &format!("http://{trustgraph_addr}/__unified-startup-probe"),
            None,
            2000,
            "unauthenticated_startup_probe",
        )
        .await;
        let first_gate_after = gate_snapshot(&c.first, release_wire.as_deref());
        let second_gate_after = gate_snapshot(&c.gate, release_wire.as_deref());
        let member_ready = member_final["state"] == "READY"
            && member_final["node_generation"] == 5
            && member_final["incarnation"] == hex::encode(fence_incarnation_one_restart.as_bytes());
        let old_fenced_preserved = p1_final["state"] == "FENCED"
            && p1_final["applied_acks"] == 0
            && p1_final["node_generation"] == 2
            && p1_final["incarnation"] == hex::encode(fence_incarnation_one.as_bytes());
        let classification = if mode == R2ProcessMode::AppliedRestart {
            if member_ready && child_alive && http_after[0]["status"] == 403 {
                "recovered_serving"
            } else if member_ready && !child_alive {
                "recovered_then_exited"
            } else if !member_ready && !child_alive {
                "process_exited_before_ready"
            } else {
                "not_converged"
            }
        } else if !member_ready {
            "recovery_not_ready"
        } else if worker_failure && !child_alive {
            "worker_failed_process_exited"
        } else if child_alive && http_after[0]["status"] == 403 {
            "recovered_serving"
        } else if child_alive {
            "ready_process_alive_without_terminal"
        } else {
            "process_exited_without_worker_failure"
        };
        let binlog_end = c.source.binlog_status();
        let binlog_events = c.source.binlog_events_since(&binlog_start);
        let binlog = write_binlog(
            evidence_dir.as_deref(),
            &run_id,
            &binlog_start,
            &binlog_end,
            &binlog_events,
        );
        emit(
            mode,
            start,
            if mode == R2ProcessMode::AppliedRestart {
                "applied_restart_observed"
            } else {
                "restart_observed"
            },
            serde_json::json!({
                "classification": classification,
                "member_ready": member_ready,
                "old_fenced_preserved": old_fenced_preserved,
                "new_pid": new_pid,
                "new_incarnation": fence_incarnation_one_restart.to_string(),
                "child_exit": child_exit.as_ref().map(|status| serde_json::json!({
                    "code": status.code(),
                    "signal": status.signal(),
                    "success": status.success(),
                })),
                "child_alive_after_timeout": child_alive,
                "restart_elapsed_ms": restart_started.elapsed().as_millis() as u64,
                "observed_http_statuses": observed_http_statuses,
                "last_probe_error": last_probe_error,
                "worker_failure_observed": worker_failure,
                "interesting_log_lines": interesting_lines,
                "member_final": member_final,
                "member_transitions": transitions,
                "participant_one_final": p1_final,
                "participant_two_final": p2_final,
                "barrier_final": barrier_final,
                "outbox_final": outbox_final,
                "recovery_sets": recovery_sets,
                "recovery_claims": recovery_claims,
                "source_checkpoint": {"generation": final_checkpoint.0 .0, "commitment": final_checkpoint.0 .1},
                "witness_checkpoint": {"generation": final_checkpoint.1 .0, "commitment": final_checkpoint.1 .1},
                "http_after": http_after,
                "applied_http": applied_http,
                "startup_probe_after": startup_probe_after,
                "reconcile_gateway2": reconcile,
                "gate_after": {
                    "node_one": first_gate_after,
                    "node_two": second_gate_after,
                },
                "new_connection_opened": new_connection_opened,
                "new_connection_delivery_observed": new_connection_delivery_observed,
                "release_wire": release_wire.as_ref().map(|bytes| hex::encode(Sha256::digest(bytes))),
                "binlog": binlog,
            }),
        );

        assert!(
            child_alive && member_ready && !worker_failure,
            "replacement did not survive: {classification}"
        );
        if mode != R2ProcessMode::AppliedRestart {
            assert!(new_connection_delivery_observed);
            assert_eq!(
                ack_applied_count(self.pool, batch, fence_node_one, fence_incarnation_one).await,
                0
            );
        }
        if held_publish {
            assert!(old_fenced_preserved);
        }
        // Release the peer, then prove the replacement and the original peer
        // serve the new rules. An isolated 503 is not a policy denial.
        c.gate.block(false);
        c.first.block(false);
        let until = Instant::now() + Duration::from_secs(45);
        let mut stable = 0;
        loop {
            let http = self.both().await;
            assert!(!http.contains(&200), "stale grant after restart");
            if http == [403, 403] {
                stable += 1;
            } else {
                stable = 0;
            }
            if stable == 3 || Instant::now() >= until {
                let original = participant_snapshot(self.pool, batch, fence_node_one).await;
                let peer = participant_snapshot(self.pool, batch, fence_node_two).await;
                let replacements:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_replacement_receipt WHERE batch_id=? AND node_id=? AND incarnation_id=? AND node_generation=5")
                    .bind(batch.as_bytes().as_slice()).bind(fence_node_one.as_bytes().as_slice()).bind(fence_incarnation_one_restart.as_bytes().as_slice())
                    .fetch_one(self.pool).await.unwrap();
                emit(
                    mode,
                    start,
                    "post_release",
                    serde_json::json!({
                        "replacement_receipts":replacements,
                        "http":http, "stable":stable, "original":original,"peer":peer
                    }),
                );
                assert_eq!(replacements, if held_publish { 1 } else { 0 });
                assert_eq!(original["applied_acks"], if held_publish { 0 } else { 1 });
                assert_eq!(peer["applied_acks"], 1);
                assert_eq!(stable, 3, "read paths did not converge");
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        for i in 0..2 {
            let mut e = payments
                .probe(self.pool, self.bases[i], self.access, token_id, "Denied")
                .await;
            e["node"] = serde_json::json!(i + 1);
            emit(mode, start, "payment_after_restart", e);
        }
        // Both gates are explicitly released before stopping the peer/cleanup;
        // the release-both control records peer receipt and ACK evidence.
        c.first.block(false);
        c.gate.block(false);
        let gates_unblocked = !c.first.blocked() && !c.gate.blocked();
        if child_alive {
            if mode == R2ProcessMode::AppliedRestart {
                restarted.stop_graceful().await;
            } else {
                let pid = restarted.child.id().unwrap();
                let _ = restarted.child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(10), restarted.child.wait()).await;
                emit(
                    mode,
                    start,
                    "cleanup_note",
                    serde_json::json!({"killed_restart_pid": pid}),
                );
            }
        }
        let second_shutdown = services.second.stop_tolerant().await;
        let gateway_shutdown = services.gateway.stop_tolerant().await;
        let gateway_two_shutdown = services.gateway_two.stop_tolerant().await;
        let identity_shutdown = services.identity.stop_tolerant().await;
        let identity_two_shutdown = services.identity_two.stop_tolerant().await;
        temporary.export_logs();
        emit(
            mode,
            start,
            "cleanup",
            serde_json::json!({
                "services_stopped": true,
                "shutdown": {
                    "second": status_json(second_shutdown),
                    "gateway": status_json(gateway_shutdown),
                    "gateway_two": status_json(gateway_two_shutdown),
                    "identity": status_json(identity_shutdown),
                    "identity_two": status_json(identity_two_shutdown),
                },
                "gates_unblocked": gates_unblocked,
                "gate_one": gate_snapshot(&c.first, release_wire.as_deref()),
                "gate_two": gate_snapshot(&c.gate, release_wire.as_deref()),
                "gateway_addr": gateway_addr.to_string(),
                "gateway_two_addr": gateway_two_addr.to_string(),
                "trustgraph_two_addr": trustgraph_two_addr.to_string(),
            }),
        );
    }
}
