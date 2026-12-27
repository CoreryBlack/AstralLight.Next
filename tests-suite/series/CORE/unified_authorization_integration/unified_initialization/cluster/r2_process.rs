//! Three combined production processes with separate journals. A missing
//! APPLIED after process loss cannot be filled by a new boot. Release-both
//! and clean restart are independent controls for the same policy change.
use super::*;
use crate::snapshot::sdk_policy::payment_process::Payments;
use std::{os::unix::process::ExitStatusExt, path::Path, time::Instant};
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
    sqlx::query_scalar("SELECT generation FROM memory_rule_set WHERE rule_set_id=?")
        .bind(rule.as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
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

impl Probe<'_> {
    async fn transaction(
        &self,
        payments: &Payments,
        index: usize,
        access: &str,
        login: AuthorizationId,
        expected: &str,
    ) {
        let token: Vec<u8> = sqlx::query_scalar(
            "SELECT access_token_id FROM unified_auth_session_issue WHERE operation_id=?",
        )
        .bind(login.as_bytes().as_slice())
        .fetch_one(self.pool)
        .await
        .unwrap();
        let token = AuthorizationId::from_bytes(token.try_into().unwrap()).to_string();
        payments
            .probe(self.pool, self.bases[index], access, &token, expected)
            .await;
    }
    async fn await_visible(&self, scenario: &Scenario<'_>) {
        tokio::time::timeout(BUDGET, async {
            loop {
                let [a, b] = self.both().await;
                let c = scenario.read_third(self.client).await;
                assert!(
                    [a, b, c].into_iter().all(|s| matches!(s, 503 | 403)),
                    "old output after publication"
                );
                if [a, b, c] == [403; 3] {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
        })
        .await
        .expect("activation on all three nodes");
        self.distribution(&["profile", "sdk-pay"]).await;
        assert!(self.receipt(0, "APPLIED").await && self.receipt(1, "APPLIED").await);
        let applied:i64=sqlx::query_scalar("SELECT CAST(COUNT(DISTINCT node_id) AS SIGNED) FROM unified_auth_gf_ack_history WHERE batch_id=? AND ack_phase='APPLIED' AND OCTET_LENGTH(signature)=64")
            .bind(self.batch.as_bytes().as_slice()).fetch_one(self.pool).await.unwrap();
        assert_eq!(applied, 3);
    }

    pub(in super::super) async fn r2_process(
        &self,
        scenario: Scenario<'_>,
        [a, b, c]: [&mut Service; 3],
        mode: R2ProcessMode,
        payments: &Payments,
        logins: &[AuthorizationId],
    ) {
        let start = Instant::now();
        let batch = self.batch;
        let lab = self.c;
        let spec = scenario.spec;
        let binlog = lab.source.binlog_status();
        let (node, old) = self.members[0];
        let next = scenario.incarnation;
        let baseline = self.checkpoint(spec, 1, "r2_baseline").await;
        assert_eq!(baseline.0, baseline.1);
        assert_eq!(self.both().await, [200; 2]);
        assert_eq!(scenario.read_third(self.client).await, 200);
        emit(
            mode,
            start,
            "baseline",
            json!({"boot":old,"node":node,"batch":batch,"checkpoint":baseline.0,"pids":[a.child.id(),b.child.id(),c.child.id()]}),
        );
        let clean = mode == R2ProcessMode::AppliedRestart;
        if clean {
            self.transaction(payments, 0, self.access[0], logins[0], "Applied")
                .await;
        } else {
            lab.first.pause_on_publish();
            lab.gate.pause_on_publish();
        }
        let accepted = self.send(start).await;
        if !clean {
            let wire = tokio::time::timeout(Duration::from_secs(25), async {
                loop {
                    if lab.first.held() != 0 && lab.gate.held() != 0 {
                        if let Some(wire) = outbox_wire(self.pool, batch).await {
                            if lab.first.observed(&wire) && lab.gate.observed(&wire) {
                                break wire;
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            })
            .await
            .expect("both delivery streams must hold the exact PUBLISHED bytes");
            let p1 = participant_snapshot(self.pool, batch, node).await;
            let p2 = participant_snapshot(self.pool, batch, self.members[1].0).await;
            for p in [&p1, &p2] {
                assert_eq!(p["state"], "FENCED");
                assert_eq!(p["fenced_acks"], 1);
                assert_eq!(p["applied_acks"], 0);
            }
            let barrier = barrier_snapshot(self.pool, batch).await;
            let outbox = outbox_snapshot(self.pool, batch).await;
            assert_eq!(barrier["state"], "PUBLISHED");
            assert_eq!(outbox["wire_digest_matches"], true);
            assert_eq!(rule_generation(self.pool, self.rule).await, 2);
            assert_eq!(self.both().await, [503; 2]);
            assert_eq!(scenario.read_third(self.client).await, 503);
            self.transaction(payments, 1, self.access[1], logins[1], "Unknown")
                .await;
            emit(
                mode,
                start,
                "held",
                json!({"accepted_ms":accepted,"participants":[p1,p2],
                "barrier":barrier,"outbox":outbox,"http":[503,503,503],
                "gates":[gate_snapshot(&lab.first,Some(&wire)),gate_snapshot(&lab.gate,Some(&wire))]}),
            );
        }
        let committed = self.checkpoint(spec, 2, "r2_committed").await;
        assert_eq!(committed.0, committed.1);
        assert_eq!(committed.0 .0, baseline.0 .0 + 1);
        assert_ne!(committed.0 .1, baseline.0 .1);
        let witnessed:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_witnessed_governance WHERE batch_id=? AND witness_generation=?")
            .bind(batch.as_bytes().as_slice()).bind(committed.0.0).fetch_one(self.pool).await.unwrap();
        assert_eq!(witnessed, 1);
        if mode == R2ProcessMode::DelayedStop {
            let wait = env::var("CASE3B_R2_DELAY_MS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(5000);
            assert!((1..=20000).contains(&wait));
            let delay = Instant::now();
            while delay.elapsed() < Duration::from_millis(wait) {
                assert!(a.child.try_wait().unwrap().is_none());
                assert_eq!(self.both().await, [503, 503]);
                assert_eq!(ack_applied_count(self.pool, batch, node, old).await, 0);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            emit(
                mode,
                start,
                "delay_observation",
                json!({"delay_ms":wait,"blocked":true}),
            );
        }
        if mode == R2ProcessMode::ReleaseBoth {
            lab.first.block(false);
            lab.gate.block(false);
            self.await_visible(&scenario).await;
            for (i, &login) in logins[..2].iter().enumerate() {
                self.transaction(payments, i, self.access[i], login, "Denied")
                    .await;
            }
            tokio::join!(a.stop_graceful(), b.stop_graceful(), c.stop_graceful());
        } else {
            if clean {
                self.await_visible(&scenario).await;
                a.stop_graceful().await;
            } else {
                assert!(a.child.try_wait().unwrap().is_none());
                a.child.start_kill().unwrap();
                let exit = tokio::time::timeout(Duration::from_secs(15), a.child.wait())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(exit.signal(), Some(libc::SIGKILL));
            }
            tokio::time::timeout(Duration::from_secs(6), async {
                while lab.first.active() > 0 {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
            })
            .await
            .expect("the old process still has open connections");
            let state = participant_snapshot(self.pool, batch, node).await;
            assert_eq!(state["state"], if clean { "APPLIED" } else { "FENCED" });
            assert_eq!(
                ack_applied_count(self.pool, batch, node, old).await,
                i64::from(clean)
            );
            let initial = member_snapshot(self.pool, scenario.cluster, node).await;
            lab.first.block(false);
            let mut replacement = scenario.replacement();
            if clean {
                replacement.ready(scenario.addr).await;
                assert_eq!(self.get(0).await, 401);
                let (access, op) = scenario.fresh_session(self).await;
                for _ in 0..3 {
                    assert_eq!(self.read(0, &access).await, 403);
                    assert_eq!(self.get(1).await, 403);
                    assert_eq!(scenario.read_third(self.client).await, 403);
                }
                self.transaction(payments, 0, &access, op, "Denied").await;
                self.transaction(payments, 1, self.access[1], logins[1], "Denied")
                    .await;
                let member = member_snapshot(self.pool, scenario.cluster, node).await;
                assert_eq!(member["incarnation"], hex::encode(next.as_bytes()));
                assert_eq!(member["state"], "READY");
                assert_eq!(ack_applied_count(self.pool, batch, node, next).await, 0);
                emit(
                    mode,
                    start,
                    "clean_restart",
                    json!({"member":member,"old_session":401,"new_session":403,
                    "history":member_transitions(self.pool,scenario.cluster,node).await}),
                );
                tokio::join!(
                    replacement.stop_graceful(),
                    b.stop_graceful(),
                    c.stop_graceful()
                );
            } else {
                let exit = tokio::time::timeout(Duration::from_secs(40), async {
                    loop {
                        if let Some(exit) = replacement.child.try_wait().unwrap() {
                            break exit;
                        }
                        assert!(
                            tokio::net::TcpStream::connect(scenario.addr).await.is_err(),
                            "unclean replacement opened HTTP"
                        );
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                })
                .await
                .expect("unretired boot was not rejected");
                assert!(!exit.success());
                let diag = replacement.diagnostics();
                assert!(
                    diag.contains("generation recovery blocked by unretired boot"),
                    "unexpected replacement exit {exit}: {diag}"
                );
                assert_eq!(
                    initial,
                    member_snapshot(self.pool, scenario.cluster, node).await
                );
                lab.gate.block(false);
                tokio::time::timeout(Duration::from_secs(25), async {
                    while !self.receipt(1, "APPLIED").await {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                })
                .await
                .expect("peer did not apply its own delivery");
                for _ in 0..3 {
                    assert_eq!(self.get(1).await, 503);
                    assert_eq!(scenario.read_third(self.client).await, 503);
                }
                assert_eq!(participant_snapshot(self.pool, batch, node).await, state);
                assert_eq!(ack_applied_count(self.pool, batch, node, old).await, 0);
                assert_eq!(ack_applied_count(self.pool, batch, node, next).await, 0);
                self.transaction(payments, 1, self.access[1], logins[1], "Unknown")
                    .await;
                let (peer, control) = tokio::join!(b.stop_tolerant(), c.stop_tolerant());
                assert!(
                    !peer.2 && !control.2,
                    "uncertain boot unexpectedly departed"
                );
                emit(
                    mode,
                    start,
                    "unclean_restart_isolated",
                    json!({"old":state,"new_boot":next,
                    "replacement_exit":exit.code(),"replacement_acks":0,"peer_http":503,"control_http":503,
                    "peer_exit":status_json(peer),"control_exit":status_json(control)}),
                );
            }
        }
        assert!(!lab.first.blocked() && !lab.gate.blocked());
        let end = lab.source.binlog_status();
        let events = lab.source.binlog_events_since(&binlog);
        let run_id = env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap_or_else(|_| batch.to_string());
        assert!(
            run_id.len() <= 128
                && run_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
        let dir = env::var_os("CASE3B_R2_PROCESS_LOG_DIR").map(PathBuf::from);
        let tx = write_binlog(dir.as_deref(), &run_id, &binlog, &end, &events);
        assert!(!tx["xids"].as_array().unwrap().is_empty());
        emit(
            mode,
            start,
            "done",
            json!({"binlog":tx,"source":committed.0,"witness":committed.1}),
        );
    }
}
