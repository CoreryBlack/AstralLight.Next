//! Linux, isolated Case 3a containers, TrustGraph built with test-support.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::task::JoinSet;

// Measure continuous successful reads for across the entire idle window.
// The publication phase is measured separately and may deliberately return 503.
const STEADY: Duration = Duration::from_millis(4500);

// No HTTP response can be substituted once the terminal has accepted
// bytes. Count a cut socket as unavailable, never as a successful read.
const INTERRUPTED: u16 = 0;

fn interrupted(e: &reqwest::Error) -> bool {
    use std::error::Error as _;
    if e.is_connect() || e.is_timeout() {
        return false;
    }
    let mut source = e.source();
    while let Some(error) = source {
        if error
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
            || error.downcast_ref::<std::io::Error>().is_some_and(|io| {
                matches!(
                    io.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                )
            })
        {
            return true;
        }
        source = error.source();
    }
    false
}

struct Sample {
    status: u16,
    latency_us: u64,
    generation: Option<u64>,
    steady: bool,
}

fn report_steady(node: usize, samples: &[Sample]) -> bool {
    // Samples arrive sorted by latency across all workers on this node.
    let mut codes = std::collections::BTreeMap::new();
    let mut latencies = Vec::new();
    let mut valid = true;
    for sample in samples.iter().filter(|s| s.steady) {
        *codes.entry(sample.status).or_insert(0usize) += 1;
        valid &= sample.status == 200 && sample.generation == Some(1);
        if sample.status == 200 {
            latencies.push(sample.latency_us);
        }
    }
    let percentile =
        |p: usize| latencies.get((latencies.len() * p).div_ceil(100).saturating_sub(1));
    println!(
        "CLUSTER {}",
        json!({"event":"steady", "node":node, "http":codes, "elapsed_ms":STEADY.as_millis(),
            "successful_rps":latencies.len() as f64 / STEADY.as_secs_f64(),
            "p50_us":percentile(50), "p95_us":percentile(95), "p99_us":percentile(99)})
    );
    valid && !latencies.is_empty()
}

// Report all HTTP outcomes and silence between successful responses. A
// queued request does not count as successful throughput until the full body
// has been received and validated.
fn report_cutover(
    node: usize,
    samples: &[Sample],
    elapsed_ms: u128,
    longest_gap_us: u64,
    workers: usize,
) -> bool {
    let mut codes = std::collections::BTreeMap::new();
    let mut latencies = Vec::new();
    let mut success = 0;
    for sample in samples {
        if sample.status == 200 {
            success += 1;
        }
        if !sample.steady {
            *codes.entry(sample.status).or_insert(0usize) += 1;
            latencies.push(sample.latency_us);
        }
    }
    let percentile =
        |p: usize| latencies.get((latencies.len() * p).div_ceil(100).saturating_sub(1));
    let interrupted = codes.get(&INTERRUPTED).copied().unwrap_or_default();
    let unavailable = codes.get(&503).copied().unwrap_or_default() + interrupted;
    let window_ms = elapsed_ms.saturating_sub(STEADY.as_millis()).max(1);
    println!(
        "CLUSTER {}",
        json!({"event":"cutover","node":node,"http":codes,"elapsed_ms":window_ms,
        "all_phase_successful_rps":success as f64 * 1000.0 / elapsed_ms as f64,
        "change_phase_successful_rps":codes.get(&200).copied().unwrap_or_default() as f64 * 1000.0 / window_ms as f64,
        "p50_us":percentile(50),"p95_us":percentile(95),"p99_us":percentile(99),"max_us":latencies.last(),
        "interrupted":interrupted,"unavailable":unavailable,"worst_client_gap_us":longest_gap_us})
    );
    // In-flight responses may be invalidated once per publication. Repeated
    // 503 storms and hiding failure in a multi-second wait both fail.
    unavailable <= 2 * workers && longest_gap_us < 2_000_000 && codes.contains_key(&200)
}

fn worker_count() -> usize {
    match env::var("CASE3A_PRESSURE_WORKERS").as_deref() {
        Err(env::VarError::NotPresent) | Ok("32") => 32,
        Ok("64") => 64,
        Ok("128") => 128,
        _ => panic!("expected 32, 64 or 128 pressure workers"),
    }
}

fn rss_kib(nodes: [&Service; 2]) -> [u64; 2] {
    nodes.map(|node| {
        let pid = node.child.id().unwrap();
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .unwrap_or("0")
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    })
}

async fn detail(client: &reqwest::Client, url: &str, token: &str, id: &str) -> u16 {
    observed_detail(client, url, token, id).await.0
}

async fn observed_detail(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    id: &str,
) -> (u16, Option<u64>) {
    let response = match client.get(url).bearer_auth(token).send().await {
        Ok(r) => r,
        Err(e) if interrupted(&e) => return (INTERRUPTED, None),
        Err(e) => panic!("unexpected detail transport error: {}", e.without_url()),
    };
    let status = response.status().as_u16();
    let body = match response.bytes().await {
        Ok(bytes) => bytes,
        Err(e) if interrupted(&e) => return (INTERRUPTED, None),
        Err(e) => panic!("unexpected detail body error: {}", e.without_url()),
    };
    if status != 200 {
        return (status, None);
    }
    let body: Value = serde_json::from_slice(&body).unwrap();
    let generation = body["generation"].as_u64().unwrap();
    assert_eq!(body["ruleSetId"], id);
    assert!((1..=3).contains(&generation));
    assert_eq!(body["version"], format!("v{generation}"));
    (status, Some(generation))
}

impl Probe<'_> {
    async fn read_without_authority_tables(&self) {
        self.read_while_locked(
            "locked_authority_tables",
            "LOCK TABLES memory_user WRITE, memory_identity_card WRITE,
            memory_tenant WRITE, memory_user_card WRITE, unified_auth_session WRITE,
            unified_auth_session_family WRITE, memory_card_rule_set_binding WRITE,
            unified_auth_access_token WRITE, unified_auth_credential WRITE,
            memory_rule_set WRITE, memory_rule_set_version WRITE,
            unified_auth_registry_head WRITE, unified_auth_resource WRITE,
            unified_auth_resource_action WRITE, unified_auth_tenant_tree_head WRITE",
            "SELECT generation FROM memory_rule_set WHERE rule_set_id=?",
            self.rule,
            async {
                let [a, b] = self.details();
                let id = self.rule.to_string();
                let (contexts, first, second) = tokio::join!(
                    self.both(),
                    detail(self.client, &a, self.access[0], &id),
                    detail(self.client, &b, self.access[1], &id)
                );
                [contexts[0], contexts[1], first, second]
            },
        )
        .await;

        // Collection membership and published business data stay available.
        // Both signed page requests must authorize without any actor reads.
        self.read_while_locked(
            "locked_collection_actor",
            "LOCK TABLES memory_user WRITE, memory_identity_card WRITE,
            memory_user_card WRITE, unified_auth_session WRITE,
            unified_auth_session_family WRITE, memory_card_rule_set_binding WRITE,
            unified_auth_access_token WRITE, unified_auth_credential WRITE,
            unified_auth_registry_head WRITE, unified_auth_resource WRITE,
            unified_auth_resource_action WRITE",
            "SELECT CAST(COUNT(*) AS UNSIGNED) FROM memory_user WHERE user_id=?",
            self.user,
            async {
                let page = |index: usize, next: bool| {
                    let base = self.bases[index];
                    let mut url = format!("{base}/main/api/v1/rule-sets");
                    if next {
                        url.push_str(&format!("?after={}", self.rule));
                    }
                    async move {
                        let response = self
                            .client
                            .get(url)
                            .bearer_auth(self.access[index])
                            .send()
                            .await
                            .unwrap();
                        let status = response.status().as_u16();
                        if status == 200 {
                            let body = response.json::<Value>().await.unwrap();
                            let items = body["items"].as_array().unwrap();
                            if next {
                                assert!(items.is_empty());
                            } else {
                                assert_eq!(items.len(), 1);
                                assert_eq!(items[0]["ruleSetId"], self.rule.to_string());
                                assert!(items[0].get("content").is_none());
                            }
                        }
                        status
                    }
                };
                let (first, second, third, fourth) =
                    tokio::join!(page(0, false), page(1, false), page(0, true), page(1, true));
                [first, second, third, fourth]
            },
        )
        .await;
    }

    // Keep a writer's exclusive lock on the exact target until both HTTP
    // reads finish. A locking SELECT would wait until the timeout here.
    async fn read_during_target_lock(&self) {
        let mut writer = self.pool.begin().await.unwrap();
        let generation: u64 = sqlx::query_scalar(
            "SELECT generation FROM memory_rule_set WHERE rule_set_id=? FOR UPDATE",
        )
        .bind(self.rule.as_bytes().as_slice())
        .fetch_one(&mut *writer)
        .await
        .unwrap();
        let start = Instant::now();
        let results = tokio::time::timeout(Duration::from_secs(8), async {
            futures_util::future::join_all(self.details().into_iter().enumerate().map(
                |(index, url)| async move {
                    let response = self
                        .client
                        .get(url)
                        .bearer_auth(self.access[index])
                        .send()
                        .await
                        .unwrap();
                    let status = response.status();
                    assert_eq!(status, reqwest::StatusCode::OK);
                    let body = response.json::<Value>().await.unwrap();
                    assert_eq!(body["ruleSetId"], self.rule.to_string());
                    assert_eq!(body["generation"], generation);
                    assert_eq!(body["version"], format!("v{generation}"));
                    status.as_u16()
                },
            ))
            .await
        })
        .await;
        writer.rollback().await.unwrap();
        let statuses = results.expect("detail read blocked on a writer's row lock");
        println!(
            "CLUSTER {}",
            json!({"event":"locked_target_read","generation":generation,"http":statuses,"elapsed_ms":start.elapsed().as_millis()})
        );
    }

    fn details(&self) -> [String; 2] {
        self.bases
            .map(|base| format!("{base}/main/api/v1/rule-sets/{}", self.rule))
    }

    pub(super) async fn warm_details(&self, generation: u64) -> Arc<[u8]> {
        let mut reference = None;
        for (index, url) in self.details().into_iter().enumerate() {
            let response = self
                .client
                .get(url)
                .bearer_auth(self.access[index])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let bytes = response.bytes().await.unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["ruleSetId"], self.rule.to_string());
            assert_eq!(body["generation"], generation);
            let digest = astral_types::unified_authorization::rule_set_version_digest(
                body["version"].as_str().unwrap().as_bytes(),
                body["content"].as_str().unwrap().as_bytes(),
                body["timestamp"].as_str().unwrap().as_bytes(),
            );
            assert_eq!(body["hash"], hex::encode(digest));
            if let Some(previous) = &reference {
                assert!(
                    previous == &bytes,
                    "different detail encodings across nodes"
                );
            }
            reference = Some(bytes);
        }
        println!(
            "CLUSTER {}",
            json!({"event":"verified_detail","generation":generation,"both":true})
        );
        Arc::from(reference.unwrap().as_ref())
    }

    // A stable version has no fence transition. Require every concurrent
    // request to succeed, independently from the mixed read/write samples.
    async fn stable_wave(&self, nodes: [&Service; 2], phase: &str, count: usize) {
        let urls = self.details();
        let id = self.rule.to_string();
        let start = Instant::now();
        let statuses = futures_util::future::join_all(
            (0..count).map(|i| detail(self.client, &urls[i % 2], self.access[i % 2], &id)),
        )
        .await;
        println!(
            "CLUSTER {}",
            json!({"event":"stable_wave","phase":phase,"elapsed_ms":start.elapsed().as_millis(),"rss_kib":rss_kib(nodes),"http":statuses})
        );
        assert!(statuses.iter().all(|s| *s == 200));
    }

    pub(super) async fn persistence_head(&self) -> (u64, Vec<u8>) {
        // A durable head proves storage progress only. HTTP checks below
        // separately prove the local result and delivery boundary.
        let (source, rev, digest): (Vec<u8>, u64, Vec<u8>) = sqlx::query_as(
            "SELECT source_authority,generation,source_commitment FROM unified_auth_rollback_head",
        )
        .fetch_one(self.pool)
        .await
        .unwrap();
        let observed:(u64,Vec<u8>)=sqlx::query_as(
            "SELECT generation,source_commitment FROM unified_witness_head WHERE source_authority=? AND pending_operation IS NULL")
            .bind(source).fetch_one(&self.c.witness.pool).await.unwrap();
        assert_eq!((rev, digest), observed);
        observed
    }

    // No HTTP retries or fresh materialization are permitted.
    async fn continuous_reads(&self, nodes: [&Service; 2]) {
        for (index, base) in self.bases.iter().enumerate() {
            let url = format!("{base}/main/api/v1/rule-sets");
            let page = self
                .client
                .get(&url)
                .bearer_auth(self.access[index])
                .send()
                .await
                .unwrap();
            assert_eq!(page.status(), reqwest::StatusCode::OK);
            let result = page.json::<Value>().await.unwrap();
            assert_eq!(result["items"].as_array().unwrap().len(), 1);
            assert_eq!(result["items"][0]["ruleSetId"], self.rule.to_string());
            assert!(result["items"][0].get("content").is_none());
            let next = self
                .client
                .get(format!("{url}?after={}", self.rule))
                .bearer_auth(self.access[index])
                .send()
                .await
                .unwrap();
            assert_eq!(next.status(), reqwest::StatusCode::OK);
            assert_eq!(next.json::<Value>().await.unwrap()["items"], json!([]));
        }
        let old = self.persistence_head().await;
        let baselines = || {
            nodes.map(|n| {
                std::fs::read_to_string(&n.log)
                    .unwrap()
                    .matches("verified generation baseline")
                    .count()
            })
        };
        let before = baselines();
        let started = Instant::now();
        let mut samples = 0;
        while started.elapsed() < Duration::from_millis(4500) {
            assert_eq!(self.both().await, [200, 200]);
            samples += 2;
            tokio::time::sleep(Duration::from_millis(160)).await;
        }
        let head = self.persistence_head().await;
        assert_eq!(head, old);
        assert_eq!(before, [1, 1]);
        assert_eq!(baselines(), before);
        println!(
            "CLUSTER {}",
            json!({"event":"continuous_memory","samples":samples,"witnessed":head.0,"elapsed_ns":started.elapsed().as_nanos(),"builds":before})
        );
    }

    // Keep the original full JSON workload below. These separate steady
    // windows distinguish small responses from full transfers verified
    // byte for byte against the decoded and hashed V1 on both nodes.
    async fn measure_reads(&self, count: usize, detail: Option<Arc<[u8]>>) {
        let (event, urls) = if detail.is_some() {
            ("steady_bytes", self.details())
        } else {
            ("steady_context", self.urls.map(str::to_owned))
        };
        let mut workers = JoinSet::new();
        let start = Instant::now();
        for i in 0..count {
            let client = self.client.clone();
            let url = urls[i % 2].clone();
            let reference = detail.clone();
            let token = self.access[i % 2].to_owned();
            let user = self.user.to_string();
            workers.spawn(async move {
                let mut latencies = Vec::new();
                let mut bytes = 0usize;
                while start.elapsed() < STEADY {
                    let issued = Instant::now();
                    let response = client.get(&url).bearer_auth(&token).send().await.unwrap();
                    assert_eq!(response.status(), reqwest::StatusCode::OK);
                    let body = response.bytes().await.unwrap();
                    if let Some(reference) = &reference {
                        assert!(body.as_ref() == reference.as_ref(), "changed V1 body");
                    } else {
                        let data: Value = serde_json::from_slice(&body).unwrap();
                        assert_eq!(data["userId"], user);
                    }
                    bytes += body.len();
                    latencies.push(issued.elapsed().as_micros() as u64);
                }
                assert!(!latencies.is_empty());
                (i % 2, bytes, latencies)
            });
        }
        let mut samples = [Vec::new(), Vec::new()];
        let mut payload = [0usize; 2];
        while let Some(result) = workers.join_next().await {
            let (node, bytes, latencies) = result.unwrap();
            payload[node] += bytes;
            samples[node].extend(latencies);
        }
        let elapsed = start.elapsed();
        for (node, mut rows) in samples.into_iter().enumerate() {
            rows.sort_unstable();
            let p = |pct: usize| rows[(rows.len() * pct).div_ceil(100) - 1];
            println!(
                "CLUSTER {}",
                json!({"event":event,"node":node+1,"workers":count/2,
                    "elapsed_us":elapsed.as_micros(),"http":{"200":rows.len()},
                    "body_bytes":payload[node],"successful_rps":rows.len() as f64 / elapsed.as_secs_f64(),
                    "p50_us":p(50),"p95_us":p(95),"p99_us":p(99)})
            );
        }
    }

    pub(in super::super) async fn pressure(
        &mut self,
        spec: &UnifiedInitialSpec,
        nodes: [&Service; 2],
    ) {
        let first_batch = self.batch;
        let count = worker_count();
        let reference = self.warm_details(1).await;
        self.continuous_reads(nodes).await;
        self.read_without_authority_tables().await;
        self.read_during_target_lock().await;
        self.stable_wave(nodes, "v1", count).await;
        match env::var("CASE3A_MEASURE_READS").as_deref() {
            Ok("1") => {
                self.measure_reads(count, None).await;
                self.measure_reads(count, Some(reference)).await;
            }
            Err(env::VarError::NotPresent) => drop(reference),
            _ => panic!("expected CASE3A_MEASURE_READS=1 or unset"),
        }
        let base = rss_kib(nodes);
        let mut peak = base;
        let mut workers = JoinSet::new();
        let stop = Arc::new(AtomicBool::new(false));
        let reached_v3 = Arc::new(AtomicUsize::new(0));
        let urls = self.details();
        let start = Instant::now();
        let steady_until = start + STEADY;
        for i in 0..count {
            let client = self.client.clone();
            let url = urls[i % 2].clone();
            let token = self.access[i % 2].to_owned();
            let id = self.rule.to_string();
            let done = Arc::clone(&stop);
            let reached = reached_v3.clone();
            let accepted = self.accepted_generation.clone();
            workers.spawn(async move {
                let mut samples = Vec::new();
                let mut latest = 0;
                let mut last_success = start;
                let mut longest_gap_us = 0;
                // Track every client across both publications. Exhausting the
                // sample budget before V3 is a failed coverage assertion.
                while !done.load(Ordering::Acquire) && samples.len() < 4096 {
                    let required = accepted.load(Ordering::Acquire);
                    let issued = Instant::now();
                    let (status, generation) = observed_detail(&client, &url, &token, &id).await;
                    if let Some(generation) = generation {
                        assert!(
                            generation >= required,
                            "client {i} served stale data after acceptance"
                        );
                        let success = Instant::now();
                        longest_gap_us =
                            longest_gap_us.max((success - last_success).as_micros() as u64);
                        last_success = success;
                        assert!(generation >= latest, "client {i} saw a version regression");
                        if generation == 3 && latest < 3 {
                            reached.fetch_add(1, Ordering::Release);
                        }
                        latest = generation;
                    }
                    let completed = Instant::now();
                    samples.push(Sample {
                        status,
                        latency_us: (completed - issued).as_micros() as u64,
                        generation,
                        steady: completed < steady_until,
                    });
                }
                (
                    i % 2,
                    samples,
                    longest_gap_us.max(last_success.elapsed().as_micros() as u64),
                )
            });
        }
        let run = async {
            tokio::time::sleep_until(steady_until.into()).await;
            use futures_util::FutureExt;
            let result = std::panic::AssertUnwindSafe(async {
                self.incremental(spec).await;
                tokio::time::timeout(Duration::from_secs(15), async {
                    while reached_v3.load(Ordering::Acquire) < count {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .expect("all pressure clients must observe V3");
            })
            .catch_unwind()
            .await;
            stop.store(true, Ordering::Release);
            result
        };
        let monitor = async {
            while !stop.load(Ordering::Acquire) {
                let current = rss_kib(nodes);
                for i in 0..2 {
                    peak[i] = peak[i].max(current[i]);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let (result, ()) = tokio::join!(run, monitor);
        let mut samples = [Vec::new(), Vec::new()];
        let mut gaps = [0; 2];
        while let Some(result) = workers.join_next().await {
            let (i, rows, gap) = result.unwrap();
            gaps[i] = gaps[i].max(gap);
            assert!(!rows.is_empty());
            samples[i].extend(rows);
        }
        let elapsed = start.elapsed().as_millis();
        if result.is_ok() {
            self.warm_details(3).await;
            self.read_during_target_lock().await;
            self.stable_wave(nodes, "v3", count).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let end = rss_kib(nodes);
        let mut passed = true;
        let mut decided = [0; 2];
        for (i, rows) in samples.iter_mut().enumerate() {
            rows.sort_unstable_by_key(|row| row.latency_us);
            passed &= report_steady(i + 1, rows);
            passed &= report_cutover(i + 1, rows, elapsed, gaps[i], count / 2);
            let runtime = std::fs::read_to_string(&nodes[i].log).unwrap();
            // The old partition leases no longer exist. Prove that both
            // batches passed one issuer decision and all local activations.
            let mut decisions = Vec::new();
            let mut activations = Vec::new();
            for line in runtime.lines() {
                let Ok(log) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                let fields = &log["fields"];
                if fields["message"] != "generation timing" || fields["completed"] != true {
                    continue;
                }
                let Some(op) = fields["operation"].as_str() else {
                    continue;
                };
                match fields["phase"].as_str() {
                    Some("finalize_commit") => decisions.push(op.to_owned()),
                    Some("activate") => activations.push(op.to_owned()),
                    _ => {}
                }
            }
            let ids = [first_batch.to_string(), self.batch.to_string()];
            let keep = |id: &String| ids.contains(id);
            decisions.retain(keep);
            activations.retain(keep);
            decided[i] = decisions.len();
            passed &= activations == ids && (decisions.is_empty() || decisions == ids);
            println!(
                "CLUSTER {}",
                json!({"event":"writer_progress","node":i+1,"decisions":decisions,"activations":activations})
            );
            let mut codes = std::collections::BTreeMap::new();
            let mut generations = std::collections::BTreeMap::new();
            for row in rows.iter() {
                *codes.entry(row.status).or_insert(0usize) += 1;
                if let Some(generation) = row.generation {
                    *generations.entry(generation).or_insert(0usize) += 1;
                }
            }
            let log = nodes[i].stderr();
            let evidence: Vec<_> = log.lines().filter(|s| s.starts_with("RULE_")).collect();
            let successes: Vec<_> = rows
                .iter()
                .filter(|row| row.status == 200)
                .map(|row| row.latency_us / 1000)
                .collect();
            let p95 = successes.get((successes.len() * 95).div_ceil(100).saturating_sub(1));
            println!(
                "CLUSTER {}",
                json!({"event":"pressure","node":i+1,"workers":count/2,"elapsed_ms":elapsed,"http":codes,"generations":generations,"samples":rows.len(),"success_p95_ms":p95,"rss_kib":[base[i],peak[i],end[i]],"observations":evidence})
            );
            passed &= base[i] > 0 && end[i] > 0;
            passed &= generations.keys().copied().eq(1..=3);
            passed &= codes.contains_key(&200)
                && codes
                    .keys()
                    .all(|code| matches!(*code, 200 | 503 | INTERRUPTED));
            // Both the verified V2 base and the exact V3 patch must be observed.
            // The old allocation must retire after the immutable root switch.
            let Some(patch) = evidence.iter().position(|s| *s == "RULE_INSTALL 3 1 true") else {
                passed = false;
                continue;
            };
            let Some(base_install) = evidence[..patch]
                .iter()
                .position(|s| matches!(*s, "RULE_INSTALL 2 512 false" | "RULE_INSTALL 2 1 true"))
            else {
                passed = false;
                continue;
            };
            passed &= evidence[base_install + 1..patch].contains(&"RULE_SHARED 512 512");
            passed &= evidence[patch + 1..].contains(&"RULE_SHARED 512 512");
            passed &= evidence[patch + 1..].iter().any(|line| {
                line.starts_with("RULE_RELEASE 3 ") && line.split_whitespace().nth(3) == Some("0")
            });
        }
        if let Err(error) = result {
            for node in nodes {
                eprintln!(
                    "{}",
                    node.diagnostics()
                        .lines()
                        .rev()
                        .take(8)
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
            std::panic::resume_unwind(error);
        }
        assert!(
            matches!(decided, [0, 2] | [2, 0]),
            "one issuer must finalize both exact operations: {decided:?}"
        );
        assert!(
            passed,
            "both nodes must share and release rules and meet the cutover budget"
        );
    }
}
