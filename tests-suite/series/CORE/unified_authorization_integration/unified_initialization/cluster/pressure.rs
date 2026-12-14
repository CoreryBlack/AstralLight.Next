//! Linux, isolated Case 3a containers, TrustGraph built with test-support.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::task::JoinSet;

fn worker_count() -> usize {
    match env::var("CASE3A_PRESSURE_WORKERS").as_deref() {
        Err(env::VarError::NotPresent) | Ok("32") => 32,
        Ok("64") => 64,
        _ => panic!("expected 32 or 64 pressure workers"),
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
    let response = client.get(url).bearer_auth(token).send().await.unwrap();
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap();
    if status == 200 {
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["ruleSetId"],
            id
        );
    }
    status
}

impl Probe<'_> {
    // Keep a writer's exclusive lock on the exact target until both HTTP
    // reads finish. A locking SELECT would wait until the timeout here.
    async fn read_during_target_lock(&self) {
        let mut writer = self.pool.begin().await.unwrap();
        let generation: u64 = sqlx::query_scalar(
            "SELECT generation FROM unified_auth_rule_set WHERE rule_set_id=? FOR UPDATE",
        )
        .bind(self.rule.as_bytes().as_slice())
        .fetch_one(&mut *writer)
        .await
        .unwrap();
        let start = Instant::now();
        let results = tokio::time::timeout(Duration::from_secs(8), async {
            futures_util::future::join_all(self.details().into_iter().map(|url| async move {
                let response = self
                    .client
                    .get(url)
                    .bearer_auth(self.access)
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
            }))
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

    pub(super) async fn warm_details(&self) {
        for url in self.details() {
            let start = Instant::now();
            loop {
                let status = detail(self.client, &url, self.access, &self.rule.to_string()).await;
                if status == 200 {
                    break;
                }
                assert!(
                    status == 503 && start.elapsed() < Duration::from_secs(10),
                    "detail HTTP {status}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    // A stable version has no fence transition. Require every concurrent
    // request to succeed, independently from the mixed read/write samples.
    async fn stable_wave(&self, nodes: [&Service; 2], phase: &str, count: usize) {
        let urls = self.details();
        let id = self.rule.to_string();
        let start = Instant::now();
        let statuses = futures_util::future::join_all(
            (0..count).map(|i| detail(self.client, &urls[i % 2], self.access, &id)),
        )
        .await;
        println!(
            "CLUSTER {}",
            json!({"event":"stable_wave","phase":phase,"elapsed_ms":start.elapsed().as_millis(),"rss_kib":rss_kib(nodes),"http":statuses})
        );
        assert!(statuses.iter().all(|s| *s == 200));
    }

    pub(in super::super) async fn pressure(
        &mut self,
        spec: &UnifiedInitialSpec,
        nodes: [&Service; 2],
    ) {
        let count = worker_count();
        self.warm_details().await;
        self.read_during_target_lock().await;
        self.stable_wave(nodes, "v1", count).await;
        let base = rss_kib(nodes);
        let mut peak = base;
        let mut workers = JoinSet::new();
        let stop = Arc::new(AtomicBool::new(false));
        let urls = self.details();
        for i in 0..count {
            let client = self.client.clone();
            let url = urls[i % 2].clone();
            let token = self.access.to_owned();
            let id = self.rule.to_string();
            let done = Arc::clone(&stop);
            workers.spawn(async move {
                let mut samples = Vec::new();
                while !done.load(Ordering::Acquire) && samples.len() < 256 {
                    let start = Instant::now();
                    let status = detail(&client, &url, &token, &id).await;
                    samples.push((status, start.elapsed().as_millis()));
                }
                (i % 2, samples)
            });
        }
        let start = Instant::now();
        let run = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            use futures_util::FutureExt;
            let result = std::panic::AssertUnwindSafe(self.incremental(spec))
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
        while let Some(result) = workers.join_next().await {
            let (i, rows) = result.unwrap();
            assert!(!rows.is_empty());
            samples[i].extend(rows);
        }
        let elapsed = start.elapsed().as_millis();
        if result.is_ok() {
            self.warm_details().await;
            self.read_during_target_lock().await;
            self.stable_wave(nodes, "v3", count).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let end = rss_kib(nodes);
        let mut passed = true;
        for (i, rows) in samples.iter_mut().enumerate() {
            rows.sort_by_key(|row| row.1);
            let mut codes = std::collections::BTreeMap::new();
            for (code, _) in rows.iter() {
                *codes.entry(*code).or_insert(0usize) += 1;
            }
            let log = std::fs::read_to_string(&nodes[i].log).unwrap();
            let evidence: Vec<_> = log.lines().filter(|s| s.starts_with("RULE_")).collect();
            let successes: Vec<_> = rows
                .iter()
                .filter(|row| row.0 == 200)
                .map(|row| row.1)
                .collect();
            let p95 = successes.get((successes.len() * 95).div_ceil(100).saturating_sub(1));
            println!(
                "CLUSTER {}",
                json!({"event":"pressure","node":i+1,"workers":count/2,"elapsed_ms":elapsed,"http":codes,"samples":rows.len(),"success_p95_ms":p95,"rss_kib":[base[i],peak[i],end[i]],"observations":evidence})
            );
            passed &= base[i] > 0 && end[i] > 0;
            passed &=
                codes.contains_key(&200) && codes.keys().all(|code| matches!(code, 200 | 503));
            // Both the verified V2 base and the exact V3 patch must be observed.
            // A successful Arc::get_mut proves exclusive ownership. Otherwise
            // require the weak reference to observe the old allocation retire.
            let Some(patch) = evidence.iter().position(|s| *s == "RULE_INSTALL 3 1 true") else {
                passed = false;
                continue;
            };
            passed &= evidence[..patch].contains(&"RULE_SHARED 512 512");
            passed &= evidence[patch + 1..].contains(&"RULE_SHARED 512 512");
            passed &= evidence[patch + 1..].iter().any(|line| {
                line.strip_prefix("RULE_IN_PLACE ")
                    .is_some_and(|elapsed| elapsed.parse::<u64>().is_ok())
                    || (line.starts_with("RULE_RELEASE 3 ")
                        && line.split_whitespace().nth(3) == Some("0"))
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
            passed,
            "both nodes must share and release the replaced rule"
        );
    }
}
