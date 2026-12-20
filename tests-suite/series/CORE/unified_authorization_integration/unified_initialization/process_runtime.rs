//! Real service processes against an isolated writer with no legacy schema.

use super::*;
use std::{
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::{net::TcpListener, process::Child};

const FRESH_SCHEMA: &str =
    include_str!("../../../../../astral-db/fresh-schema/unified_authorization.sql");

struct TemporaryFiles(PathBuf, Mutex<Option<(PathBuf, Arc<Vec<String>>)>>);

impl TemporaryFiles {
    fn new() -> Self {
        let path = env::temp_dir().join(format!(
            "astral-unified-process-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path, Mutex::new(None))
    }

    fn configure_log_export(&self, dir: PathBuf, redactions: Arc<Vec<String>>) {
        *self.1.lock().unwrap() = Some((dir, redactions));
    }

    fn export_logs(&self) {
        let export = self.1.lock().unwrap().clone();
        let Some((dir, redactions)) = export else {
            return;
        };
        std::fs::create_dir_all(&dir).unwrap();
        let Ok(entries) = std::fs::read_dir(&self.0) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_text = name.to_string_lossy();
            if !(name_text.ends_with(".log") || name_text.ends_with(".stderr")) {
                continue;
            }
            let mut text = std::fs::read_to_string(entry.path()).unwrap_or_default();
            for value in redactions.iter().filter(|value| !value.is_empty()) {
                text = text.replace(value, "[redacted]");
            }
            let _ = std::fs::write(dir.join(name_text.as_ref()), text);
        }
    }

    // Extract only the phase and timing of coordination events. Under
    // pressure, subsequent HTTP failures can hide the first cause of a stop.
    fn report_partition_events(&self, name: &str) {
        use std::io::BufRead;
        let Ok(log) = std::fs::File::open(self.0.join(format!("{name}.log"))) else {
            return;
        };
        let mut recent = std::collections::VecDeque::new();
        for line in std::io::BufReader::new(log).lines().map_while(Result::ok) {
            if !line.contains("partition") && !line.contains("fence_node") {
                continue;
            }
            let Ok(event) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            let fields = &event["fields"];
            let Some(message) = fields["message"].as_str() else {
                continue;
            };
            if !matches!(
                message,
                "partition read baseline"
                    | "partition read lease observation"
                    | "partition read continuity lost"
                    | "partition read renewal blocked"
                    | "partition lease unavailable"
                    | "partition publisher advanced after all applied"
                    | "mixed recovery lease member check failed"
                    | "mixed local service lease update rejected"
                    | "owned mixed candidate service lease renewal failed"
                    | "governance publication delivery failed"
                    | "governance publication observation failed"
                    | "governance publication content failed"
                    | "governance APPLIED persistence failed"
                    | "partition source witness rejected operation"
            ) {
                continue;
            }
            let result = serde_json::json!({"node":name,"time":event["timestamp"],"event":message,
                "stage":fields["stage"],"preparing":fields["preparing"],"outcome":fields["outcome"],"elapsed_ms":fields["elapsed_ms"],"epoch":fields["epoch"]});
            if recent.len() == 36 {
                recent.pop_front();
            }
            recent.push_back(result);
        }
        for item in recent {
            eprintln!("COORDINATION {item}");
        }
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(contents).unwrap();
        path
    }
}

impl Drop for TemporaryFiles {
    fn drop(&mut self) {
        self.export_logs();
        if std::thread::panicking() {
            for name in [
                "trustgraph",
                "trustgraph-two",
                "trustgraph-restart",
                "trustgraph-two-restart",
            ] {
                self.report_partition_events(name);
            }
        }
        for name in [
            "application.yaml",
            "manifest.json",
            "root-schedule",
            "rollback-signer",
            "session-fence-node-one-restart.json",
            "session-fence-node-one.json",
            "session-fence-node-two.json",
            "session-barrier-identity.json",
            "trustgraph.log",
            "trustgraph-two.log",
            "trustgraph-two-restart.log",
            "session-fence-node-two-restart.json",
            "trustgraph-restart.log",
            "identity.log",
            "identity-two.log",
            "gateway.log",
            "gateway-two.log",
            "invalid.log",
            "invalid-schema.log",
            "invalid-fence-identity.log",
            "invalid-fence-trustgraph.log",
            "invalid-revocation-profile-identity.log",
            "invalid-revocation-profile-gateway.log",
        ] {
            let path = self.0.join(name);
            if name.ends_with(".log") {
                let _ = std::fs::remove_file(path.with_extension("stderr"));
            }
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}

async fn await_session_applied(
    pool: &sqlx::MySqlPool,
    operation: AuthorizationId,
    first: &mut Service,
    second: &mut Service,
) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let applied: i64 = sqlx::query_scalar("SELECT CAST(COUNT(DISTINCT node_id) AS SIGNED) FROM unified_auth_sf_ack_history WHERE operation_id=? AND ack_phase='APPLIED'")
                .bind(operation.as_bytes().as_slice()).fetch_one(pool).await.unwrap();
            if applied == 2 { break; }
            for node in [&mut *first, &mut *second] {
                assert!(node.child.try_wait().unwrap().is_none(), "session APPLIED failed: {}", node.diagnostics());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }).await.expect("both TrustGraph nodes did not attest session APPLIED");
}

struct Service {
    name: &'static str,
    child: Child,
    log: PathBuf,
    redactions: Arc<Vec<String>>,
}

impl Service {
    fn stderr(&self) -> String {
        std::fs::read_to_string(self.log.with_extension("stderr")).expect("service stderr")
    }

    fn diagnostics(&self) -> String {
        let mut text = std::fs::read_to_string(&self.log).unwrap_or_default();
        text.push('\n');
        text.push_str(&self.stderr());
        for value in self.redactions.iter().filter(|value| !value.is_empty()) {
            text = text.replace(value, "[redacted]");
        }
        text.chars()
            .rev()
            .take(12000)
            .collect::<String>()
            .chars()
            .rev()
            .collect()
    }

    async fn ready(&mut self, address: std::net::SocketAddr) {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "{} exited before serving ({status}): {}",
                    self.name,
                    self.diagnostics()
                );
            }
            if client
                .get(format!("http://{address}/__unified-startup-probe"))
                .send()
                .await
                .is_ok_and(|response| response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE)
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{} did not start: {}",
                self.name,
                self.diagnostics()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn stop_graceful(&mut self) {
        let pid = self.child.id().expect("owned service has a process id");
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "{} exited before shutdown: {}",
            self.name,
            self.diagnostics()
        );
        // SAFETY: the PID is obtained from this still-owned child immediately
        // above; SIGINT requests its ordinary bounded shutdown path.
        assert_eq!(
            unsafe { libc::kill(i32::try_from(pid).unwrap(), libc::SIGINT) },
            0
        );
        let status = tokio::time::timeout(Duration::from_secs(90), self.child.wait())
            .await
            .expect("service shutdown timed out")
            .unwrap();
        assert!(
            status.success(),
            "{} shutdown failed ({status}): {}",
            self.name,
            self.diagnostics()
        );
    }

    async fn stop(mut self) {
        self.stop_graceful().await;
    }

    /// Request graceful shutdown but return the observed exit instead of
    /// panicking. Used by R2 cleanup for a peer that may already be in a
    /// failed worker state after PUBLISHED rejection; the scenario assertions
    /// and structured event are emitted before cleanup.
    async fn stop_tolerant(&mut self) -> (Option<i32>, Option<i32>, bool) {
        if let Some(status) = self.child.try_wait().unwrap() {
            return (status.code(), status.signal(), status.success());
        }
        let pid = self.child.id().expect("owned service has a process id");
        if unsafe { libc::kill(i32::try_from(pid).unwrap(), libc::SIGINT) } != 0 {
            return (None, None, false);
        }
        match tokio::time::timeout(Duration::from_secs(90), self.child.wait()).await {
            Ok(Ok(status)) => (status.code(), status.signal(), status.success()),
            _ => {
                let _ = self.child.start_kill();
                let _ = self.child.wait().await;
                (None, None, false)
            }
        }
    }
}

fn binary(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
        .canonicalize()
        .unwrap();
    // Never report a release run against leftover debug services, or vice
    // versa. The runner and all three binaries must share one build profile.
    let runner = std::env::current_exe().unwrap().canonicalize().unwrap();
    let target = ["debug", "release"]
        .into_iter()
        .map(|profile| target.join(profile))
        .find(|dir| runner.starts_with(dir))
        .expect("the test binary must be inside the selected Cargo target");
    let path = target
        .join(name)
        .canonicalize()
        .expect("build the service binaries before this test");
    assert_eq!(path.parent(), Some(target.as_path()));
    path
}

fn spawn(
    temporary: &TemporaryFiles,
    name: &'static str,
    executable: &str,
    address: std::net::SocketAddr,
    variables: &[(String, String)],
    redactions: Arc<Vec<String>>,
) -> Service {
    let path = temporary.0.join(format!("{name}.log"));
    // Tracing and the rule-lifetime probes use independent stream locks.
    // A shared file lets JSON responses split a probe between format fields.
    let capture = |path: &Path| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
    };
    let sdk = temporary.0.join("payment-test-keys").is_file()
        && matches!(executable, "astral-trustgraph" | "astral-gateway");
    let mut command = if sdk {
        let mut cmd = tokio::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--ignored",
            "--nocapture",
            "--exact",
            "snapshot::sdk_policy::payment_process::sdk_payment_host_child",
        ]);
        cmd
    } else {
        tokio::process::Command::new(binary(executable))
    };
    command.env_clear();
    if sdk {
        command.env("PAYMENT_ROLE", executable);
    }
    if executable == "astral-trustgraph"
        && env::var("CASE3A_PARTITION").as_deref() == Ok("pressure")
    {
        command.env("ASTRAL_TEST_RULE_LIFETIME", "1");
    }
    command
        .current_dir(&temporary.0)
        .envs(variables.iter().map(|(key, value)| (key, value)))
        .env("LISTEN_ADDR", address.to_string())
        .stdout(Stdio::from(capture(&path)))
        .stderr(Stdio::from(capture(&path.with_extension("stderr"))))
        .kill_on_drop(true);
    Service {
        name,
        child: command.spawn().unwrap(),
        log: path,
        redactions,
    }
}

fn random_signing_seed(label: u8) -> (String, String) {
    let mut seed = [0u8; 32];
    let first = *Uuid::new_v4().as_bytes();
    let second = *Uuid::new_v4().as_bytes();
    seed[..16].copy_from_slice(&first);
    seed[16..].copy_from_slice(&second);
    seed[0] = seed[0].saturating_add(label).max(1);
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    (
        hex::encode(seed),
        hex::encode(signing_key.verifying_key().to_bytes()),
    )
}

async fn free_addresses() -> [std::net::SocketAddr; 7] {
    let mut listeners = Vec::with_capacity(7);
    for _ in 0..7 {
        listeners.push(
            TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap(),
        );
    }
    std::array::from_fn(|index| listeners[index].local_addr().unwrap())
}

#[path = "cluster.rs"]
mod cluster;

// Only retry a read with the exact server-issued cold-start hint. No
// mutation, steady-state wave or post-commit revocation probe uses this path.
async fn initialized_get(request: reqwest::RequestBuilder, expect_cold: bool) -> reqwest::Response {
    tokio::time::timeout(Duration::from_secs(15), async {
        for attempt in 0..12 {
            let response = request.try_clone().unwrap().send().await.unwrap();
            let cold = response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE
                && response
                    .headers()
                    .get_all(reqwest::header::RETRY_AFTER)
                    .iter()
                    .map(|v| v.as_bytes())
                    .eq([b"1".as_slice()]);
            if attempt == 0 && expect_cold {
                assert!(
                    cold,
                    "first authenticated request must only enqueue a baseline, HTTP {}",
                    response.status()
                );
            }
            if !cold {
                return response;
            }
            drop(response);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("partition did not initialize after 12 cold responses")
    })
    .await
    .expect("partition initialization timed out")
}

async fn deny_profile(
    spec: &UnifiedInitialSpec,
    mut rules: serde_json::Value,
    now: i64,
    pool: &MySqlPool,
) -> (AuthorizationId, serde_json::Value, [u8; 32], String, String) {
    let timestamp = now.to_string();
    let original_hash = rule_set_version_digest(
        spec.rule_version.as_bytes(),
        spec.rule_content.as_bytes(),
        timestamp.as_bytes(),
    );
    rules["rules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|rule| rule["ruleId"] == "profile")
        .unwrap()["effect"] = "DENY".into();
    if let Some(pay) = rules["rules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["ruleId"] == "sdk-pay")
    {
        pay["effect"] = "DENY".into();
    }
    let content = rules.to_string();
    let version = "v2";
    let next_hash =
        rule_set_version_digest(version.as_bytes(), content.as_bytes(), timestamp.as_bytes());
    let confirmed_at: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let batch_id = id();
    let change = serde_json::json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": spec.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": spec.rule_set_id, "generation": 1,
                "currentVersion": spec.rule_version, "currentHash": hex::encode(original_hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": spec.rule_set_id,
                "version": version, "content": content, "timestamp": timestamp,
                "hash": hex::encode(next_hash), "confirmation": {
                    "confirmationId": id(), "affectedScope": "tenant", "confirmedAt": confirmed_at.to_string()
                }}
        }]
    });
    (batch_id, change, next_hash, content, timestamp)
}

#[tokio::test]
#[ignore = "requires fresh guarded MySQL 8/RabbitMQ and built service binaries"]
async fn real_services_start_with_only_unified_schema_and_enforce_session_state() {
    run_services(ServiceRun::Configured).await;
}

enum ServiceRun<'a> {
    Configured,
    Sessions(&'a cluster::Cluster),
    Partition(&'a cluster::Cluster),
    R2ProcessPublishedGap(&'a cluster::Cluster),
    R2ProcessDelayedStop(&'a cluster::Cluster),
    R2ProcessAppliedRestart(&'a cluster::Cluster),
    R2ProcessReleaseBoth(&'a cluster::Cluster),
}

async fn run_services(run: ServiceRun<'_>) {
    let experiment = match run {
        ServiceRun::Configured => None,
        ServiceRun::Sessions(c)
        | ServiceRun::Partition(c)
        | ServiceRun::R2ProcessPublishedGap(c)
        | ServiceRun::R2ProcessDelayedStop(c)
        | ServiceRun::R2ProcessAppliedRestart(c)
        | ServiceRun::R2ProcessReleaseBoth(c) => Some(c),
    };
    let (
        pool,
        database,
        server,
        db_url,
        rabbit_url,
        witness_target,
        witness_url,
        witness_server,
        witness_database,
    ) = if let Some(c) = experiment {
        let db = &c.source;
        let w = &c.witness;
        (
            crate::isolated_pool_for(&db.name, &db.uuid, &db.url).await,
            db.name.clone(),
            db.uuid.clone(),
            db.url.clone(),
            c.broker.clone(),
            (
                w.pool.clone(),
                UnifiedDatabaseAuthority::new(w.uuid.parse().unwrap(), w.name.clone()).unwrap(),
            ),
            w.url.clone(),
            w.uuid.clone(),
            w.name.clone(),
        )
    } else {
        (
            isolated_pool().await,
            env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
            env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap(),
            env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap(),
            env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap(),
            crate::rollback_witness::witness_pool().await,
            env::var("ASTRAL_WITNESS_TEST_DATABASE_URL").unwrap(),
            env::var("ASTRAL_WITNESS_TEST_SERVER_UUID").unwrap(),
            env::var("ASTRAL_WITNESS_TEST_DATABASE").unwrap(),
        )
    };
    let broker_url = rabbit_url.clone();
    sqlx::raw_sql(FRESH_SCHEMA).execute(&pool).await.unwrap();
    let authority =
        UnifiedDatabaseAuthority::new(server.parse().unwrap(), database.clone()).unwrap();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(&pool)
        .await
        .unwrap();
    let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut spec = initial_spec(now, &password);
    let mut rules: serde_json::Value = serde_json::from_str(&spec.rule_content).unwrap();
    for (rule, resource, action) in [
        ("create-rule-set", "rule_set", "create"),
        ("read-rule-set", "rule_set", "read"),
        ("create-identity", "identity_users", "create"),
        ("read-user-card", "user_card", "read"),
    ] {
        rules["rules"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "ruleId": rule, "resource": resource, "action": action,
                "effect": "ALLOW", "ownerScope": "all"
            }));
    }
    if experiment.is_some() && env::var("CASE3A_PARTITION").as_deref() == Ok("pressure") {
        let rows = rules["rules"].as_array_mut().unwrap();
        for i in rows.len()..512 {
            rows.push(serde_json::json!({"ruleId":format!("load-{i}"),"resource":"user_card","action":"create","effect":"ALLOW","ownerScope":"all"}));
        }
    }
    let payment_run = matches!(
        run,
        ServiceRun::R2ProcessPublishedGap(_)
            | ServiceRun::R2ProcessDelayedStop(_)
            | ServiceRun::R2ProcessAppliedRestart(_)
            | ServiceRun::R2ProcessReleaseBoth(_)
    );
    if payment_run {
        for (resource, action) in [("purchase", "pay"), ("sdk_business_operation", "read")] {
            spec.resources.push(UnifiedInitialResource {
                resource: resource.into(),
                actions: vec![action.into()],
            });
            rules["rules"].as_array_mut().unwrap().push(serde_json::json!({
                "ruleId":format!("sdk-{action}"),"resource":resource,"action":action,"effect":"ALLOW","ownerScope":"all"
            }));
        }
    }
    spec.rule_content = rules.to_string();
    spec.resources.push(UnifiedInitialResource {
        resource: "identity_users".into(),
        actions: vec!["create".into()],
    });
    let plan = UnifiedInitialPlan::prepare(authority.clone(), spec.clone()).unwrap();
    apply_unified_initialization(&pool, &plan, &plan.digest(), Duration::from_secs(120))
        .await
        .unwrap();
    let legacy_tables: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('permission_rule','_sqlx_migrations')")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(legacy_tables, 0);

    let temporary = TemporaryFiles::new();
    // Independent pressure clients stay active until both changes finish.
    // Give each isolated Gateway a finite rate budget, keep its limiter
    // enabled and fail the workload on any 429. Service defaults are unchanged.
    if experiment.is_some() && env::var("CASE3A_PARTITION").as_deref() == Ok("pressure") {
        temporary.write(
            "application.yaml",
            b"rate_limit:\n  enabled: true\n  requests_per_second: 8192\n  burst_size: 256\n",
        );
    }
    let manifest = temporary.write(
        "manifest.json",
        &serde_json::to_vec(&plan.manifest()).unwrap(),
    );
    let access_secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let refresh_secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let gateway_secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let legacy_secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let payments = if payment_run {
        let identity = astral_types::unified_authorization::CandidateIdentity {
            user_id: spec.admin_user_id,
            identity_card_id: spec.admin_identity_card_id,
            user_card_id: spec.admin_user_card_id,
            tenant_id: spec.tenant_id,
        };
        Some(
            crate::snapshot::sdk_policy::payment_process::Payments::prepare(
                &pool,
                identity,
                seed,
                authority.fingerprint(),
            )
            .await,
        )
    } else {
        None
    };
    let signing_seed = hex::encode(seed);
    let governance_public = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
    );
    let (root_seed, root_key) = random_signing_seed(3);
    let schedule = crate::rollback_witness::provision_process_witness(
        witness_target,
        &pool,
        &authority,
        ed25519_dalek::SigningKey::from_bytes(
            &hex::decode(&root_seed).unwrap().try_into().unwrap(),
        ),
        ed25519_dalek::SigningKey::from_bytes(&seed),
        plan.digest(),
    )
    .await;
    let schedule_file = temporary.write("root-schedule", &schedule);
    // The governance rollback writer signs with the pinned witness root; the
    // seed is only read from this deployment-fixed key file and is never sent
    // to Identity, Gateway or any HTTP caller.
    let signer_file = temporary.write("rollback-signer", root_seed.clone().as_bytes());

    let fence_cluster = Uuid::new_v4();
    let fence_node_one = Uuid::new_v4();
    let fence_node_two = Uuid::new_v4();
    let fence_incarnation_one = Uuid::new_v4();
    let fence_incarnation_two = Uuid::new_v4();
    let (session_identity_seed, session_identity_public) = random_signing_seed(1);
    let (fence_node_one_seed, fence_node_one_public) = random_signing_seed(2);
    let (fence_node_two_seed, fence_node_two_public) = random_signing_seed(3);
    let fence_member_manifest = serde_json::json!([
        {"nodeId": fence_node_one.to_string(), "verificationKey": fence_node_one_public},
        {"nodeId": fence_node_two.to_string(), "verificationKey": fence_node_two_public},
    ]);
    let fence_membership = serde_json::json!({
        "clusterId": fence_cluster.to_string(),
        "membershipGeneration": 1u64,
        "members": fence_member_manifest,
    });
    let fence_manifest_one = temporary.write(
        "session-fence-node-one.json",
        &serde_json::to_vec(&serde_json::json!({
            "clusterId": fence_membership["clusterId"],
            "membershipGeneration": 1u64,
            "members": fence_member_manifest,
            "nodeId": fence_node_one.to_string(),
            "incarnationId": fence_incarnation_one.to_string(),
            "nodeGeneration": 1u64,
        }))
        .unwrap(),
    );
    let fence_manifest_two = temporary.write(
        "session-fence-node-two.json",
        &serde_json::to_vec(&serde_json::json!({
            "clusterId": fence_membership["clusterId"],
            "membershipGeneration": 1u64,
            "members": fence_member_manifest,
            "nodeId": fence_node_two.to_string(),
            "incarnationId": fence_incarnation_two.to_string(),
            "nodeGeneration": 1u64,
        }))
        .unwrap(),
    );
    let barrier_manifest = temporary.write(
        "session-barrier-identity.json",
        &serde_json::to_vec(&fence_membership).unwrap(),
    );
    let fence_incarnation_one_restart = Uuid::new_v4();
    let fence_manifest_one_restart = temporary.write(
        "session-fence-node-one-restart.json",
        &serde_json::to_vec(&serde_json::json!({
            "clusterId": fence_membership["clusterId"],
            "membershipGeneration": 1u64,
            "members": fence_member_manifest,
            "nodeId": fence_node_one.to_string(),
            "incarnationId": fence_incarnation_one_restart.to_string(),
            "nodeGeneration": 4u64,
        }))
        .unwrap(),
    );
    let redactions = Arc::new(vec![
        witness_url.clone(),
        db_url.clone(),
        rabbit_url.clone(),
        password.clone(),
        access_secret.clone(),
        refresh_secret.clone(),
        gateway_secret.clone(),
        legacy_secret.clone(),
        signing_seed.clone(),
        root_seed.clone(),
        experiment.map(|c| c.via_gate.clone()).unwrap_or_default(),
        experiment.map(|c| c.via_first.clone()).unwrap_or_default(),
    ]);
    let [trustgraph_addr, identity_addr, gateway_addr, invalid_addr, trustgraph_two_addr, gateway_two_addr, identity_two_addr] =
        free_addresses().await;
    let variables: Vec<(String, String)> = [
        (
            "ASTRAL_UNIFIED_WITNESS_SERVER_ID",
            witness_server,
        ),
        (
            "ASTRAL_UNIFIED_WITNESS_DATABASE_NAME",
            witness_database,
        ),
        ("ASTRAL_UNIFIED_WITNESS_DATABASE_URL", witness_url),
        ("ASTRAL_UNIFIED_ROLLBACK_GENESIS_ROOT", root_key),
        (
            "ASTRAL_UNIFIED_ROLLBACK_SCHEDULE_FILE",
            schedule_file.display().to_string(),
        ),
        ("APP_PROFILE", "test".into()),
        (
            "RUST_LOG",
            "error,astral_db=warn,astral_db::unified_partition_lease=debug,policy_engine::engine::unified=debug,astral_trustgraph::runtime::unified_runtime=info,astral_trustgraph::service::unified_bootstrap_authority::partition_reads=debug,astral_trustgraph::service::unified_governance_fence_node::published=info"
                .into(),
        ),
        ("METRICS_LISTEN_ADDR", "".into()),
        ("ASTRAL_UNIFIED_DISTRIBUTED_RUNTIME_ENABLED", "true".into()),
        ("ASTRAL_UNIFIED_AUTHORITY_TIMEOUT_MS", "25000".into()),
        ("ASTRAL_UNIFIED_LOGIN_ENABLED", "true".into()),
        (
            "ASTRAL_UNIFIED_CREDENTIAL_REVOCATION_ENABLED",
            "true".into(),
        ),
        ("ASTRAL_UNIFIED_IDENTITY_CREATION_ENABLED", "true".into()),
        ("ASTRAL_UNIFIED_SESSION_FENCE_RELAY_ENABLED", "true".into()),
        (
            "ASTRAL_UNIFIED_SESSION_BARRIER_RELAY_ENABLED",
            "true".into(),
        ),
        (
            "ASTRAL_UNIFIED_SESSION_BARRIER_MANIFEST",
            barrier_manifest.to_string_lossy().into_owned(),
        ),
        (
            "ASTRAL_UNIFIED_SESSION_FENCE_SIGNING_SEED",
            session_identity_seed.clone(),
        ),
        (
            "ASTRAL_UNIFIED_SESSION_FENCE_IDENTITY_PUBLIC_KEY",
            session_identity_public.clone(),
        ),
        ("ASTRAL_MESSAGE_TRANSPORT", "rabbit".into()),
        ("ASTRAL_REGION_ID", "process-test".into()),
        (
            "ASTRAL_NODE_ID",
            format!("node-{}", Uuid::new_v4().simple()),
        ),
        ("DATABASE_URL", db_url.clone()),
        ("RABBITMQ_URL", rabbit_url),
        ("ASTRAL_UNIFIED_DATABASE_URL", db_url),
        ("ASTRAL_UNIFIED_DATABASE_NAME", database),
        ("ASTRAL_UNIFIED_DATABASE_SERVER_ID", server),
        (
            "ASTRAL_UNIFIED_BOOTSTRAP_MANIFEST",
            manifest.to_string_lossy().into_owned(),
        ),
        ("ASTRAL_UNIFIED_GATEWAY_HMAC_SECRET", gateway_secret),
        ("GATEWAY_HMAC_SECRET", legacy_secret),
        ("ASTRAL_UNIFIED_AUTHORITY_SIGNING_SEED", signing_seed),
        ("ASTRAL_UNIFIED_GOVERNANCE_PUBLIC_KEY", governance_public),
        ("JWT_ACCESS_SECRET", access_secret),
        ("JWT_REFRESH_SECRET", refresh_secret),
        ("JWT_ACCESS_ISSUER", "identity".into()),
        ("JWT_REFRESH_ISSUER", "identity".into()),
        ("JWT_ACCESS_AUDIENCE", "gateway".into()),
        ("JWT_REFRESH_AUDIENCE", "session".into()),
        ("JWT_ACCESS_KID", "process-access".into()),
        ("JWT_REFRESH_KID", "process-refresh".into()),
        ("IDENTITY_SERVICE_URI", format!("http://{identity_addr}")),
        ("TRUST_GRAPH_URI", format!("http://{trustgraph_addr}")),
        (
            "CORS_ALLOWED_ORIGINS",
            format!("http://{}", std::net::Ipv4Addr::LOCALHOST),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();

    let mut invalid_variables = variables.clone();
    invalid_variables.push(("ASTRAL_UNIFIED_LOGIN_ENABLED".into(), "false".into()));
    let mut invalid = spawn(
        &temporary,
        "invalid",
        "astral-identity",
        invalid_addr,
        &invalid_variables,
        redactions.clone(),
    );
    let status = tokio::time::timeout(Duration::from_secs(60), invalid.child.wait())
        .await
        .expect("invalid configuration did not stop")
        .unwrap();
    assert!(
        !status.success(),
        "missing unified login unexpectedly started"
    );

    let mut wrong_profile = variables.clone();
    wrong_profile.push((
        "ASTRAL_UNIFIED_DISTRIBUTED_RUNTIME_ENABLED".into(),
        "false".into(),
    ));
    for (name, executable) in [
        ("invalid-revocation-profile-identity", "astral-identity"),
        ("invalid-revocation-profile-gateway", "astral-gateway"),
    ] {
        let mut service = spawn(
            &temporary,
            name,
            executable,
            invalid_addr,
            &wrong_profile,
            redactions.clone(),
        );
        let status = tokio::time::timeout(Duration::from_secs(60), service.child.wait())
            .await
            .expect("invalid revocation profile did not stop")
            .unwrap();
        assert!(
            !status.success(),
            "legacy profile must reject explicit revocation"
        );
    }

    sqlx::query("ALTER TABLE unified_auth_identity_security_audit DROP CHECK ck_unified_identity_sec_output")
        .execute(&pool).await.unwrap();
    let mut invalid_schema = spawn(
        &temporary,
        "invalid-schema",
        "astral-identity",
        invalid_addr,
        &variables,
        redactions.clone(),
    );
    let status = tokio::time::timeout(Duration::from_secs(60), invalid_schema.child.wait())
        .await
        .expect("unverified Identity security schema did not stop")
        .unwrap();
    assert!(
        !status.success(),
        "Identity started without the required audit constraint"
    );
    sqlx::query("ALTER TABLE unified_auth_identity_security_audit ADD CONSTRAINT ck_unified_identity_sec_output CHECK (OCTET_LENGTH(output_bytes) BETWEEN 1 AND 16384)")
        .execute(&pool).await.unwrap();

    if let Some(p) = &payments {
        temporary.write("payment-test-keys", &p.config());
    }
    let mut trustgraph_variables = variables.clone();
    // Only the TrustGraph processes receive the rollback writer's signing key
    // file; Identity and Gateway never see it.
    trustgraph_variables.push((
        "ASTRAL_UNIFIED_ROLLBACK_SIGNER_FILE".into(),
        signer_file.display().to_string(),
    ));
    trustgraph_variables.extend([
        (
            "ASTRAL_UNIFIED_SESSION_FENCE_NODE_ENABLED".to_string(),
            "true".to_string(),
        ),
        (
            "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST".to_string(),
            fence_manifest_one.to_string_lossy().into_owned(),
        ),
        (
            "ASTRAL_UNIFIED_SESSION_FENCE_NODE_SIGNING_SEED".to_string(),
            fence_node_one_seed.clone(),
        ),
    ]);
    sqlx::query("ALTER TABLE unified_auth_credential_fence_inbox DROP CHECK ck_unified_cred_fence_inbox_state")
        .execute(&pool).await.unwrap();
    for (name, executable, expected) in [
        (
            "invalid-fence-identity",
            "astral-identity",
            "unified credential fence schema unavailable",
        ),
        (
            "invalid-fence-trustgraph",
            "astral-trustgraph",
            "unified credential fence schema is not verified",
        ),
    ] {
        let mut service = spawn(
            &temporary,
            name,
            executable,
            invalid_addr,
            if executable == "astral-trustgraph" {
                &trustgraph_variables
            } else {
                &variables
            },
            redactions.clone(),
        );
        let status = tokio::time::timeout(Duration::from_secs(60), service.child.wait())
            .await
            .expect("unverified credential fence schema did not stop")
            .unwrap();
        assert!(
            !status.success(),
            "{name} started with a corrupted fence schema"
        );
        assert!(
            service.diagnostics().contains(expected),
            "{name} failed for an unexpected reason: {}",
            service.diagnostics()
        );
    }
    sqlx::query("ALTER TABLE unified_auth_credential_fence_inbox ADD CONSTRAINT ck_unified_cred_fence_inbox_state CHECK (receipt_state IN ('PENDING','PROCESSING','APPLIED','QUARANTINED'))")
        .execute(&pool).await.unwrap();

    if let Some(c) = experiment {
        trustgraph_variables.push(("RABBITMQ_URL".into(), c.via_first.clone()));
    }
    let mut trustgraph = spawn(
        &temporary,
        "trustgraph",
        "astral-trustgraph",
        trustgraph_addr,
        &trustgraph_variables,
        redactions.clone(),
    );
    trustgraph.ready(trustgraph_addr).await;
    let mut second_variables = variables.clone();
    second_variables.push((
        "TRUST_GRAPH_URI".into(),
        format!("http://{trustgraph_two_addr}"),
    ));
    second_variables.push((
        "ASTRAL_NODE_ID".into(),
        format!("node-{}", Uuid::new_v4().simple()),
    ));
    second_variables.push((
        "IDENTITY_SERVICE_URI".into(),
        format!("http://{identity_two_addr}"),
    ));
    let mut second_graph = second_variables.clone();
    second_graph.extend([
        (
            "ASTRAL_UNIFIED_SESSION_FENCE_NODE_ENABLED".to_string(),
            "true".to_string(),
        ),
        (
            "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST".to_string(),
            fence_manifest_two.to_string_lossy().into_owned(),
        ),
        (
            "ASTRAL_UNIFIED_SESSION_FENCE_NODE_SIGNING_SEED".to_string(),
            fence_node_two_seed.clone(),
        ),
    ]);
    second_graph.push((
        "ASTRAL_UNIFIED_ROLLBACK_SIGNER_FILE".into(),
        signer_file.display().to_string(),
    ));
    if let Some(c) = experiment {
        second_graph.push(("RABBITMQ_URL".into(), c.via_gate.clone()));
    }
    let mut trustgraph_two = spawn(
        &temporary,
        "trustgraph-two",
        "astral-trustgraph",
        trustgraph_two_addr,
        &second_graph,
        redactions.clone(),
    );
    trustgraph_two.ready(trustgraph_two_addr).await;

    // Leave a committed session fence pending before Identity starts. A
    // different already-bound node makes Rabbit confirm the publication even
    // if the starting node has failed to declare its own queue first.

    let broker_uri: AMQPUri = broker_url.parse().unwrap();
    assert!(
        broker_uri.authority.host == "localhost"
            || broker_uri
                .authority
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    );
    let broker = Connection::connect(&broker_url, ConnectionProperties::default())
        .await
        .unwrap();
    let channel = broker.create_channel().await.unwrap();
    let other_node = astral_mq::config::NodeIdentity::try_from_parts(
        "process-test",
        format!("decoy-{}", Uuid::new_v4().simple()),
    )
    .unwrap();
    astral_mq::unified_session_fence::declare_session_fence_node(&channel, &other_node)
        .await
        .unwrap();
    let seed_access = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "prestart-access".into(),
        issuer: "identity".into(),
        audience: "gateway".into(),
        expiry_seconds: 600,
        ..Default::default()
    };
    let seed_refresh = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        kid: "prestart-refresh".into(),
        issuer: "identity".into(),
        audience: "session".into(),
        expiry_seconds: 900,
        ..Default::default()
    };
    let seed_authority = authority.clone();
    let seed_service = astral_identity::auth::unified::UnifiedLoginService::new(
        pool.clone(),
        seed_authority,
        &seed_access,
        &seed_refresh,
        Duration::from_secs(25),
    )
    .unwrap();
    let seed_session = seed_service
        .issue(
            id(),
            &spec.login_name,
            password.clone(),
            spec.admin_user_card_id,
        )
        .await
        .unwrap();
    let prestart_operation = id();
    let seed_context = astral_mq::unified_session_fence::SessionFenceContext::new(
        "process-test".into(),
        prestart_operation.to_string(),
    )
    .unwrap();
    seed_service
        .logout(
            prestart_operation,
            seed_session.refresh_token(),
            &seed_context,
        )
        .await
        .unwrap();
    let node_name = &variables
        .iter()
        .find(|(name, _)| name == "ASTRAL_NODE_ID")
        .unwrap()
        .1;
    let mut identity = spawn(
        &temporary,
        "identity",
        "astral-identity",
        identity_addr,
        &variables,
        redactions.clone(),
    );
    identity.ready(identity_addr).await;
    let receipt_deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        let applied: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_session_fence_inbox WHERE node_region=? AND node_id=? AND message_id=? AND receipt_state='APPLIED'")
            .bind(b"process-test".as_slice()).bind(node_name.as_bytes()).bind(prestart_operation.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
        if applied == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < receipt_deadline,
            "starting Identity missed its committed pre-start fence"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    for queue in [
        astral_mq::unified_session_fence::session_fence_queue_name(&other_node),
        astral_mq::unified_session_fence::session_fence_dead_queue_name(&other_node),
    ] {
        channel
            .queue_delete(
                queue.as_str().into(),
                lapin::options::QueueDeleteOptions::default(),
            )
            .await
            .unwrap();
    }
    broker
        .close(200, "prestart test complete".into())
        .await
        .unwrap();
    let mut identity_two = spawn(
        &temporary,
        "identity-two",
        "astral-identity",
        identity_two_addr,
        &second_variables,
        redactions.clone(),
    );
    identity_two.ready(identity_two_addr).await;
    let mut gateway = spawn(
        &temporary,
        "gateway",
        "astral-gateway",
        gateway_addr,
        &variables,
        redactions.clone(),
    );
    gateway.ready(gateway_addr).await;
    let mut gateway_two = spawn(
        &temporary,
        "gateway-two",
        "astral-gateway",
        gateway_two_addr,
        &second_variables,
        redactions.clone(),
    );
    gateway_two.ready(gateway_two_addr).await;

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let base = format!("http://{gateway_addr}");
    let second_base = format!("http://{gateway_two_addr}");
    let discovery_operation = id();
    let discovery = client
        .post(format!("{base}/api/v1/auth/sessions/card-options"))
        .json(&serde_json::json!({
            "operationId": discovery_operation,
            "loginName": spec.login_name,
            "password": password,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(discovery.status(), reqwest::StatusCode::OK);
    assert_eq!(discovery.headers()["cache-control"], "no-store");
    let options: serde_json::Value = discovery.json().await.unwrap();
    assert_eq!(options["cards"].as_array().unwrap().len(), 1);
    assert_eq!(
        options["cards"][0]["userCardId"],
        spec.admin_user_card_id.to_string()
    );
    assert_eq!(options["cards"][0]["tenantId"], spec.tenant_id.to_string());
    assert!(options.get("accessToken").is_none());
    let audited: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_security_audit WHERE operation_id=? AND event_kind='CARD_OPTIONS'")
        .bind(discovery_operation.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(audited, 1);
    let wrong_password = client
        .post(format!("{base}/api/v1/auth/sessions/card-options"))
        .json(&serde_json::json!({
            "operationId": id(), "loginName": spec.login_name, "password": "invalid",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_password.status(), reqwest::StatusCode::UNAUTHORIZED);
    let login = client.post(format!("{base}/api/v1/auth/sessions"))
        .json(&serde_json::json!({"operationId": id(), "loginName": spec.login_name, "password": password, "userCardId": spec.admin_user_card_id}))
        .send().await.unwrap();
    assert_eq!(login.status(), reqwest::StatusCode::OK);
    let tokens: serde_json::Value = login.json().await.unwrap();
    let access = tokens["accessToken"].as_str().unwrap();
    let refresh = tokens["refreshToken"].as_str().unwrap();
    let context = format!("{base}{UNIFIED_SELF_CONTEXT_PATH}");
    let read = initialized_get(
        client
            .get(&context)
            .bearer_auth(access)
            .header("x-user-id", id().to_string()),
        true,
    )
    .await;
    let read_status = read.status();
    let read_text = read.text().await.unwrap_or_default();
    assert_eq!(
        read_status,
        reqwest::StatusCode::OK,
        "self-context response: {read_text}\nTrustGraph status: {:?}\nTrustGraph: {}\nTrustGraph two status: {:?}\nTrustGraph two: {}\nGateway status: {:?}\nGateway: {}\nGateway two status: {:?}\nGateway two: {}",
        trustgraph.child.try_wait().unwrap(),
        trustgraph.diagnostics(),
        trustgraph_two.child.try_wait().unwrap(),
        trustgraph_two.diagnostics(),
        gateway.child.try_wait().unwrap(),
        gateway.diagnostics(),
        gateway_two.child.try_wait().unwrap(),
        gateway_two.diagnostics(),
    );
    let body: serde_json::Value = serde_json::from_str(&read_text).unwrap();
    assert_eq!(body["userId"], spec.admin_user_id.to_string());
    let second_context = format!("{second_base}{UNIFIED_SELF_CONTEXT_PATH}");
    let second_read = initialized_get(client.get(&second_context).bearer_auth(access), true).await;
    let second_status = second_read.status();
    let second_body = second_read.text().await.unwrap_or_default();
    assert_eq!(
        second_status,
        reqwest::StatusCode::OK,
        "second Identity context returned {second_status}: {second_body}; identity: {}; identity-two: {}; Gateway-two: {}",
        identity.diagnostics(),
        identity_two.diagnostics(),
        gateway_two.diagnostics(),
    );

    println!("CLUSTER {}", serde_json::json!({"event":"both_contexts"}));
    if let Some((c, mode)) = match run {
        ServiceRun::R2ProcessPublishedGap(c) => Some((c, cluster::R2ProcessMode::PublishedGap)),
        ServiceRun::R2ProcessDelayedStop(c) => Some((c, cluster::R2ProcessMode::DelayedStop)),
        ServiceRun::R2ProcessAppliedRestart(c) => Some((c, cluster::R2ProcessMode::AppliedRestart)),
        ServiceRun::R2ProcessReleaseBoth(c) => Some((c, cluster::R2ProcessMode::ReleaseBoth)),
        _ => None,
    } {
        let mut profile = token_profile("process-access", "gateway", 86400);
        profile.secret = variables
            .iter()
            .find(|(k, _)| k == "JWT_ACCESS_SECRET")
            .unwrap()
            .1
            .clone();
        let token_id = astral_common::unified_gateway::UnifiedAccessVerifier::new(&profile)
            .unwrap()
            .verify(access)
            .unwrap()
            .claims()
            .token_id
            .to_string();
        let mut log_redactions = (*redactions).clone();
        for (key, value) in variables.iter().chain(trustgraph_variables.iter()) {
            if !value.is_empty()
                && (key.contains("SECRET")
                    || key.contains("SEED")
                    || key.contains("PASSWORD")
                    || key.contains("HMAC")
                    || key.ends_with("_URL")
                    || key.ends_with("_URI"))
            {
                log_redactions.push(value.clone());
            }
        }
        if let Some(dir) = env::var_os("CASE3B_R2_PROCESS_LOG_DIR") {
            temporary.configure_log_export(PathBuf::from(dir), Arc::new(log_redactions.clone()));
        }
        let log_redactions = Arc::new(log_redactions);
        let (batch, change, _, _, _) = deny_profile(&spec, rules, now, &pool).await;
        let probe = cluster::Probe {
            accepted_generation: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            user: spec.admin_user_id,
            rule: spec.rule_set_id,
            c,
            pool: &pool,
            client: &client,
            access,
            urls: [&context, &second_context],
            bases: [&base, &second_base],
            members: [
                (fence_node_one, fence_incarnation_one),
                (fence_node_two, fence_incarnation_two),
            ],
            batch,
            change,
        };
        probe
            .r2_process(cluster::R2ProcessConfig {
                mode,
                payments: payments.as_ref().unwrap(),
                token_id: &token_id,
                services: cluster::R2ProcessServices {
                    first: &mut trustgraph,
                    second: &mut trustgraph_two,
                    identity: &mut identity,
                    identity_two: &mut identity_two,
                    gateway: &mut gateway,
                    gateway_two: &mut gateway_two,
                },
                temporary: &temporary,
                restart_manifest: &fence_manifest_one_restart,
                variables: &trustgraph_variables,
                redactions: log_redactions,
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
                spec: &spec,
            })
            .await;
        return;
    }
    if let ServiceRun::Partition(c) = run {
        let (batch, change, _, _, _) = deny_profile(&spec, rules, now, &pool).await;
        let mut probe = cluster::Probe {
            accepted_generation: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            user: spec.admin_user_id,
            rule: spec.rule_set_id,
            c,
            pool: &pool,
            client: &client,
            access,
            urls: [&context, &second_context],
            bases: [&base, &second_base],
            members: [
                (fence_node_one, fence_incarnation_one),
                (fence_node_two, fence_incarnation_two),
            ],
            batch,
            change,
        };
        let pressure = env::var("CASE3A_PARTITION").as_deref() == Ok("pressure");
        let incremental = pressure || env::var("CASE3A_PARTITION").as_deref() == Ok("delta");
        let protected = if incremental {
            let run = async {
                if pressure {
                    probe.pressure(&spec, [&trustgraph, &trustgraph_two]).await;
                } else {
                    probe.incremental(&spec).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(180), run)
                .await
                .expect("incremental regression timed out");
            true
        } else {
            probe.exercise(&spec, [&trustgraph, &trustgraph_two]).await
        };
        trustgraph.stop().await;
        let mut restart = trustgraph_variables.clone();
        restart.push((
            "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST".into(),
            fence_manifest_one_restart.to_string_lossy().into_owned(),
        ));
        let replacement = spawn(
            &temporary,
            "trustgraph-restart",
            "astral-trustgraph",
            trustgraph_addr,
            &restart,
            redactions.clone(),
        );
        let restart_protected = if incremental {
            probe
                .recovered(
                    replacement,
                    trustgraph_addr,
                    fence_incarnation_one_restart,
                    &spec,
                )
                .await;
            true
        } else {
            probe.restart(replacement, trustgraph_addr).await
        };
        for service in [gateway, gateway_two, identity, identity_two, trustgraph_two] {
            service.stop().await;
        }
        assert!(
            protected && restart_protected,
            "Case 3a failed: expected witnessed V2, live rollback rejection and startup refusal"
        );
        return;
    }

    // The initial administrator can create a user and an empty card through
    // the running Gateway/Identity/TrustGraph, without granting that card.
    let beneficiary = id();
    let identity_card = id();
    let credential = id();
    let beneficiary_card = id();
    let identity_operation = id();
    let beneficiary_password = Uuid::new_v4().to_string();
    let identity_body = serde_json::json!({
        "schemaVersion": 1, "operationId": identity_operation, "userId": beneficiary,
        "identityCardId": identity_card, "credentialId": credential,
        "loginName": format!("created-{}", Uuid::new_v4().simple()),
        "passwordHash": astral_identity::auth::hash_password(&beneficiary_password).unwrap(),
    });
    let identity_started = Instant::now();
    let created_user = client
        .post(format!("{base}/api/v1/auth/users"))
        .bearer_auth(access)
        .json(&identity_body)
        .send()
        .await
        .unwrap();
    if created_user.status() != reqwest::StatusCode::CREATED {
        let committed: i64 = sqlx::query_scalar(
            "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_identity_creation WHERE operation_id=?",
        )
        .bind(identity_operation.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .expect("creation outcome must be read from the isolated writer");
        panic!(
            "identity creation returned {} after {:?}; owner returned operation: {}; committed records: {}; gateway: {}; identity: {}",
            created_user.status(),
            identity_started.elapsed(),
            created_user.headers().contains_key("x-operation-id"),
            committed,
            gateway.diagnostics(),
            identity.diagnostics(),
        );
    }
    let issued_card = client
        .post(format!("{base}{UNIFIED_USER_CARD_ISSUANCE_PATH}"))
        .bearer_auth(access)
        .json(&serde_json::json!({
            "schemaVersion": 1, "operationId": id(),
            "beneficiaryUserId": beneficiary, "userCardId": beneficiary_card,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(issued_card.status(), reqwest::StatusCode::CREATED);
    let card_receipt: serde_json::Value = issued_card.json().await.unwrap();
    assert_eq!(card_receipt["initialState"], "UNBOUND");

    // The formal read route must use each running node's authorization and
    // commit the exact returned metadata digest to the external writer.
    for gateway_base in [&base, &second_base] {
        let response = client
            .get(format!(
                "{gateway_base}/main/api/v1/user-cards/{beneficiary_card}"
            ))
            .bearer_auth(access)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let audit_id = Uuid::parse_str(
            response.headers()["x-authorization-audit-id"]
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let body = response.bytes().await.unwrap();
        let detail: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(detail["userCardId"], beneficiary_card.to_string());
        assert_eq!(detail["userId"], beneficiary.to_string());
        assert_eq!(detail["tenantId"], spec.tenant_id.to_string());
        let output: Vec<u8> = sqlx::query_scalar(
            "SELECT output_sha256 FROM unified_auth_sensitive_read_audit WHERE audit_id=? AND actor_user_id=? AND target_id=?",
        )
        .bind(audit_id.as_bytes().as_slice())
        .bind(spec.admin_user_id.as_bytes().as_slice())
        .bind(beneficiary_card.as_bytes().as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(output, Sha256::digest(&body).as_slice());
    }

    // A rule set created through one node must be verifiable through the other.
    let rule_set = id();
    let created_set = client
        .post(format!("{base}{UNIFIED_RULE_SET_CREATION_PATH}"))
        .bearer_auth(access)
        .json(&serde_json::json!({
            "schemaVersion": 1, "operationId": id(), "ruleSetId": rule_set,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_set.status(), reqwest::StatusCode::CREATED);
    let detail = initialized_get(
        client
            .get(format!("{second_base}/main/api/v1/rule-sets/{rule_set}"))
            .bearer_auth(access),
        true,
    )
    .await;
    assert_eq!(detail.status(), reqwest::StatusCode::OK);
    let detail: serde_json::Value = detail.json().await.unwrap();
    assert_eq!(detail["ruleSetId"], rule_set.to_string());
    assert_eq!(
        client
            .get(format!("{base}/api/v1/auth/users/1/cards"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    println!("CLUSTER {}", serde_json::json!({"event":"new_rule_detail"}));
    let logout_operation = id();
    let logout = client
        .post(format!("{base}/api/v1/auth/sessions/logout"))
        .json(&serde_json::json!({"operationId": logout_operation, "refreshToken": refresh}))
        .send()
        .await
        .unwrap();
    let logout_status = logout.status();
    assert_eq!(logout.headers()["cache-control"], "no-store");
    let logout_body = logout.text().await.unwrap_or_default();
    assert_eq!(
        logout_status,
        reqwest::StatusCode::OK,
        "logout response was {logout_status}: {logout_body}; identity: {}; identity-two: {}; TrustGraph: {}; Gateway: {}",
        identity.diagnostics(),
        identity_two.diagnostics(),
        trustgraph.diagnostics(),
        gateway.diagnostics(),
    );
    let second_node_name = &second_variables
        .iter()
        .rev()
        .find(|(name, _)| name == "ASTRAL_NODE_ID")
        .unwrap()
        .1;
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let applied: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_session_fence_inbox WHERE node_region=? AND node_id IN (?,?) AND message_id=? AND receipt_state='APPLIED'")
                .bind(b"process-test".as_slice()).bind(node_name.as_bytes()).bind(second_node_name.as_bytes()).bind(logout_operation.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
            if applied == 2 { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }).await.expect("both Identity nodes did not apply the logout fence");
    await_session_applied(
        &pool,
        logout_operation,
        &mut trustgraph,
        &mut trustgraph_two,
    )
    .await;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&logout_body).unwrap()["revoked"],
        true
    );
    // A committed logout is retried through the read-only reconciliation
    // endpoint. Both gateways must independently return the same outcome.
    let reconcile = astral_common::unified_login_transport::UNIFIED_SESSION_RECONCILE_PATH;
    for gateway_base in [&base, &second_base] {
        let replay = client
            .post(format!("{gateway_base}{reconcile}"))
            .json(&serde_json::json!({
                "operationId": logout_operation, "refreshToken": refresh, "kind": "LOGOUT"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), reqwest::StatusCode::OK);
        assert_eq!(replay.headers()["cache-control"], "no-store");
        assert_eq!(
            replay.json::<serde_json::Value>().await.unwrap()["status"],
            "RECONCILED"
        );
    }
    let effects: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_session_logout l
         JOIN unified_auth_sf_barrier b USING(operation_id)
         JOIN unified_auth_session_rotation_outbox o USING(operation_id)
         WHERE l.operation_id=? AND b.barrier_state='PUBLISHED'",
    )
    .bind(logout_operation.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(effects, 1, "logout must retain one published effect");
    let after = client
        .get(&context)
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(
        after.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "revoked session must not be authorized"
    );
    let second_after = client
        .get(&second_context)
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(
        second_after.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "the other node must reject the revoked session"
    );
    for gateway_base in [&base, &second_base] {
        assert_ne!(
            client
                .get(format!(
                    "{gateway_base}/main/api/v1/user-cards/{beneficiary_card}"
                ))
                .bearer_auth(access)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK,
            "revoked session must not read user-card metadata"
        );
    }

    println!("CLUSTER {}", serde_json::json!({"event":"logout_applied"}));
    // Restart node one through the pinned recovery state machine. Initial
    // recovery left it READY at generation 2; SIGINT loses its process-local
    // fence, and the replacement pins a new incarnation to generation 4 so
    // startup must isolate generation 2, begin generation 4, compare content,
    // and reach READY before HTTP accepts this probe again.
    trustgraph.stop().await;
    let mut restart_variables = trustgraph_variables.clone();
    restart_variables.push((
        "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST".to_string(),
        fence_manifest_one_restart.to_string_lossy().into_owned(),
    ));
    let mut trustgraph_restart = spawn(
        &temporary,
        "trustgraph-restart",
        "astral-trustgraph",
        trustgraph_addr,
        &restart_variables,
        redactions.clone(),
    );
    trustgraph_restart.ready(trustgraph_addr).await;
    let restarted_state: (u64, u64, String, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT node_generation,membership_generation,CAST(node_state AS CHAR) AS node_state,incarnation_id FROM unified_auth_gf_member WHERE cluster_id=? AND node_id=?",
    )
    .bind(fence_cluster.as_bytes().as_slice())
    .bind(fence_node_one.as_bytes().as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let (restarted_generation, restarted_membership, restarted_state, restarted_incarnation) =
        restarted_state;
    assert_eq!(restarted_generation, 5);
    let transitions: Vec<(u64, u64, String)> = sqlx::query_as(
        "SELECT from_generation,to_generation,CAST(to_state AS CHAR) FROM unified_auth_gf_member_transition WHERE cluster_id=? AND node_id=? AND from_generation>=2 ORDER BY expected_revision",
    ).bind(fence_cluster.as_bytes().as_slice()).bind(fence_node_one.as_bytes().as_slice())
        .fetch_all(&pool).await.unwrap();
    assert_eq!(
        transitions,
        vec![
            (2, 3, "ISOLATED".into()),
            (3, 4, "RECOVERING".into()),
            (4, 5, "READY".into())
        ]
    );
    assert_eq!(restarted_membership, 1);
    assert_eq!(restarted_state, "READY");
    assert_eq!(
        restarted_incarnation,
        Some(fence_incarnation_one_restart.as_bytes().to_vec())
    );
    let restart_login = client
        .post(format!("{base}/api/v1/auth/sessions"))
        .json(&serde_json::json!({
            "operationId": id(),
            "loginName": spec.login_name,
            "password": password,
            "userCardId": spec.admin_user_card_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(restart_login.status(), reqwest::StatusCode::OK);
    let restart_tokens: serde_json::Value = restart_login.json().await.unwrap();
    let restart_access = restart_tokens["accessToken"].as_str().unwrap();
    for url in [&context, &second_context] {
        let response = initialized_get(client.get(url).bearer_auth(restart_access), true).await;
        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "restarted fence node must serve an unfenced session"
        );
    }

    println!(
        "CLUSTER {}",
        serde_json::json!({"event":"restart_contexts"})
    );
    // A published DENY must be enforced by both independently running
    // TrustGraph nodes, including while the applied receipts are pending.
    let login = client.post(format!("{base}/api/v1/auth/sessions"))
        .json(&serde_json::json!({"operationId": id(), "loginName": spec.login_name, "password": password, "userCardId": spec.admin_user_card_id}))
        .send().await.unwrap();
    assert_eq!(login.status(), reqwest::StatusCode::OK);
    let tokens: serde_json::Value = login.json().await.unwrap();
    let access = tokens["accessToken"].as_str().unwrap();
    let refresh = tokens["refreshToken"].as_str().unwrap();
    let (batch_id, change, next_hash, content, timestamp) =
        deny_profile(&spec, rules, now, &pool).await;
    let version = "v2";
    let accepted = client
        .post(format!("{base}{UNIFIED_GOVERNANCE_BATCH_PATH}"))
        .bearer_auth(access)
        .json(&change)
        .send()
        .await
        .unwrap();
    assert_eq!(
        accepted.status(),
        reqwest::StatusCode::ACCEPTED,
        "batch submission failed: {} / {}",
        trustgraph_restart.diagnostics(),
        trustgraph_two.diagnostics()
    );
    let submitted = accepted.json::<serde_json::Value>().await.unwrap();
    assert_eq!(submitted["state"], "COMMITTED_PENDING_APPLICATION");
    assert_eq!(submitted["batchId"], batch_id.to_string());
    for url in [&context, &second_context] {
        let response = client.get(url).bearer_auth(access).send().await.unwrap();
        assert_ne!(
            response.status(),
            reqwest::StatusCode::OK,
            "a committed DENY must not allow while publication is pending"
        );
    }
    let generation: u64 = sqlx::query_scalar("SELECT source_generation FROM unified_auth_atomic_scope_head WHERE tenant_id=? AND event_kind='RULE_SET_VERSION_CHANGED' AND aggregate_id=?")
        .bind(spec.tenant_id.as_bytes().as_slice()).bind(spec.rule_set_id.as_bytes().as_slice())
        .fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 2);
    tokio::time::timeout(Duration::from_secs(60),async {
        loop {
            let count:i64=sqlx::query_scalar("SELECT CAST(COUNT(DISTINCT node_id) AS SIGNED) FROM unified_auth_gf_ack_history WHERE batch_id=? AND ack_phase='APPLIED'")
                .bind(batch_id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
            if count==2 {break}
            for node in [&mut trustgraph_restart, &mut trustgraph_two] {
                assert!(node.child.try_wait().unwrap().is_none(), "governance APPLIED failed: {}", node.diagnostics());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for url in [&context,&second_context]{
            loop {
                for node in [&mut trustgraph_restart, &mut trustgraph_two] {
                    assert!(node.child.try_wait().unwrap().is_none(), "governance fence release failed: {}", node.diagnostics());
                }
                let response=client.get(url).bearer_auth(access).send().await.unwrap();
                if response.status()==reqwest::StatusCode::FORBIDDEN {break}
                assert_eq!(response.status(),reqwest::StatusCode::SERVICE_UNAVAILABLE);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }).await.expect("both nodes must durably apply the version and enforce DENY");
    let reconcile_path = astral_common::unified_gateway::UNIFIED_GOVERNANCE_RECONCILE_PATH;
    let status = client
        .post(format!("{second_base}{reconcile_path}"))
        .bearer_auth(access)
        .json(&change)
        .send()
        .await
        .unwrap();
    assert_eq!(status.status(), reqwest::StatusCode::OK);
    let status = status.json::<serde_json::Value>().await.unwrap();
    assert_eq!(status["batchId"], batch_id.to_string());
    assert_eq!(status["state"], "COMPLETED");
    // Advance the same scope again. Recovery must verify the v2 history
    // even though only v3 can be compared directly to current source.
    let second_batch = id();
    let mut next_change = change.clone();
    next_change["batchId"] = serde_json::json!(second_batch);
    let item = &mut next_change["changes"][0];
    item["operationId"] = serde_json::json!(id());
    item["messageId"] = serde_json::json!(id());
    item["expectedRuleSet"]["generation"] = 2.into();
    item["expectedRuleSet"]["currentVersion"] = version.into();
    item["expectedRuleSet"]["currentHash"] = hex::encode(next_hash).into();
    item["action"]["version"] = "v3".into();
    item["action"]["hash"] = hex::encode(rule_set_version_digest(
        b"v3",
        content.as_bytes(),
        timestamp.as_bytes(),
    ))
    .into();
    item["action"]["confirmation"]["confirmationId"] = serde_json::json!(id());
    let response = client
        .post(format!("{second_base}{UNIFIED_GOVERNANCE_BATCH_PATH}"))
        .bearer_auth(access)
        .json(&next_change)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    tokio::time::timeout(Duration::from_secs(30),async {
        loop {
            let count:i64=sqlx::query_scalar("SELECT CAST(COUNT(DISTINCT node_id) AS SIGNED) FROM unified_auth_gf_ack_history WHERE batch_id=? AND ack_phase='APPLIED'")
                .bind(second_batch.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
            for node in [&mut trustgraph_restart, &mut trustgraph_two] {
                assert!(node.child.try_wait().unwrap().is_none(), "second batch failed: {}", node.diagnostics());
            }
            if count==2 {
                let status=client.post(format!("{base}{reconcile_path}")).bearer_auth(access).json(&next_change).send().await.unwrap();
                if status.status()==reqwest::StatusCode::OK && status.json::<serde_json::Value>().await.unwrap()["state"]=="COMPLETED" &&
                    client.get(&second_context).bearer_auth(access).send().await.unwrap().status()==reqwest::StatusCode::FORBIDDEN {break}
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }).await.expect("second governance change did not complete");
    trustgraph_two.stop().await;
    let restart_manifest = temporary.write(
        "session-fence-node-two-restart.json",
        &serde_json::to_vec(&serde_json::json!({
            "clusterId": fence_membership["clusterId"], "membershipGeneration": 1u64,
            "members": fence_member_manifest, "nodeId": fence_node_two.to_string(),
            "incarnationId": Uuid::new_v4().to_string(), "nodeGeneration": 4u64,
        }))
        .unwrap(),
    );
    // Reuse the original TrustGraph deployment, including its witness
    // writer and its own AMQP path. Only the pinned incarnation advances.
    let mut restart_variables = second_graph;
    restart_variables.push((
        "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST".into(),
        restart_manifest.to_string_lossy().into_owned(),
    ));
    let mut trustgraph_two = spawn(
        &temporary,
        "trustgraph-two-restart",
        "astral-trustgraph",
        trustgraph_two_addr,
        &restart_variables,
        redactions.clone(),
    );
    trustgraph_two.ready(trustgraph_two_addr).await;
    assert_eq!(
        initialized_get(client.get(&second_context).bearer_auth(access), true)
            .await
            .status(),
        reqwest::StatusCode::FORBIDDEN,
        "recovered latest DENY must not remain blocked by historical fences"
    );
    println!("CLUSTER {}", serde_json::json!({"event":"recovered_deny"}));
    for (original, expected) in [(&change, batch_id), (&next_change, second_batch)] {
        let result = client
            .post(format!("{second_base}{reconcile_path}"))
            .bearer_auth(access)
            .json(original)
            .send()
            .await
            .unwrap();
        assert_eq!(
            result.status(),
            reqwest::StatusCode::OK,
            "recover {expected}"
        );
        let status = result.json::<serde_json::Value>().await.unwrap();
        assert_eq!(status["batchId"], expected.to_string());
        assert_eq!(status["state"], "COMPLETED");
    }
    let second_logout = id();
    let logout = client
        .post(format!("{second_base}/api/v1/auth/sessions/logout"))
        .json(&serde_json::json!({"operationId": second_logout, "refreshToken": refresh}))
        .send()
        .await
        .unwrap();
    let logout_status = logout.status();
    let logout_body = logout.text().await.unwrap_or_default();
    assert_eq!(
        logout_status,
        reqwest::StatusCode::OK,
        "logout response was {logout_status}: {logout_body}"
    );

    await_session_applied(
        &pool,
        second_logout,
        &mut trustgraph_restart,
        &mut trustgraph_two,
    )
    .await;
    let final_login = client.post(format!("{base}/api/v1/auth/sessions"))
        .json(&serde_json::json!({"operationId": id(), "loginName": spec.login_name, "password": password, "userCardId": spec.admin_user_card_id}))
        .send().await.unwrap();
    assert_eq!(final_login.status(), reqwest::StatusCode::OK);
    let final_tokens: serde_json::Value = final_login.json().await.unwrap();
    let final_refresh = final_tokens["refreshToken"].as_str().unwrap();
    let credential_operation = id();
    let revoke_body =
        serde_json::json!({"operationId": credential_operation, "refreshToken": final_refresh});
    let revoke_path = astral_common::unified_login_transport::UNIFIED_CREDENTIAL_REVOCATION_PATH;
    let revoked = client
        .post(format!("{base}{revoke_path}"))
        .json(&revoke_body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        revoked.status(),
        reqwest::StatusCode::OK,
        "credential revocation failed: {} / {}",
        identity.diagnostics(),
        trustgraph_restart.diagnostics()
    );
    assert_eq!(
        revoked.json::<serde_json::Value>().await.unwrap()["revoked"],
        true
    );
    let reconcile_path = astral_common::unified_login_transport::UNIFIED_CREDENTIAL_RECONCILE_PATH;
    let reconciled = client
        .post(format!("{second_base}{reconcile_path}"))
        .json(&revoke_body)
        .send()
        .await
        .unwrap();
    assert_eq!(reconciled.status(), reqwest::StatusCode::OK);
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let applied: i64 = sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_credential_fence_inbox WHERE node_region=? AND node_id IN (?,?) AND message_id=? AND receipt_state='APPLIED'")
                .bind(b"process-test".as_slice()).bind(node_name.as_bytes()).bind(second_node_name.as_bytes()).bind(credential_operation.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
            if applied == 2 { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }).await.expect("both Identity nodes did not apply the credential fence");
    await_session_applied(
        &pool,
        credential_operation,
        &mut trustgraph_restart,
        &mut trustgraph_two,
    )
    .await;

    gateway_two.stop().await;
    gateway.stop().await;
    identity_two.stop().await;
    identity.stop().await;
    trustgraph_restart.stop().await;
    trustgraph_two.stop().await;
}
