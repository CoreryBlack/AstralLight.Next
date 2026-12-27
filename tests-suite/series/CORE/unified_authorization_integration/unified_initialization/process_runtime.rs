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

fn generation_probe_enabled() -> bool {
    std::env::var("ASTRAL_GENERATION_PROBE").is_ok_and(|s| s == "1")
        || std::env::var("CASE3A_PARTITION").as_deref() == Ok("pressure")
}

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

    /// Count client-originated node RPCs on every process. Use the same
    /// measurement before and after reads. Background votes and log
    /// replication deliberately continue throughout this experiment.
    fn generation_rpcs(&self) -> usize {
        use std::io::BufRead;
        ["composite-a", "composite-b", "composite-c"]
            .iter()
            .map(|node| {
                let log = std::fs::File::open(self.0.join(format!("{node}.log"))).unwrap();
                std::io::BufReader::new(log)
                    .lines()
                    .map(|l| l.unwrap())
                    .filter(|l| l.contains("generation client RPC"))
                    .count()
            })
            .sum()
    }

    // Extract only the phase and timing of coordination events. Under
    // pressure, subsequent HTTP failures can hide the first cause of a stop.
    fn report_generation_events(&self, name: &str) {
        use std::io::BufRead;
        let Ok(log) = std::fs::File::open(self.0.join(format!("{name}.log"))) else {
            return;
        };
        let mut recent = std::collections::VecDeque::new();
        let mut timings = std::collections::BTreeMap::<String, (Vec<u64>, usize)>::new();
        let mut samples = 0;
        for line in std::io::BufReader::new(log).lines().map_while(Result::ok) {
            if !line.contains("generation")
                && !line.contains("fence_node")
                && !line.contains("partition")
            {
                continue;
            }
            let Ok(event) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            let fields = &event["fields"];
            let Some(message) = fields["message"].as_str() else {
                continue;
            };
            if message == "generation timing" {
                let (Some(phase), Some(ns), Some(completed)) = (
                    fields["phase"].as_str(),
                    fields["elapsed_ns"].as_u64(),
                    fields["completed"].as_bool(),
                ) else {
                    continue;
                };
                if samples >= 16384
                    || phase.len() > 64
                    || !phase
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    eprintln!("GENERATION_PROBE_LIMIT {name}");
                    break;
                }
                samples += 1;
                let (durations, unfinished) = timings.entry(phase.to_owned()).or_default();
                if completed {
                    durations.push(ns)
                } else {
                    *unfinished += 1
                }
                if let Some(op) = fields["operation"]
                    .as_str()
                    .filter(|v| uuid::Uuid::parse_str(v).is_ok())
                {
                    eprintln!("GENERATION_POINT node={name} operation={op} phase={phase} elapsed_ns={ns} completed={completed}");
                }
                continue;
            }
            if !matches!(
                message,
                "verified generation baseline"
                    | "cannot install committed generation cut"
                    | "rejected persistence delta"
                    | "generation admission: trusted kernel sample unavailable"
                    | "governance publication delivery failed"
                    | "governance publication observation failed"
                    | "governance publication content failed"
                    | "governance APPLIED persistence failed"
                    | "partition source witness rejected operation"
            ) {
                continue;
            }
            if recent.len() == 36 {
                recent.pop_front();
            }
            recent.push_back(
                serde_json::json!({"node":name,"time":event["timestamp"],"event":message,
                "position":fields["position"],"activation":fields["activation"]}),
            );
        }
        for item in recent {
            eprintln!("COORDINATION {item}")
        }
        for (phase, (mut completed, unfinished)) in timings {
            completed.sort_unstable();
            let n = completed.len();
            let percentile = |p: usize| {
                completed
                    .get((n * p).div_ceil(100).saturating_sub(1))
                    .copied()
            };
            eprintln!(
                "GENERATION_NS {}",
                serde_json::json!({"node":name,"phase":phase,
                "count":n,"unfinished":unfinished,"p50":percentile(50),"p95":percentile(95),"p99":percentile(99),"max":completed.last()})
            );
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
        if std::thread::panicking() || generation_probe_enabled() {
            for name in [
                "composite-a",
                "composite-b",
                "composite-c",
                "composite-restart",
            ] {
                self.report_generation_events(name);
            }
        }
        // Private, randomly created per-test directory. This also removes
        // failed-start journals and SDK-only test material on unwinding.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn verified_claims(
    access: &str,
    secret: &str,
) -> astral_common::unified_gateway::UnifiedAccessClaims {
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.set_audience(&["gateway"]);
    validation.validate_nbf = true;
    validation.leeway = 0;
    jsonwebtoken::decode::<astral_common::unified_gateway::UnifiedAccessClaims>(
        access,
        &jsonwebtoken::DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .unwrap()
    .claims
}

fn issuer_boot(access: &str, secret: &str) -> AuthorizationId {
    let claims = verified_claims(access, secret);
    let boot = Uuid::parse_str(claims.issuer.strip_prefix("identity/").unwrap()).unwrap();
    AuthorizationId::from_bytes(*boot.as_bytes())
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
        // Serialized ownership recovery precedes the 180s witnessed rendezvous.
        let deadline = Instant::now()
            + Duration::from_secs(if self.name.starts_with("composite-") {
                300
            } else {
                120
            });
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

fn binary() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
        .canonicalize()
        .unwrap();
    // Never report a release run against leftover debug services, or vice
    // versa. The runner and all three processes must share one build profile.
    let runner = std::env::current_exe().unwrap().canonicalize().unwrap();
    let target = ["debug", "release"]
        .into_iter()
        .map(|profile| target.join(profile))
        .find(|dir| runner.starts_with(dir))
        .expect("the test binary must be inside the selected Cargo target");
    let path = target
        .join("astral-single-node")
        .canonicalize()
        .expect("build the combined service before this test");
    assert_eq!(path.parent(), Some(target.as_path()));
    path
}

fn spawn(
    temporary: &TemporaryFiles,
    name: &'static str,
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
    let sdk = temporary.0.join("payment-test-keys").is_file();
    let paired = name == "composite-b" && paired::coordinator();
    let mut command = if paired {
        assert!(!sdk);
        paired::controller(temporary, variables)
    } else if sdk {
        let mut cmd = tokio::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--ignored",
            "--nocapture",
            "--exact",
            "snapshot::sdk_policy::payment_process::sdk_payment_host_child",
        ]);
        cmd
    } else {
        tokio::process::Command::new(binary())
    };
    if !paired {
        command.env_clear();
        if sdk {
            for name in [
                "ASTRAL_SDK_BUSINESS_DATABASE_URL",
                "ASTRAL_SDK_BUSINESS_SERVER_ID",
                "ASTRAL_SDK_BUSINESS_DATABASE_NAME",
            ] {
                command.env(name, env::var(name).unwrap());
            }
        }
        let restart = name == "composite-restart";
        let wal = temporary.0.join(if restart { "composite-a" } else { name });
        if !restart {
            std::fs::DirBuilder::new().mode(0o700).create(&wal).unwrap();
        }
        command.env("ASTRAL_GENERATION_STATE_DIR", wal).env(
            "ASTRAL_GENERATION_GENESIS",
            if restart { "false" } else { "true" },
        );
        if name.starts_with("composite-")
            && env::var("CASE3A_PARTITION").as_deref() == Ok("pressure")
        {
            command.env("ASTRAL_TEST_RULE_LIFETIME", "1");
        }
        command
            .envs(variables.iter().map(|(key, value)| (key, value)))
            .env("LISTEN_ADDR", address.to_string());
    }
    command
        .current_dir(&temporary.0)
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

async fn free_addresses() -> [std::net::SocketAddr; 3] {
    let mut listeners = Vec::with_capacity(3);
    for _ in 0..3 {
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
#[path = "paired.rs"]
mod paired;

async fn deny_profile(
    spec: &UnifiedInitialSpec,
    mut rules: serde_json::Value,
    now: i64,
    _pool: &MySqlPool,
) -> (AuthorizationId, serde_json::Value, String) {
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

    let batch_id = id();
    let change = serde_json::json!({
        "schemaVersion": 1, "batchId": batch_id, "targetTenantId": spec.tenant_id,
        "changes": [{"operationId": id(), "messageId": id(),
            "expectedRuleSet": {"ruleSetId": spec.rule_set_id, "generation": 1,
                "currentVersion": spec.rule_version, "currentHash": hex::encode(original_hash)},
            "expectedBindingSet": null,
            "action": {"kind": "REPLACE_RULE_SET_VERSION", "ruleSetId": spec.rule_set_id,
                "version": version, "content": content, "confirmation": {
                    "confirmationId": id(), "affectedScope": "tenant"
                }}
        }]
    });
    (batch_id, change, content)
}

#[tokio::test]
#[ignore = "requires fresh guarded MySQL 8/RabbitMQ and built service binaries"]
async fn real_services_start_with_only_unified_schema_and_enforce_session_state() {
    run_services(ServiceRun::Configured).await;
}

#[tokio::test]
#[ignore = "requires run-owned MySQL, witness, RabbitMQ and composite binaries"]
async fn composite_nodes_require_root_and_issuer_affinity() {
    run_services(ServiceRun::Composite).await;
}

#[tokio::test]
#[ignore = "requires run-owned MySQL, witness, RabbitMQ and composite binaries"]
async fn composite_restart_and_governance() {
    run_services(ServiceRun::Recovery).await;
}

#[path = "composite_business.rs"]
mod composite_business;
#[path = "source_link.rs"]
mod source_link;

#[tokio::test]
#[ignore = "requires run-owned loopback MySQL, witness, RabbitMQ and composite binaries"]
async fn composite_source_partition_preserves_qualified_reads() {
    run_services(ServiceRun::SourcePartition).await;
}

#[path = "disputed_edits.rs"]
mod disputed_edits;
#[tokio::test]
#[ignore = "requires isolated MySQL, witness, RabbitMQ and three generation nodes"]
async fn composite_disputed_edits() {
    run_services(ServiceRun::Disputes).await;
}

#[tokio::test]
#[ignore = "isolated live business writer, witness, Rabbit and three composite SDK processes"]
async fn composite_sdk_payment() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::Normal)).await;
}

#[tokio::test]
#[ignore = "isolated SDK business writer, MySQL pair, Rabbit and three generation nodes"]
async fn composite_sdk_staged_revocation() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::Staged)).await;
}

#[tokio::test]
#[ignore = "three composite SDK processes and disposable isolated services"]
async fn composite_sdk_crash_before_commit() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::BeforeCommit)).await;
}
#[tokio::test]
#[ignore = "three composite SDK processes and disposable isolated services"]
async fn composite_sdk_crash_after_commit() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::AfterCommit)).await;
}

#[path = "sdk_faults.rs"]
mod sdk_faults;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "isolated three-node RabbitMQ, MySQL business writer and archive pair"]
async fn composite_sdk_propagation_window() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::Window)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "isolated three-node RabbitMQ, MySQL business writer and archive pair"]
async fn composite_case_3b_issue22_same_second_missing_order_evidence() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::Hold)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "isolated three-node RabbitMQ, MySQL business writer and archive pair"]
async fn composite_sdk_commit_reply_lost() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::CommitLost)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "isolated three-node RabbitMQ, MySQL business writer and archive pair"]
async fn composite_case_3b_full_g_governance_lost_reply() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::HttpLost)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fresh three-node services, isolated RabbitMQ and three MySQL writers"]
async fn composite_case_3b_issue22_same_second_status_first() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::RevokeFirst)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fresh three-node services, isolated RabbitMQ and three MySQL writers"]
async fn composite_case_3b_issue22_same_second_payment_first() {
    run_services(ServiceRun::Sdk(sdk_faults::Mode::PaymentFirst)).await;
}

#[path = "issuer_rotation.rs"]
mod issuer_rotation;
#[tokio::test]
#[ignore = "requires isolated MySQL, witness, RabbitMQ and three generation nodes"]
async fn composite_rotations_require_issuer_activation() {
    run_services(ServiceRun::Rotations).await;
}

#[path = "offline.rs"]
mod offline;
#[tokio::test]
#[ignore = "run-owned MySQL pair, RabbitMQ and externally controlled database outage"]
async fn composite_offline_http() {
    assert_eq!(env::var("ASTRAL_OFFLINE_HTTP").as_deref(), Ok("1"));
    run_services(ServiceRun::Offline).await
}
enum ServiceRun<'a> {
    Offline,
    Mapping(&'a cluster::Cluster),
    Rotations,
    Sdk(sdk_faults::Mode),
    Disputes,
    SourcePartition,
    Recovery,
    Composite,
    Configured,
    Partition(&'a cluster::Cluster),
    R2ProcessPublishedGap(&'a cluster::Cluster),
    R2ProcessDelayedStop(&'a cluster::Cluster),
    R2ProcessAppliedRestart(&'a cluster::Cluster),
    R2ProcessReleaseBoth(&'a cluster::Cluster),
}

async fn run_services(run: ServiceRun<'_>) {
    let experiment = match run {
        ServiceRun::Configured
        | ServiceRun::Offline
        | ServiceRun::Rotations
        | ServiceRun::Disputes
        | ServiceRun::Sdk(_)
        | ServiceRun::Composite
        | ServiceRun::Recovery
        | ServiceRun::SourcePartition => None,
        ServiceRun::Mapping(c)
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
    sqlx::raw_sql(FRESH_SCHEMA).execute(&pool).await.unwrap();
    for ddl in [
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../astral-db/fresh-schema/monitor.sql"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../astral-db/fresh-schema/monitor_operation.sql"
        )),
    ] {
        sqlx::raw_sql(ddl).execute(&pool).await.unwrap();
    }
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
    if matches!(run, ServiceRun::Mapping(_)) {
        cluster::mapping::register(&mut spec, &mut rules);
    }
    if experiment.is_some() && env::var("CASE3A_PARTITION").as_deref() == Ok("pressure") {
        let rows = rules["rules"].as_array_mut().unwrap();
        for i in rows.len()..512 {
            rows.push(serde_json::json!({"ruleId":format!("load-{i}"),"resource":"user_card","action":"create","effect":"ALLOW","ownerScope":"all"}));
        }
    }
    let payment_run = matches!(
        run,
        ServiceRun::Sdk(_)
            | ServiceRun::R2ProcessPublishedGap(_)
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
    let business = if payment_run {
        let name = env::var("ASTRAL_SDK_BUSINESS_DATABASE_NAME").unwrap();
        assert!(name.starts_with("astral_rehearsal_") && name.ends_with("_business"));
        let endpoint = UnifiedDatabaseAuthority::new(
            env::var("ASTRAL_SDK_BUSINESS_SERVER_ID")
                .unwrap()
                .parse()
                .unwrap(),
            name,
        )
        .unwrap();
        assert_ne!(authority.server_id(), endpoint.server_id());
        let pool = MySqlPool::connect(&env::var("ASTRAL_SDK_BUSINESS_DATABASE_URL").unwrap())
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        endpoint.verify_in_tx(&mut tx).await.unwrap();
        tx.rollback().await.unwrap();
        for ddl in FRESH_SCHEMA.split(';') {
            if let Some((_, table)) = ddl.split_once("CREATE TABLE ") {
                if table.starts_with("unified_auth_sdk_")
                    || table.starts_with("unified_auth_sensitive_read_audit ")
                    || table.starts_with("unified_auth_deny_audit ")
                {
                    sqlx::raw_sql(&format!("CREATE TABLE {table}"))
                        .execute(&pool)
                        .await
                        .unwrap();
                }
            }
        }
        Some((pool, endpoint))
    } else {
        None
    };
    let payments = if payment_run {
        let identity = astral_types::unified_authorization::CandidateIdentity {
            user_id: spec.admin_user_id,
            identity_card_id: spec.admin_identity_card_id,
            user_card_id: spec.admin_user_card_id,
            tenant_id: spec.tenant_id,
        };
        Some(
            crate::snapshot::sdk_policy::payment_process::Payments::prepare(
                &business.as_ref().unwrap().0,
                identity,
                seed,
                business.as_ref().unwrap().1.fingerprint(),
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
    let fence_node_three = Uuid::new_v4();
    let (fence_node_three_seed, fence_node_three_public) = random_signing_seed(4);
    // Logical placement for the process fixture. This test cannot attest
    // to three independent physical machines.
    let fence_member_manifest = serde_json::json!([
        {"nodeId": fence_node_one.to_string(), "verificationKey": fence_node_one_public,"failureDomain":Uuid::new_v4()},
        {"nodeId": fence_node_two.to_string(), "verificationKey": fence_node_two_public,"failureDomain":Uuid::new_v4()},
        {"nodeId": fence_node_three.to_string(), "verificationKey": fence_node_three_public,"failureDomain":Uuid::new_v4()},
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
    let fence_manifest_three = temporary.write(
        "session-fence-node-three.json",
        &serde_json::to_vec(&serde_json::json!({
            "clusterId":fence_membership["clusterId"],"membershipGeneration":1u64,
            "members":fence_member_manifest,
            "nodeId":fence_node_three.to_string(),"incarnationId":Uuid::new_v4().to_string(),
            "nodeGeneration":1u64,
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
    let source_link = if matches!(run, ServiceRun::SourcePartition | ServiceRun::Recovery) {
        Some(tokio::join!(
            source_link::SourceLink::connect(&db_url),
            source_link::SourceLink::connect(&witness_url)
        ))
    } else {
        None
    };
    let mapping = if let ServiceRun::Mapping(lab) = run {
        Some(
            cluster::mapping::Deployment::prepare(
                &lab.source,
                &authority,
                spec.tenant_id,
                &temporary,
            )
            .await,
        )
    } else {
        None
    };
    let db_url = mapping.as_ref().map(|m| m.writer.clone()).unwrap_or(db_url);
    let redactions = Arc::new(vec![
        source_link
            .as_ref()
            .map(|(link, _)| link.url.clone())
            .unwrap_or_default(),
        source_link
            .as_ref()
            .map(|(_, link)| link.url.clone())
            .unwrap_or_default(),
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
    let [gateway_addr, invalid_addr, mut gateway_two_addr] = free_addresses().await;
    if paired::coordinator() {
        assert!(matches!(
            run,
            ServiceRun::Composite
                | ServiceRun::Recovery
                | ServiceRun::Disputes
                | ServiceRun::Rotations
        ));
        gateway_two_addr = paired::address();
    }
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
            format!("error,astral::generation_rpc=debug,astral::governance_progress=debug,astral_db=warn,astral_generation=info,policy_engine::engine::unified=debug,astral_trustgraph::runtime::unified_runtime=debug,astral_trustgraph::service::unified_bootstrap_authority::replica_reads=debug,astral_trustgraph::service::unified_governance_fence_node::published=info{}",if generation_probe_enabled() || matches!(run, ServiceRun::Disputes | ServiceRun::Sdk(_)){",astral::generation_phase=debug"}else{""}),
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
        ("RABBITMQ_URL", rabbit_url.clone()),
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
        ("JWT_ACCESS_SECRET", access_secret.clone()),
        ("JWT_REFRESH_SECRET", refresh_secret),
        ("JWT_ACCESS_ISSUER", "identity".into()),
        ("JWT_REFRESH_ISSUER", "identity".into()),
        ("JWT_ACCESS_AUDIENCE", "gateway".into()),
        ("JWT_REFRESH_AUDIENCE", "session".into()),
        ("JWT_ACCESS_KID", "process-access".into()),
        ("JWT_REFRESH_KID", "process-refresh".into()),
        (
            "CORS_ALLOWED_ORIGINS",
            format!("http://{}", std::net::Ipv4Addr::LOCALHOST),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();

    if matches!(run, ServiceRun::Configured) {
        let mut pins = variables.clone();
        pins.extend([
            (
                "ASTRAL_UNIFIED_ROLLBACK_SIGNER_FILE".into(),
                signer_file.display().to_string(),
            ),
            (
                "ASTRAL_UNIFIED_SESSION_FENCE_NODE_ENABLED".into(),
                "true".into(),
            ),
            (
                "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST".into(),
                fence_manifest_one.display().to_string(),
            ),
            (
                "ASTRAL_UNIFIED_SESSION_FENCE_NODE_SIGNING_SEED".into(),
                fence_node_one_seed.clone(),
            ),
        ]);
        let mut invalid_variables = pins.clone();
        invalid_variables.push(("ASTRAL_UNIFIED_LOGIN_ENABLED".into(), "false".into()));
        let mut invalid = spawn(
            &temporary,
            "invalid",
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

        let mut wrong_profile = pins.clone();
        wrong_profile.push((
            "ASTRAL_UNIFIED_DISTRIBUTED_RUNTIME_ENABLED".into(),
            "false".into(),
        ));
        {
            let name = "invalid-revocation-profile-identity";
            let mut service = spawn(
                &temporary,
                name,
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
            invalid_addr,
            &pins,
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
    }
    {
        if let Some(p) = &payments {
            temporary.write("payment-test-keys", &p.config());
        }
        let mut restart = Vec::new();
        let mut owners = Vec::new();
        let faults = if let ServiceRun::Sdk(mode) = run {
            Some(sdk_faults::Links::new(mode, &rabbit_url).await)
        } else {
            None
        };

        for (name, addr, manifest, key) in [
            (
                "composite-a",
                gateway_addr,
                &fence_manifest_one,
                &fence_node_one_seed,
            ),
            (
                "composite-b",
                gateway_two_addr,
                &fence_manifest_two,
                &fence_node_two_seed,
            ),
            (
                "composite-c",
                invalid_addr,
                &fence_manifest_three,
                &fence_node_three_seed,
            ),
        ] {
            let mut env = variables.clone();
            if name == "composite-a" {
                if let Some(links) = &faults {
                    links.route(&mut env);
                }
            }
            if let Ok(heartbeat) = std::env::var("ASTRAL_GENERATION_HEARTBEAT_MS") {
                env.push(("ASTRAL_GENERATION_HEARTBEAT_MS".into(), heartbeat))
            }
            if let Some(lab) = experiment {
                let broker = match name {
                    "composite-a" => &lab.via_first,
                    "composite-b" => &lab.via_gate,
                    _ => &lab.broker,
                };
                env.push(("RABBITMQ_URL".into(), broker.clone()));
            }
            if let Some((primary, witness)) = &source_link {
                for (name, value) in &mut env {
                    match name.as_str() {
                        "ASTRAL_UNIFIED_DATABASE_URL" | "DATABASE_URL" => {
                            value.clone_from(&primary.url)
                        }
                        "ASTRAL_UNIFIED_WITNESS_DATABASE_URL" => value.clone_from(&witness.url),
                        _ => {}
                    }
                }
            }
            env.extend([
                (
                    "ASTRAL_NODE_ID".into(),
                    format!("node-{}", Uuid::new_v4().simple()),
                ),
                (
                    "ASTRAL_UNIFIED_ROLLBACK_SIGNER_FILE".into(),
                    signer_file.display().to_string(),
                ),
                (
                    "ASTRAL_UNIFIED_SESSION_FENCE_NODE_ENABLED".into(),
                    "true".into(),
                ),
                (
                    "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST".into(),
                    manifest.display().to_string(),
                ),
                (
                    "ASTRAL_UNIFIED_SESSION_FENCE_NODE_SIGNING_SEED".into(),
                    key.clone(),
                ),
            ]);
            if let Some(mapping) = &mapping {
                mapping
                    .configure(
                        &mut env,
                        &temporary,
                        addr,
                        redactions.clone(),
                        owners.is_empty(),
                    )
                    .await;
            }
            if matches!(run,ServiceRun::Sdk(m) if m.crash() || m==sdk_faults::Mode::CommitLost) {
                env.push(("AAD_RECOVERY_NODE".into(), name.into()));
            }
            let mut service = spawn(&temporary, name, addr, &env, redactions.clone());
            if owners.is_empty() {
                restart = env;
                restart.push((
                    "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST".into(),
                    fence_manifest_one_restart.display().to_string(),
                ));
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert!(
                    service.child.try_wait().unwrap().is_none(),
                    "{}",
                    service.diagnostics()
                );
                assert!(tokio::net::TcpStream::connect(addr).await.is_err());
            }
            owners.push(service);
        }
        let [a, b, c] = owners.as_mut_slice() else {
            unreachable!()
        };
        tokio::join!(
            a.ready(gateway_addr),
            b.ready(gateway_two_addr),
            c.ready(invalid_addr)
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(45))
            .build()
            .unwrap();
        let evidence = offline::Evidence::new(&pool, &fence_membership, authority.fingerprint());
        let mut login_ops = Vec::new();
        let mut issued = Vec::new();
        let mut refreshes = Vec::new();
        let primary = format!("http://{gateway_addr}");
        let secondary = format!("http://{gateway_two_addr}");
        if matches!(run, ServiceRun::Offline) {
            offline::wait_database(false).await;
        }
        if matches!(run, ServiceRun::Configured) {
            composite_business::discover(&evidence, &client, &primary, &spec, &password).await;
        }
        for (here, other) in [
            (gateway_addr, gateway_two_addr),
            (gateway_two_addr, gateway_addr),
            (invalid_addr, gateway_addr),
        ] {
            let login_op = id();
            login_ops.push(login_op);
            let login=client.post(format!("http://{here}/api/v1/auth/sessions"))
                .json(&serde_json::json!({"operationId":login_op,"loginName":spec.login_name,"password":password,"userCardId":spec.admin_user_card_id}))
                .send().await.unwrap();
            assert_eq!(
                login.status(),
                reqwest::StatusCode::OK,
                "{} {}",
                a.diagnostics(),
                b.diagnostics()
            );
            let tokens: serde_json::Value = login.json().await.unwrap();
            let access = tokens["accessToken"].as_str().unwrap();
            issued.push(access.to_owned());
            refreshes.push(tokens["refreshToken"].as_str().unwrap().to_owned());
            let get = |addr| {
                client
                    .get(format!("http://{addr}{UNIFIED_SELF_CONTEXT_PATH}"))
                    .bearer_auth(access)
                    .send()
            };
            let result = get(here).await.unwrap();
            assert_eq!(
                result.status(),
                reqwest::StatusCode::OK,
                "{} {}",
                a.diagnostics(),
                b.diagnostics()
            );
            assert_eq!(
                result.json::<serde_json::Value>().await.unwrap()["userCardId"],
                spec.admin_user_card_id.to_string()
            );
            assert_eq!(
                get(other).await.unwrap().status(),
                reqwest::StatusCode::UNAUTHORIZED
            );
        }
        if matches!(run, ServiceRun::Offline) {
            let outage = offline::exercise(
                &client,
                [&primary, &secondary],
                &spec,
                &password,
                &issued,
                &refreshes,
                [a, b],
            )
            .await;
            a.stop_graceful().await;
            let mut replacement = spawn(
                &temporary,
                "composite-restart",
                gateway_addr,
                &restart,
                redactions.clone(),
            );
            replacement.ready(gateway_addr).await;
            let expected = offline::recovered(
                &client,
                [&primary, &secondary],
                &spec,
                &password,
                &issued[0],
                (&format!("http://{invalid_addr}"), &issued[2]),
                outage,
            )
            .await;
            offline::wait_database(true).await;
            offline::verify_archive(&pool, expected, &fence_membership, authority.fingerprint())
                .await;
            tokio::join!(
                replacement.stop_graceful(),
                b.stop_graceful(),
                c.stop_graceful()
            );
            return;
        }
        if mapping.is_some() {
            cluster::mapping::exercise(&pool, spec.tenant_id, &client, &primary, &issued[0], a)
                .await;
            tokio::join!(a.stop_graceful(), b.stop_graceful(), c.stop_graceful());
            return;
        }
        if matches!(run, ServiceRun::Configured) {
            let bases = [primary.as_str(), secondary.as_str()];
            cluster::mapping::disabled(&client, &primary, &issued[0]).await;
            let card = composite_business::provision(
                &pool,
                &client,
                bases,
                &spec,
                [&issued[0], &issued[1]],
                a,
                b,
            )
            .await;
            composite_business::Cluster {
                evidence: &evidence,
                client: &client,
                bases,
                nodes: [a, b],
                spec: &spec,
                password: &password,
            }
            .revoke(&issued[0], &refreshes[0], card)
            .await;
            tokio::join!(a.stop_graceful(), b.stop_graceful(), c.stop_graceful());
            return;
        }
        if matches!(run, ServiceRun::Rotations) {
            issuer_rotation::run(
                &evidence,
                &client,
                [&primary, &secondary],
                &spec,
                [&issued[0], &issued[1]],
                &refreshes[1],
                b,
            )
            .await;
            tokio::join!(a.stop_graceful(), b.stop_graceful(), c.stop_graceful());
            return;
        }
        if let Some(lab) = experiment {
            let (batch, change, _) = deny_profile(&spec, rules, now, &pool).await;
            let urls =
                [&primary, &secondary].map(|base| format!("{base}{UNIFIED_SELF_CONTEXT_PATH}"));
            let third = format!("http://{invalid_addr}{UNIFIED_SELF_CONTEXT_PATH}");
            let mut probe = cluster::Probe {
                accepted_generation: Arc::new(std::sync::atomic::AtomicU64::new(1)),
                user: spec.admin_user_id,
                rule: spec.rule_set_id,
                c: lab,
                pool: &pool,
                client: &client,
                access: [&issued[0], &issued[1]],
                urls: [&urls[0], &urls[1]],
                bases: [&primary, &secondary],
                members: [
                    (fence_node_one, fence_incarnation_one),
                    (fence_node_two, fence_incarnation_two),
                ],
                batch,
                change,
            };
            if let Some(dir) = env::var_os("CASE3B_R2_PROCESS_LOG_DIR") {
                let mut masked = redactions.as_ref().clone();
                masked.extend(issued.iter().chain(&refreshes).cloned());
                masked.extend([
                    session_identity_seed,
                    fence_node_one_seed,
                    fence_node_two_seed,
                    fence_node_three_seed,
                ]);
                temporary.configure_log_export(PathBuf::from(dir), Arc::new(masked));
            }
            let scenario = cluster::Scenario {
                temporary: &temporary,
                restart: &restart,
                redactions: redactions.clone(),
                addr: gateway_addr,
                incarnation: fence_incarnation_one_restart,
                spec: &spec,
                password: &password,
                third: (&third, &issued[2]),
                cluster: fence_cluster,
            };
            let mode = match run {
                ServiceRun::Partition(_) => {
                    probe.partition(scenario, [a, b, c]).await;
                    return;
                }
                ServiceRun::R2ProcessPublishedGap(_) => cluster::R2ProcessMode::PublishedGap,
                ServiceRun::R2ProcessDelayedStop(_) => cluster::R2ProcessMode::DelayedStop,
                ServiceRun::R2ProcessAppliedRestart(_) => cluster::R2ProcessMode::AppliedRestart,
                ServiceRun::R2ProcessReleaseBoth(_) => cluster::R2ProcessMode::ReleaseBoth,
                _ => unreachable!(),
            };
            probe
                .r2_process(
                    scenario,
                    [a, b, c],
                    mode,
                    payments.as_ref().unwrap(),
                    &login_ops,
                )
                .await;
            return;
        }
        if let Some(links) = faults {
            let (batch, change, _) = deny_profile(&spec, rules, now, &pool).await;
            // Proxy sockets are part of the node transport until shutdown completes.
            let third = format!("http://{invalid_addr}");
            let scenario = sdk_faults::Scenario {
                links: &links,
                evidence: &evidence,
                writer: &business.as_ref().unwrap().0,
                payment: payments.as_ref().unwrap(),
                client: &client,
                bases: [&primary, &secondary, &third],
                access: [&issued[0], &issued[1], &issued[2]],
                secret: &access_secret,
                nodes: [a, b, c],
                temporary: &temporary,
                batch,
                change,
            };
            if matches!(run,ServiceRun::Sdk(m) if m.crash()) {
                let replacement = async {
                    while !temporary.0.join("restart-allowed").exists() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let mut new_boot = spawn(
                        &temporary,
                        "composite-restart",
                        gateway_addr,
                        &restart,
                        redactions.clone(),
                    );
                    let status =
                        tokio::time::timeout(Duration::from_secs(35), new_boot.child.wait())
                            .await
                            .expect("replacement remained live")
                            .unwrap();
                    assert!(!status.success());
                    let diagnostic = new_boot.diagnostics();
                    assert!(
                        diagnostic.contains("generation recovery blocked by unretired boot"),
                        "{diagnostic}"
                    );
                    temporary.write("replacement-rejected", b"");
                    println!("REJOIN batch={batch} old_boot_unretired=true serving=false");
                };
                tokio::join!(scenario.run(), replacement);
                assert_eq!(a.child.wait().await.unwrap().signal(), Some(libc::SIGKILL));
                // A's boot was not retired. Do not forge a drain to obtain
                // graceful departure of the remaining holders.
                for service in [b, c] {
                    service.child.kill().await.unwrap();
                }
                return;
            }
            scenario.run().await;
            tokio::join!(a.stop_graceful(), b.stop_graceful(), c.stop_graceful());
            return;
        }
        if matches!(run, ServiceRun::Disputes) {
            disputed_edits::run(
                &pool,
                &client,
                [&primary, &secondary],
                [&issued[0], &issued[1]],
                &spec,
                [a, b],
            )
            .await;
            tokio::join!(a.stop_graceful(), b.stop_graceful(), c.stop_graceful());
            return;
        }
        if matches!(run, ServiceRun::SourcePartition) {
            let (link, witness) = source_link.expect("measured persistence proxy");
            assert!(a.child.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_secs(3)).await;
            let before = (link.bytes(), witness.bytes());
            let rpcs = temporary.generation_rpcs();
            assert!(
                rpcs > 0,
                "startup did not exercise the generation RPC probe"
            );
            assert!(
                before.0 > 0 && before.1 > 0,
                "both metered paths must have participated in recovery"
            );
            tokio::time::sleep(Duration::from_secs(6)).await;
            let idle = (link.bytes(), witness.bytes());
            assert_eq!(idle, before, "idle nodes still contacting persistence");
            assert_eq!(
                temporary.generation_rpcs(),
                rpcs,
                "idle authority used client RPC"
            );
            let mut latency = Vec::with_capacity(96);
            let started = std::time::Instant::now();
            for _ in 0..32 {
                for (addr, token) in [
                    (gateway_addr, &issued[0]),
                    (gateway_two_addr, &issued[1]),
                    (invalid_addr, &issued[2]),
                ] {
                    let begin = Instant::now();
                    let r = client
                        .get(format!("http://{addr}{UNIFIED_SELF_CONTEXT_PATH}"))
                        .bearer_auth(token)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(r.status(), reqwest::StatusCode::OK, "{}", a.diagnostics());
                    assert_eq!(
                        r.json::<serde_json::Value>().await.unwrap()["userCardId"],
                        spec.admin_user_card_id.to_string()
                    );
                    latency.push(begin.elapsed().as_nanos());
                }
            }
            let wall = started.elapsed().as_nanos();
            assert_eq!(
                temporary.generation_rpcs(),
                rpcs,
                "ordinary reads used a node RPC"
            );
            assert_eq!(
                (link.bytes(), witness.bytes()),
                idle,
                "hot reads still contacting persistence"
            );
            latency.sort_unstable();
            assert_eq!(latency.len(), 96);
            let percentile = |n: usize| latency[(latency.len() * n).div_ceil(100) - 1];
            eprintln!("3 nodes, idle=6s, reads=96, primary_bytes=0, witness_bytes=0, client_rpc=0, reads_wall_ns={wall}, http_ns_p50={}, p95={}, p99={}, max={}",percentile(50),percentile(95),percentile(99),latency.last().unwrap());
            tokio::join!(link.disconnect(), witness.disconnect());
            // No SQL lease renewal is needed while the authority and
            // control stream stay current. Outlive both retired intervals.
            tokio::time::sleep(Duration::from_secs(10)).await;
            for (addr, token) in [
                (gateway_addr, &issued[0]),
                (gateway_two_addr, &issued[1]),
                (invalid_addr, &issued[2]),
            ] {
                let r = client
                    .get(format!("http://{addr}{UNIFIED_SELF_CONTEXT_PATH}"))
                    .bearer_auth(token)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK, "{}", a.diagnostics());
            }
            tokio::join!(a.stop_graceful(), b.stop_graceful(), c.stop_graceful());
            return;
        }
        a.stop_graceful().await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        let survivor = format!("http://{gateway_two_addr}{UNIFIED_SELF_CONTEXT_PATH}");
        for (token, expected) in issued
            .iter()
            .zip([reqwest::StatusCode::UNAUTHORIZED, reqwest::StatusCode::OK])
        {
            let response = client
                .get(&survivor)
                .bearer_auth(token)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{}", b.diagnostics());
        }
        if matches!(run, ServiceRun::Recovery) {
            let mut replacement = spawn(
                &temporary,
                "composite-restart",
                gateway_addr,
                &restart,
                redactions.clone(),
            );
            replacement.ready(gateway_addr).await;
            let base = format!("http://{gateway_addr}");
            let context = format!("{base}{UNIFIED_SELF_CONTEXT_PATH}");
            assert_eq!(
                client
                    .get(&context)
                    .bearer_auth(&issued[0])
                    .send()
                    .await
                    .unwrap()
                    .status(),
                reqwest::StatusCode::UNAUTHORIZED
            );
            let login=client.post(format!("{base}/api/v1/auth/sessions"))
                .json(&serde_json::json!({"operationId":id(),"loginName":spec.login_name,"password":password,"userCardId":spec.admin_user_card_id})).send().await.unwrap();
            assert_eq!(
                login.status(),
                reqwest::StatusCode::OK,
                "{}",
                replacement.diagnostics()
            );
            let tokens: serde_json::Value = login.json().await.unwrap();
            let access = tokens["accessToken"].as_str().unwrap();
            let third = format!("http://{invalid_addr}{UNIFIED_SELF_CONTEXT_PATH}");
            let endpoints = [
                (&context, access),
                (&survivor, issued[1].as_str()),
                (&third, issued[2].as_str()),
            ];
            for (url, token) in endpoints {
                let r = client.get(url).bearer_auth(token).send().await.unwrap();
                assert_eq!(
                    r.status(),
                    reqwest::StatusCode::OK,
                    "{} {}",
                    replacement.diagnostics(),
                    b.diagnostics()
                );
            }
            let (batch, change, _) = deny_profile(&spec, rules, now, &pool).await;
            let accepted = client
                .post(format!("{base}{UNIFIED_GOVERNANCE_BATCH_PATH}"))
                .bearer_auth(access)
                .json(&change)
                .send()
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "governance transport {e:?} {} {}",
                        replacement.diagnostics(),
                        b.diagnostics()
                    )
                });
            assert_eq!(
                accepted.status(),
                reqwest::StatusCode::ACCEPTED,
                "{} {}",
                replacement.diagnostics(),
                b.diagnostics()
            );
            let submitted = accepted.json::<serde_json::Value>().await.unwrap();
            assert_eq!(submitted["operationId"], batch.to_string());
            assert_eq!(submitted["state"], "LOCAL_APPLIED");
            assert_eq!(submitted["activation"], "PENDING");
            assert_eq!(submitted["restrictionInstalled"], true);
            let (activation, boots) = evidence.transition(batch).await;
            let old = issuer_boot(&issued[0], &access_secret);
            assert!(!boots.contains(&old));
            assert_eq!(
                boots,
                endpoints
                    .map(|(_, t)| issuer_boot(t, &access_secret))
                    .into_iter()
                    .collect()
            );
            for (url, token) in endpoints {
                let r = client.get(url).bearer_auth(token).send().await.unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
            }
            let path = astral_common::unified_gateway::UNIFIED_GOVERNANCE_RECONCILE_PATH;
            let result = client
                .post(format!("{base}{path}"))
                .bearer_auth(access)
                .json(&change)
                .send()
                .await
                .unwrap();
            assert_eq!(result.status(), reqwest::StatusCode::OK);
            let result = result.json::<serde_json::Value>().await.unwrap();
            assert_eq!(result["state"], "COMPLETED");
            assert_eq!(result["batchId"], batch.to_string());
            assert_eq!(result["activatedPosition"], activation);
            // A durable local denial remains deliverable when both cold
            // sinks are offline. Check the very same IDs after reconnection.
            let (link, witness) = source_link.expect("isolated persistence proxies");
            tokio::join!(link.suspend(true), witness.suspend(true));
            if paired::coordinator() {
                paired::suspend(true).await;
            }
            let mut ids = std::collections::BTreeSet::new();
            for (url, token) in endpoints {
                let r = client.get(url).bearer_auth(token).send().await.unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
                let id = r.headers()["x-authorization-audit-id"]
                    .to_str()
                    .unwrap()
                    .parse::<AuthorizationId>()
                    .unwrap();
                assert!(ids.insert(id));
                assert!(r.bytes().await.unwrap().is_empty());
                let count:i64=sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_generation_archive WHERE operation_id=? AND phase='DENIED'")
                    .bind(id.as_bytes().as_slice()).fetch_one(&pool).await.unwrap();
                assert_eq!(count, 0);
            }
            tokio::join!(link.suspend(false), witness.suspend(false));
            if paired::coordinator() {
                paired::suspend(false).await;
            }
            for id in ids {
                evidence.event(id, "DENIED").await;
            }
            println!("GENERATION_AUDIT disconnected=3 local_denial=403 archived_after_reconnect=3");
            tokio::join!(
                replacement.stop_graceful(),
                b.stop_graceful(),
                c.stop_graceful()
            );
        } else {
            tokio::join!(b.stop_graceful(), c.stop_graceful());
        }
    }
}
