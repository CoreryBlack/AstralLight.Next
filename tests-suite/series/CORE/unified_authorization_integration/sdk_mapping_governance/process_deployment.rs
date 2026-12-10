//! Exercise the enabled mapping route in real isolated service processes.

use super::*;
use std::{path::PathBuf, process::Stdio, time::Instant};

use astral_common::config::JwtTokenProfile;
use tokio::process::{Child, Command};

const IDENTITY_MIGRATION: &str = include_str!(
    "../../../../../astral-db/unified-migrations/20261208000002_unified_identity_creation.sql"
);
const SESSION_MIGRATION: &str = include_str!(
    "../../../../../astral-db/unified-migrations/20261208000003_unified_session_operation_identity.sql"
);
const SECURITY_MIGRATION: &str = include_str!(
    "../../../../../astral-db/unified-migrations/20261208000004_unified_identity_security_audit.sql"
);
const SENSITIVE_READ_MIGRATION: &str = include_str!(
    "../../../../../astral-db/unified-migrations/20261209000008_unified_sensitive_read_audit.sql"
);

pub(super) async fn migrate_runtime_dependencies(pool: &MySqlPool) {
    for (sql, call, drop_routine) in [
        (
            IDENTITY_MIGRATION,
            "CALL unified_identity_migrate_20261208000002()",
            "DROP PROCEDURE unified_identity_migrate_20261208000002",
        ),
        (
            SESSION_MIGRATION,
            "CALL unified_session_op_migrate_20261208000003()",
            "DROP PROCEDURE unified_session_op_migrate_20261208000003",
        ),
        (
            SECURITY_MIGRATION,
            "CALL unified_identity_security_migrate_20261208000004()",
            "DROP PROCEDURE unified_identity_security_migrate_20261208000004",
        ),
        (
            SENSITIVE_READ_MIGRATION,
            "CALL unified_sensitive_read_migrate_20261209000008()",
            "DROP PROCEDURE unified_sensitive_read_migrate_20261209000008",
        ),
    ] {
        let body = sql
            .split_once("DELIMITER $$\n")
            .unwrap()
            .1
            .split_once("END$$\nDELIMITER ;")
            .unwrap()
            .0;
        let routine = format!("{body}END");
        let mut connection = pool.acquire().await.unwrap();
        sqlx::query("SET @unified_expected_database=?, @unified_expected_server_uuid=?, @unified_run_id=?, @unified_artifact_sha256=?, @unified_base_artifact_sha256=?, @unified_approval_ref=?, @unified_backup_ref=?, @unified_recovery_ref=?")
            .bind(std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap())
            .bind(std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap())
            .bind(std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap())
            .bind(hex::encode(Sha256::digest(sql.as_bytes())))
            .bind(std::env::var("ASTRAL_UNIFIED_TEST_SCHEMA_SHA256").unwrap())
            .bind("isolated-rehearsal").bind("disposable-empty").bind("discard-container")
            .execute(&mut *connection).await.unwrap();
        sqlx::raw_sql(&routine)
            .execute(&mut *connection)
            .await
            .unwrap();
        sqlx::raw_sql(call).execute(&mut *connection).await.unwrap();
        sqlx::raw_sql(drop_routine)
            .execute(&mut *connection)
            .await
            .unwrap();
    }
    crate::credential_operation_fixture::migrate(pool).await;
}

pub(super) struct RuntimeCase<'a> {
    pub pool: &'a MySqlPool,
    pub fixture: &'a Fixture,
    pub context: &'a UnifiedGatewayContext,
    pub database: &'a str,
    pub writer_url: &'a str,
    pub statement: &'a [u8],
    pub deployment_public: [u8; 32],
    pub bearer: &'a str,
    pub profile: &'a JwtTokenProfile,
    pub expires_at: i64,
    pub temporary: &'a PreflightFiles,
}

struct Service {
    name: &'static str,
    child: Child,
    log: PathBuf,
    redactions: Vec<String>,
}

impl Service {
    fn diagnostics(&self) -> String {
        let mut value = std::fs::read_to_string(&self.log).unwrap_or_default();
        for secret in self.redactions.iter().filter(|secret| !secret.is_empty()) {
            value = value.replace(secret, "[redacted]");
        }
        value
            .chars()
            .rev()
            .take(3000)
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
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "{} exited before startup ({status}): {}",
                    self.name,
                    self.diagnostics()
                );
            }
            if client
                .get(format!("http://{address}/__sdk-startup-probe"))
                .send()
                .await
                .is_ok_and(|response| response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE)
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{} startup timed out: {}",
                self.name,
                self.diagnostics()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn stop(mut self) {
        let pid = self.child.id().expect("owned service has an id");
        // SAFETY: the id belongs to this still-owned child; SIGINT requests its
        // normal shutdown and the following wait proves it exited.
        assert_eq!(
            unsafe { libc::kill(i32::try_from(pid).unwrap(), libc::SIGINT) },
            0
        );
        let status = tokio::time::timeout(Duration::from_secs(60), self.child.wait())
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
}

fn spawn(
    case: &RuntimeCase<'_>,
    executable: &str,
    name: &'static str,
    address: std::net::SocketAddr,
    variables: &[(String, String)],
    redactions: &[String],
) -> Service {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let binary = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
        .join("debug")
        .join(executable);
    assert!(
        binary.is_file(),
        "build the service binaries before the isolated process test"
    );
    let log = case.temporary.0.join(format!("{name}.log"));
    let output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&log)
        .unwrap();
    let mut command = Command::new(binary);
    command
        .env_clear()
        .current_dir(&case.temporary.0)
        .envs(variables.iter().map(|(key, value)| (key, value)))
        .env("LISTEN_ADDR", address.to_string())
        .stdout(Stdio::from(output.try_clone().unwrap()))
        .stderr(Stdio::from(output))
        .kill_on_drop(true);
    Service {
        name,
        child: command.spawn().unwrap(),
        log,
        redactions: redactions.to_vec(),
    }
}

pub(super) async fn exercise(case: RuntimeCase<'_>) {
    let captured = capture_card_candidates(
        case.pool,
        case.fixture.identity,
        case.context.issued_at_ms / 1_000,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let anchors: Vec<Value> = case.fixture.anchors.iter().map(|anchor| {
        let scope = anchor.scope();
        json!({
            "kind": match scope.kind { PublicationScopeKind::CardBindings => "card_bindings", PublicationScopeKind::SharedRuleSet => "shared_rule_set" },
            "tenant_id": scope.tenant_id, "aggregate_id": scope.aggregate_id,
            "bootstrap_id": anchor.bootstrap_id(), "artifact_hash": hex::encode(anchor.boundary().artifact_hash),
            "approval_digest": hex::encode(anchor.approval_digest()),
            "evidence_reference": std::str::from_utf8(anchor.evidence_reference()).unwrap(),
            "created_at": anchor.created_at(),
        })
    }).collect();
    let server = std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap();
    let manifest = json!({
        "database_server_id": server, "database_name": case.database,
        "registry_generation": registry.generation().get(), "registry_hash": hex::encode(registry.content_hash()),
        "anchors": anchors,
    });
    let manifest_path = case.temporary.write(
        "runtime-manifest.json",
        &serde_json::to_vec(&manifest).unwrap(),
    );
    let statement_path = case
        .temporary
        .write("runtime-statement.json", case.statement);
    let mut bad: Value = serde_json::from_slice(case.statement).unwrap();
    bad["signature"] = "00".repeat(64).into();
    let bad_path = case
        .temporary
        .write("runtime-invalid.json", &serde_json::to_vec(&bad).unwrap());
    let gateway_key = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let legacy_key = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let refresh_key = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let rabbit_user = Uuid::new_v4().simple().to_string();
    let rabbit_key = Uuid::new_v4().simple().to_string();
    let loopback = std::net::Ipv4Addr::LOCALHOST;
    let rabbit_url = format!("amqp://{rabbit_user}:{rabbit_key}@{loopback}:1/%2f");
    let listeners = [
        tokio::net::TcpListener::bind((loopback, 0)).await.unwrap(),
        tokio::net::TcpListener::bind((loopback, 0)).await.unwrap(),
        tokio::net::TcpListener::bind((loopback, 0)).await.unwrap(),
    ];
    let trustgraph_addr = listeners[0].local_addr().unwrap();
    let gateway_addr = listeners[1].local_addr().unwrap();
    let disabled_addr = listeners[2].local_addr().unwrap();
    drop(listeners);
    let variables: Vec<(String, String)> = [
        ("APP_PROFILE", "test".into()),
        ("RUST_LOG", "error".into()),
        ("METRICS_LISTEN_ADDR", "".into()),
        ("ASTRAL_MESSAGE_TRANSPORT", "rabbit".into()),
        ("RABBITMQ_URL", rabbit_url.clone()),
        ("ASTRAL_REGION_ID", "sdk-process-test".into()),
        (
            "ASTRAL_NODE_ID",
            format!("node-{}", Uuid::new_v4().simple()),
        ),
        ("ASTRAL_UNIFIED_DISTRIBUTED_RUNTIME_ENABLED", "true".into()),
        ("ASTRAL_UNIFIED_LOGIN_ENABLED", "true".into()),
        ("ASTRAL_UNIFIED_IDENTITY_CREATION_ENABLED", "true".into()),
        ("ASTRAL_UNIFIED_SDK_MAPPING_ENABLED", "true".into()),
        ("ASTRAL_UNIFIED_AUTHORITY_TIMEOUT_MS", "25000".into()),
        ("ASTRAL_UNIFIED_DATABASE_SERVER_ID", server),
        ("ASTRAL_UNIFIED_DATABASE_NAME", case.database.into()),
        ("ASTRAL_UNIFIED_DATABASE_URL", case.writer_url.into()),
        ("DATABASE_URL", case.writer_url.into()),
        (
            "ASTRAL_UNIFIED_BOOTSTRAP_MANIFEST",
            manifest_path.to_string_lossy().into_owned(),
        ),
        (
            "ASTRAL_UNIFIED_SDK_MAPPING_ROOT_TENANT",
            case.fixture.identity.tenant_id.to_string(),
        ),
        (
            "ASTRAL_UNIFIED_SDK_PREFLIGHT_PUBLIC_KEY",
            hex::encode(case.deployment_public),
        ),
        (
            "ASTRAL_UNIFIED_SDK_PREFLIGHT_STATEMENT",
            statement_path.to_string_lossy().into_owned(),
        ),
        ("ASTRAL_UNIFIED_GATEWAY_HMAC_SECRET", gateway_key.clone()),
        ("GATEWAY_HMAC_SECRET", legacy_key.clone()),
        (
            "ASTRAL_UNIFIED_AUTHORITY_SIGNING_SEED",
            hex::encode([43; 32]),
        ),
        ("JWT_ACCESS_SECRET", case.profile.secret.clone()),
        ("JWT_REFRESH_SECRET", refresh_key.clone()),
        ("JWT_ACCESS_ISSUER", case.profile.issuer.clone()),
        ("JWT_REFRESH_ISSUER", "identity".into()),
        ("JWT_ACCESS_AUDIENCE", case.profile.audience.clone()),
        ("JWT_REFRESH_AUDIENCE", "session".into()),
        ("JWT_ACCESS_KID", case.profile.kid.clone()),
        ("JWT_REFRESH_KID", "sdk-process-refresh".into()),
        ("IDENTITY_SERVICE_URI", format!("http://{loopback}:1")),
        ("TRUST_GRAPH_URI", format!("http://{trustgraph_addr}")),
        ("CORS_ALLOWED_ORIGINS", "http://localhost".into()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    let secrets = vec![
        case.writer_url.to_owned(),
        case.profile.secret.clone(),
        refresh_key,
        gateway_key,
        legacy_key,
        rabbit_url,
        rabbit_key,
    ];
    let mut invalid_variables = variables.clone();
    invalid_variables.push((
        "ASTRAL_UNIFIED_SDK_PREFLIGHT_STATEMENT".into(),
        bad_path.to_string_lossy().into_owned(),
    ));
    let mut invalid = spawn(
        &case,
        "astral-trustgraph",
        "sdk-invalid",
        trustgraph_addr,
        &invalid_variables,
        &secrets,
    );
    let invalid_status = tokio::time::timeout(Duration::from_secs(60), invalid.child.wait())
        .await
        .expect("invalid preflight did not stop")
        .unwrap();
    assert!(
        !invalid_status.success(),
        "TrustGraph accepted a forged deployment signature"
    );
    assert!(
        invalid
            .diagnostics()
            .contains("SDK mapping deployment evidence is not verified"),
        "TrustGraph rejected configuration before verifying the forged statement: {}",
        invalid.diagnostics()
    );
    let mut trustgraph = spawn(
        &case,
        "astral-trustgraph",
        "sdk-trustgraph",
        trustgraph_addr,
        &variables,
        &secrets,
    );
    trustgraph.ready(trustgraph_addr).await;
    let mut disabled_variables = variables.clone();
    disabled_variables.push(("ASTRAL_UNIFIED_SDK_MAPPING_ENABLED".into(), "false".into()));
    let mut disabled = spawn(
        &case,
        "astral-gateway",
        "sdk-disabled",
        disabled_addr,
        &disabled_variables,
        &secrets,
    );
    disabled.ready(disabled_addr).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(45))
        .build()
        .unwrap();
    let disabled_response = client
        .post(format!(
            "http://{disabled_addr}{UNIFIED_SDK_MAPPING_CHANGE_PATH}"
        ))
        .bearer_auth(case.bearer)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        disabled_response.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    disabled.stop().await;
    let mut gateway = spawn(
        &case,
        "astral-gateway",
        "sdk-gateway",
        gateway_addr,
        &variables,
        &secrets,
    );
    gateway.ready(gateway_addr).await;
    let operation = id();
    let mut command = tenant_command(
        operation,
        0,
        case.expires_at - 5,
        "ACTIVE",
        case.fixture.identity.tenant_id,
    );
    command["appId"] = "runtime_mapping_app".into();
    let response = client
        .post(format!(
            "http://{gateway_addr}{UNIFIED_SDK_MAPPING_CHANGE_PATH}"
        ))
        .bearer_auth(case.bearer)
        .header("x-user-id", "forged")
        .json(&command)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "runtime mapping failed: {body}; Gateway: {}; TrustGraph: {}",
        gateway.diagnostics(),
        trustgraph.diagnostics()
    );
    let committed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_sdk_mapping_change WHERE operation_id=?",
    )
    .bind(operation.as_bytes().as_slice())
    .fetch_one(case.pool)
    .await
    .unwrap();
    assert_eq!(committed, 1);
    gateway.stop().await;
    trustgraph.stop().await;
}
