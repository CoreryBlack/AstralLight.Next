//! Case 3b R1–R5 corrected production-architecture fixture (test-only).
use super::*;
use astral_common::unified_gateway::{
    encode_unified_gateway_headers, unified_gateway_body_digest, ObservedGatewayRequest,
    UnifiedGatewayContext, UNIFIED_GOVERNANCE_BATCH_PATH, UNIFIED_GOVERNANCE_RECONCILE_PATH,
};
use astral_db::{
    unified_content_mirror::ContentMirrorLimits,
    unified_governance_fence::{
        lock_active_fence_snapshot, GovernanceFenceVerifier, SessionFenceVerifier,
    },
    unified_governance_keys::{GovernanceKeyRecord, GovernanceKeySet, GovernanceKeyStatus},
    unified_rollback_request_guard::GovernanceRollback,
    unified_rollback_roots::RootKeySchedule,
    unified_rollback_source::{compare_rollback_observations, RollbackSourceWriter},
    unified_rollback_witness::{
        genesis_signature_message, IndependentRollbackWitness, WitnessOperationObservation,
    },
    unified_sdk_business_operation::UnifiedSdkBusinessOperationStore,
    UnifiedDatabaseAuthority,
};
use astral_mq::{
    config::NodeIdentity,
    unified_governance_fence::{
        GovernanceFenceNoticePhase, GovernanceFencePublishOutcome, GovernanceFenceTransport,
        LapinGovernanceFencePublisher, UnifiedGovernanceFenceNotice,
    },
    unified_session_fence::SessionFenceContext,
};

use astral_sdk_contracts::UnifiedWriteContext;
use astral_trustgraph::service::{
    unified_bootstrap_authority::{
        FenceDeliveryLease, FenceNoticeContext, TrustedUnifiedGovernanceRequest,
        UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedSdkWriteAttempt,
        UnifiedSdkWriteAttemptError, UnifiedSdkWriteAttemptInput, WitnessedFencedCommitOptions,
    },
    unified_governance_fence_node::{
        FullSessionWorkerConfig, GovernanceFenceLeaseWorker, GovernanceFenceNode,
        GovernanceFenceNodeConfig, GovernanceFenceNodeOwnership, GovernanceFenceNodeWorker,
        NodeSubscriptionObservation,
    },
    unified_target_owner::{
        UnifiedSdkLocalBusinessWriter, UnifiedSdkLocalStageError, UnifiedSdkLocalWrite,
    },
};
use astral_types::unified_authorization::{
    AuthorizationId, FenceMember, FenceMembership, FencePlan, RollbackCheckpoint,
};
use ed25519_dalek::{Signer, SigningKey};
use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
use policy_engine::{UnifiedMutationProbeDecision, UnifiedPolicyDecision};
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    future::Future,
    num::NonZeroU64,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};
use uuid::Uuid;

async fn pause_in_trigger(pool: &MySqlPool) {
    timeout(Duration::from_secs(3), async {
        loop {
            let n: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE DB=DATABASE() AND STATE='User sleep'",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if n > 0 {
                return;
            }
            sleep(Duration::from_millis(3)).await;
        }
    })
    .await
    .expect("trigger pause not observed");
}

const PAY: &[u8] = br#"{"payee":"vendor7","currency":"EUR","amount_cents":175000}"#;

struct Payment([u8; 32]);
impl UnifiedSdkLocalBusinessWriter for Payment {
    fn registration_digest(&self) -> [u8; 32] {
        self.0
    }
    fn stage<'a, 'db>(
        &'a self,
        tx: &'a mut sqlx::Transaction<'db, sqlx::MySql>,
        local: &'a UnifiedSdkLocalWrite<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<[u8; 32], UnifiedSdkLocalStageError>> + Send + 'a>>
    where
        'db: 'a,
    {
        Box::pin(async move {
            assert_eq!(local.context().action, "pay");
            assert_eq!(local.body(), PAY);
            assert_eq!(local.metadata(), b"if-match:7");
            let n = sqlx::query("UPDATE unified_rehearsal_sdk_target SET generation=8,paid_cents=175000 WHERE target_id=7 AND generation=7 AND paid_cents IS NULL")
                .execute(&mut **tx)
                .await
                .unwrap()
                .rows_affected();
            assert_eq!(n, 1);
            let digest: [u8; 32] = Sha256::digest(PAY).into();
            sqlx::query("INSERT INTO unified_rehearsal_sdk_business_audit VALUES (?,?)")
                .bind(local.context().operation_id.as_bytes())
                .bind(digest.as_slice())
                .execute(&mut **tx)
                .await
                .unwrap();
            Ok(digest)
        })
    }
}

#[derive(Clone)]
struct ServiceCtx {
    service: Arc<UnifiedBootstrapSelfAuthority>,
    db: UnifiedDatabaseAuthority,
}

fn clone_config(config: &UnifiedBootstrapAuthorityConfig) -> UnifiedBootstrapAuthorityConfig {
    UnifiedBootstrapAuthorityConfig {
        database: config.database.clone(),
        gateway_secret: config.gateway_secret.clone(),
        signing_seed: config.signing_seed,
        route: config.route.clone(),
        registry_generation: config.registry_generation,
        registry_hash: config.registry_hash,
        anchors: config.anchors.clone(),
        limits: config.limits,
        max_gateway_skew_ms: config.max_gateway_skew_ms,
    }
}

fn build_service(
    pool: &MySqlPool,
    config: UnifiedBootstrapAuthorityConfig,
    fence: Arc<LocalRequestFence>,
    membership: Option<&FenceMembership>,
    witness: Option<(&UnifiedDatabaseAuthority, [u8; 32])>,
) -> ServiceCtx {
    let db = config.database.clone();
    let mut service = UnifiedBootstrapSelfAuthority::new(pool.clone(), config).unwrap();
    if let Some(membership) = membership {
        service = service
            .with_governance_fence_verifier(Arc::new(
                GovernanceFenceVerifier::new(db.fingerprint(), membership.clone()).unwrap(),
            ))
            .unwrap();
    }
    if let Some((witness, root)) = witness {
        service = service.with_rollback_witness_pin(witness, root).unwrap();
    }
    ServiceCtx {
        service: Arc::new(service.with_local_request_fence(fence)),
        db,
    }
}

async fn setup_payment_tables(pool: &MySqlPool) {
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_target (target_id BIGINT UNSIGNED PRIMARY KEY,external_tenant VARBINARY(256) NOT NULL,generation BIGINT UNSIGNED NOT NULL,paid_cents BIGINT NULL) ENGINE=InnoDB")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_rehearsal_sdk_target VALUES(7,'tenant-a',7,NULL)")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE unified_rehearsal_sdk_business_audit(operation_id VARBINARY(64) PRIMARY KEY,result_digest BINARY(32) NOT NULL) ENGINE=InnoDB")
        .execute(pool)
        .await
        .unwrap();
}

async fn base_harness(pool: &MySqlPool) -> Harness {
    let h = harness_actions(
        pool,
        "ALLOW",
        "rule_set".into(),
        &["pay", "version-publish", "confirm-change"],
    )
    .await;
    setup_payment_tables(pool).await;
    h
}

fn governance_key(seed: [u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

struct GovBatch {
    batch: AuthorizationId,
    body: Vec<u8>,
    rule: AuthorizationId,
}

async fn build_pay_deny_batch(pool: &MySqlPool, h: &Harness) -> GovBatch {
    let (rid, hash, content): (Vec<u8>, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT rule_set_id,hash_bytes,content_bytes FROM unified_auth_rule_set_version WHERE version_bytes='v1'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let rule = Uuid::from_slice(&rid).unwrap().to_string();
    let mut updated: Value = serde_json::from_slice(&content).unwrap();
    let mut found = false;
    for entry in updated["rules"].as_array_mut().unwrap() {
        if entry["action"] == "pay" {
            entry["effect"] = json!("DENY");
            found = true;
        }
    }
    assert!(found, "pay rule must exist");
    let content = updated.to_string();
    let v2 = rule_set_version_digest(b"v2", content.as_bytes(), b"200");
    let batch = id();
    let now: i64 = sqlx::query_scalar("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)")
        .fetch_one(pool)
        .await
        .unwrap();
    let body = serde_json::to_vec(&json!({
        "schemaVersion":1,"batchId":batch,"targetTenantId":h.context.identity.tenant_id,
        "changes":[{"operationId":id(),"messageId":id(),
        "expectedRuleSet":{"ruleSetId":rule,"generation":1,"currentVersion":"v1","currentHash":hex::encode(&hash)},
        "expectedBindingSet":null,
        "action":{"kind":"REPLACE_RULE_SET_VERSION","ruleSetId":rule,"version":"v2","content":content,"timestamp":"200","hash":hex::encode(v2),
        "confirmation":{"confirmationId":id(),"affectedScope":"tenant","confirmedAt":now.to_string()}}}]
    }))
    .unwrap();
    GovBatch {
        batch,
        body,
        rule: AuthorizationId::from_bytes(rid.try_into().unwrap()),
    }
}

fn bind_governance(
    service: &UnifiedBootstrapSelfAuthority,
    base: &UnifiedGatewayContext,
    secret: &[u8],
    batch: &GovBatch,
    reconcile: bool,
) -> (axum::http::HeaderMap, TrustedUnifiedGovernanceRequest) {
    let path = if reconcile {
        UNIFIED_GOVERNANCE_RECONCILE_PATH
    } else {
        UNIFIED_GOVERNANCE_BATCH_PATH
    };
    let mut ctx = base.clone();
    ctx.method = "POST".into();
    ctx.path_and_query = path.into();
    ctx.issued_at_ms = now_ms() as i64;
    ctx.operation_id = Some(batch.batch);
    ctx.body_digest = unified_gateway_body_digest(&batch.body);
    let headers = encode_unified_gateway_headers(secret, &ctx).unwrap();
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "POST",
        path_and_query: path,
        body: &batch.body,
        operation_id: Some(batch.batch),
    };
    let trusted = if reconcile {
        service
            .bind_governance_reconcile(&headers, &observed)
            .unwrap()
    } else {
        service.bind_governance(&headers, &observed).unwrap()
    };
    (headers, trusted)
}

struct PayOutcome {
    outcome: &'static str,
    dispatched: bool,
    operation: String,
    reason: String,
}

async fn run_payment(
    service: &Arc<UnifiedBootstrapSelfAuthority>,
    h: &Harness,
    pool: &MySqlPool,
) -> PayOutcome {
    let db = authority();
    let ledger = UnifiedSdkBusinessOperationStore::open(pool, &db, Duration::from_secs(25))
        .await
        .unwrap();
    let write = h.admit_body(PAY).await;
    let req = &write.bundle().authorization.request;
    let owner = LocalSqlOwner {
        registration: h.admission.registration_digest(),
        resource: req.facts.resource_type.clone(),
    };
    let writer = Payment(owner.registration);
    let reader = LocalSqlPostcondition {
        app: req.app_id.clone(),
    };
    let context = UnifiedWriteContext {
        app_id: &req.app_id,
        subject: &req.subject,
        session_token_id: &req.session_token_id,
        method: "POST",
        path_and_query: "/items/7",
        action: "pay",
        operation_id: &req.operation_id,
        facts: &req.facts,
    };
    let mut attempt = UnifiedSdkWriteAttempt::new(UnifiedSdkWriteAttemptInput {
        authority: service,
        admission: &h.admission,
        write: &write,
        context,
        body: PAY,
        metadata: b"if-match:7",
        target_owner: &owner,
        business_writer: &writer,
        postcondition_reader: &reader,
        ledger: &ledger,
        timeout: Duration::from_secs(25),
    })
    .unwrap();
    attempt.prepare_recovery_ticket().await.unwrap();
    let result = attempt.execute().await;
    let (outcome, reason) = match result {
        Ok(_) => ("Applied", "applied".to_string()),
        Err(UnifiedSdkWriteAttemptError::Denied(decision)) => match *decision {
            UnifiedPolicyDecision::Deny { reason, .. } => {
                let label = format!("{reason:?}");
                if label == "MatchingDeny" {
                    ("MatchingDeny", label)
                } else {
                    ("Deny", label)
                }
            }
            other => panic!("unexpected denial {other:?}"),
        },
        Err(UnifiedSdkWriteAttemptError::Unknown) => ("Unknown", "unknown".to_string()),
        other => panic!("unexpected payment result {other:?}"),
    };
    PayOutcome {
        outcome,
        dispatched: attempt.commit_dispatched(),
        operation: req.operation_id.clone(),
        reason,
    }
}

async fn payment_state(pool: &MySqlPool) -> (u64, Option<i64>, i64, i64, i64) {
    sqlx::query_as(
        "SELECT t.generation,t.paid_cents,(SELECT COUNT(*) FROM unified_auth_sdk_business_operation),(SELECT COUNT(*) FROM unified_rehearsal_sdk_business_audit),(SELECT COUNT(*) FROM unified_auth_deny_audit) FROM unified_rehearsal_sdk_target t WHERE t.target_id=7",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn batch_metrics(
    pool: &MySqlPool,
    batch: AuthorizationId,
    rule: AuthorizationId,
) -> (i64, String, String, i64, i64) {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_governance_batch WHERE batch_id=?")
            .bind(batch.as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
    let barrier: Option<String> = sqlx::query_scalar(
        "SELECT CAST(barrier_state AS CHAR) FROM unified_auth_gf_barrier WHERE batch_id=?",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_optional(pool)
    .await
    .unwrap()
    .map(|value: String| value.to_lowercase());
    let version: String = sqlx::query_scalar(
        "SELECT CAST(current_version AS CHAR) FROM unified_auth_rule_set WHERE rule_set_id=?",
    )
    .bind(rule.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let operations: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_operation WHERE batch_id=?")
            .bind(batch.as_bytes().as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
    let audited: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_operation o JOIN unified_auth_governance_audit a ON a.operation_id=o.operation_id WHERE o.batch_id=?",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    (
        count,
        barrier.unwrap_or_default(),
        version,
        operations,
        audited,
    )
}

fn probe_label(decision: &UnifiedMutationProbeDecision) -> String {
    match decision {
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Deny { reason, .. }) => {
            format!("Rejected(Deny:{reason:?})")
        }
        UnifiedMutationProbeDecision::Rejected(UnifiedPolicyDecision::Pending {
            reason, ..
        }) => {
            format!("Rejected(Pending:{reason:?})")
        }
        UnifiedMutationProbeDecision::Candidate(_) => "Candidate".to_string(),
        other => format!("{other:?}"),
    }
}

const NODE_SIGNER_SEED: [u8; 32] = [51; 32];
const NODE_IDENTITY_SEED: [u8; 32] = [52; 32];
const WITNESS_ROOT_SEED: [u8; 32] = [74; 32];
const LEASE_VALID_FOR: Duration = Duration::from_secs(4);
const LEASE_TIMEOUT: Duration = Duration::from_secs(3);
const LEASE_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaseMode {
    Continuous,
    OneShot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaseMode {
    A,
    B,
    C,
}

fn require_isolated_remote_host() {
    crate::require_remote_host();
    assert_eq!(std::env::consts::OS, "linux");
    let amqp = std::env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
    let uri: lapin::uri::AMQPUri = amqp.parse().unwrap();
    assert!(
        uri.authority.host == "localhost"
            || uri.authority.host == std::net::Ipv4Addr::LOCALHOST.to_string()
            || uri.authority.host == std::net::Ipv6Addr::LOCALHOST.to_string(),
        "AMQP must use loopback: {}",
        uri.authority.host
    );
}

fn merge_json(mut base: Value, extra: Value) -> Value {
    if let (Some(base_map), Some(extra_map)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_map {
            base_map.insert(k.clone(), v.clone());
        }
    }
    base
}

fn lease_trace(kind: &str, start: Instant, extra: Value) {
    let event = merge_json(
        json!({"kind": kind, "t_ms": start.elapsed().as_millis()}),
        extra,
    );
    println!("LEASE_TRACE {}", event);
}

fn sample_lease(fence: &LocalRequestFence, start: Instant) -> Value {
    let scope = LocalFenceScope::Card {
        tenant: id(),
        card: id(),
    };
    match fence.observe(&[scope]) {
        Ok(observation) => {
            let deadline = observation.service_deadline();
            let value = json!({
                "ok": true,
                "t_ms": start.elapsed().as_millis(),
                "deadline_ms": deadline.map(|d| d.saturating_duration_since(start).as_millis()),
                "remaining_ms": deadline.map(|d| d.saturating_duration_since(Instant::now()).as_millis()),
                "isolated": fence.is_isolated().ok(),
            });
            drop(observation);
            value
        }
        Err(error) => json!({
            "ok": false,
            "t_ms": start.elapsed().as_millis(),
            "error": format!("{error:?}"),
            "isolated": fence.is_isolated().ok(),
        }),
    }
}

struct LeaseMetrics {
    start: Instant,
    events: Arc<Mutex<Vec<Value>>>,
}
struct MetricCounter {
    name: String,
    labels: String,
    start: Instant,
    events: Arc<Mutex<Vec<Value>>>,
}
impl metrics::CounterFn for MetricCounter {
    fn absolute(&self, value: u64) {
        self.increment(value);
    }
    fn increment(&self, value: u64) {
        let event = json!({"kind": "counter", "name": self.name, "labels": self.labels,
            "value": value, "t_ms": self.start.elapsed().as_millis()});
        println!("LEASE_TRACE {}", event);
        self.events.lock().unwrap().push(event);
    }
}
struct MetricGauge {
    name: String,
    labels: String,
    start: Instant,
    events: Arc<Mutex<Vec<Value>>>,
}
impl MetricGauge {
    fn record(&self, value: f64) {
        let event = json!({"kind": "gauge", "name": self.name, "labels": self.labels,
            "value": value, "t_ms": self.start.elapsed().as_millis()});
        println!("LEASE_TRACE {}", event);
        self.events.lock().unwrap().push(event);
    }
}
impl metrics::GaugeFn for MetricGauge {
    fn increment(&self, value: f64) {
        self.record(value);
    }
    fn decrement(&self, value: f64) {
        self.record(-value);
    }
    fn set(&self, value: f64) {
        self.record(value);
    }
}
fn label_string(key: &metrics::Key) -> String {
    key.labels()
        .map(|l| format!("{}={}", l.key(), l.value()))
        .collect::<Vec<_>>()
        .join(",")
}
fn tracked_metric(name: &str) -> bool {
    name.starts_with("astral_local_service_lease")
        || name == "astral_local_verified_recovery_release_total"
        || name == "astral_unified_node_lease_worker_live"
        || name == "astral_unified_governance_completed_redelivery_total"
        || name == "astral_unified_governance_published_delivery_total"
        || name == "astral_unified_governance_publication_failed_total"
}
impl metrics::Recorder for LeaseMetrics {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        if tracked_metric(key.name()) {
            metrics::Counter::from_arc(Arc::new(MetricCounter {
                name: key.name().to_string(),
                labels: label_string(key),
                start: self.start,
                events: Arc::clone(&self.events),
            }))
        } else {
            metrics::Counter::noop()
        }
    }
    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        if tracked_metric(key.name()) {
            metrics::Gauge::from_arc(Arc::new(MetricGauge {
                name: key.name().to_string(),
                labels: label_string(key),
                start: self.start,
                events: Arc::clone(&self.events),
            }))
        } else {
            metrics::Gauge::noop()
        }
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

struct TraceLog {
    path: PathBuf,
    seen: Mutex<usize>,
}
impl TraceLog {
    fn install(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "c3br1r5-trace-{}-{}-{}.log",
            std::process::id(),
            tag,
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&path);
        let writer_path = path.clone();
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
            .with_writer(move || {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&writer_path)
                    .expect("trace output")
            })
            .try_init();
        Self {
            path,
            seen: Mutex::new(0),
        }
    }
    fn all_lines(&self) -> Vec<String> {
        std::fs::read_to_string(&self.path)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
    fn new_lines(&self) -> Vec<String> {
        let lines = self.all_lines();
        let mut seen = self.seen.lock().unwrap();
        let new = lines.iter().skip(*seen).cloned().collect::<Vec<_>>();
        *seen = lines.len();
        new
    }
    fn stages_in(lines: &[String]) -> Vec<String> {
        let mut stages = Vec::new();
        for line in lines {
            if let Some(pos) = line.find("stage=\"") {
                let rest = &line[pos + 7..];
                if let Some(end) = rest.find('"') {
                    stages.push(rest[..end].to_string());
                } else {
                    stages.push(rest.to_string());
                }
            }
        }
        stages
    }
    fn last_stage_in(lines: &[String]) -> Option<String> {
        Self::stages_in(lines).last().cloned()
    }
    fn print_new(&self) -> Vec<String> {
        let lines = self.new_lines();
        for line in &lines {
            println!("TRACE_LOG {}", line);
        }
        lines
    }
}
impl Drop for TraceLog {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

struct WitnessFiles {
    paths: Vec<PathBuf>,
}
impl Drop for WitnessFiles {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct WitnessSetup {
    governance: GovernanceRollback,
    witness_db: UnifiedDatabaseAuthority,
    root_pub: [u8; 32],
    _files: WitnessFiles,
}

async fn setup_witness_rollback(
    source_pool: &MySqlPool,
    source_db: &UnifiedDatabaseAuthority,
    governance_pub: [u8; 32],
    max_bindings: usize,
) -> WitnessSetup {
    let (witness_pool, witness_db) = crate::rollback_witness::witness_pool().await;
    let root = SigningKey::from_bytes(&WITNESS_ROOT_SEED);
    let root_pub = root.verifying_key().to_bytes();
    let key = GovernanceKeyRecord::new(
        governance_pub,
        GovernanceKeyStatus::Active {
            first: NonZeroU64::MIN,
        },
    )
    .unwrap();
    let keys = GovernanceKeySet::prepare(source_db.fingerprint(), [key]).unwrap();
    let genesis = RollbackCheckpoint {
        generation: NonZeroU64::MIN,
        source_commitment: [76; 32],
        keyset_commitment: *keys.commitment(),
    };
    let signature = root
        .sign(&genesis_signature_message(&source_db.fingerprint(), &genesis).unwrap())
        .to_bytes();
    let writer = RollbackSourceWriter::new(source_db.clone(), root_pub, CAPTURE_DEADLINE).unwrap();
    let mut tx = source_pool.begin().await.unwrap();
    writer
        .stage_genesis(&mut tx, genesis, &signature)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let observer = IndependentRollbackWitness::new(
        witness_pool.clone(),
        witness_db.clone(),
        source_db,
        root_pub,
        CAPTURE_DEADLINE,
    )
    .unwrap();
    observer
        .provision_genesis(genesis, &keys, signature)
        .await
        .unwrap();
    assert_eq!(observer.observe_head().await.unwrap().checkpoint, genesis);
    witness_pool.close().await;

    let base = std::env::temp_dir().join(format!(
        "c3br1r5-witness-{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let schedule_path = base.with_extension("schedule");
    let signer_path = base.with_extension("signer");
    let schedule =
        RootKeySchedule::single_root(source_db.fingerprint(), witness_db.fingerprint(), root_pub)
            .unwrap()
            .encode();
    std::fs::write(&schedule_path, schedule).unwrap();
    std::fs::write(&signer_path, hex::encode(WITNESS_ROOT_SEED)).unwrap();
    std::fs::set_permissions(&schedule_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&signer_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let source_placeholders = (
        std::env::var("ASTRAL_UNIFIED_TEST_DATABASE").unwrap(),
        std::env::var("ASTRAL_UNIFIED_TEST_SERVER_UUID").unwrap(),
        std::env::var("ASTRAL_UNIFIED_TEST_DATABASE_URL").unwrap(),
    );
    let _ = source_placeholders;
    let witness_name = std::env::var("ASTRAL_WITNESS_TEST_DATABASE").unwrap();
    let witness_uuid = std::env::var("ASTRAL_WITNESS_TEST_SERVER_UUID").unwrap();
    let witness_url = std::env::var("ASTRAL_WITNESS_TEST_DATABASE_URL").unwrap();
    std::env::set_var("ASTRAL_UNIFIED_WITNESS_SERVER_ID", witness_uuid);
    std::env::set_var("ASTRAL_UNIFIED_WITNESS_DATABASE_NAME", witness_name);
    std::env::set_var("ASTRAL_UNIFIED_WITNESS_DATABASE_URL", witness_url);
    std::env::set_var(
        "ASTRAL_UNIFIED_ROLLBACK_GENESIS_ROOT",
        hex::encode(root_pub),
    );
    std::env::set_var(
        "ASTRAL_UNIFIED_ROLLBACK_SCHEDULE_FILE",
        schedule_path.to_str().unwrap(),
    );
    std::env::set_var(
        "ASTRAL_UNIFIED_ROLLBACK_SIGNER_FILE",
        signer_path.to_str().unwrap(),
    );
    let governance = GovernanceRollback::from_env(
        source_pool.clone(),
        source_db.clone(),
        governance_pub,
        max_bindings,
    )
    .await
    .unwrap();
    WitnessSetup {
        governance,
        witness_db,
        root_pub,
        _files: WitnessFiles {
            paths: vec![schedule_path, signer_path],
        },
    }
}

async fn fresh_isolated_cluster(pool: &MySqlPool) -> (FenceMembership, AuthorizationId) {
    let db = authority();
    let node_id = id();
    let signer = SigningKey::from_bytes(&NODE_SIGNER_SEED);
    let membership = FenceMembership::prepare(
        id(),
        db.fingerprint(),
        NonZeroU64::MIN,
        [FenceMember::new(node_id, signer.verifying_key().to_bytes()).unwrap()],
    )
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_cluster (cluster_id,database_fingerprint,membership_generation,membership_digest,member_count,barrier_count,revision) VALUES (?,?,1,?,1,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(db.fingerprint().as_slice())
        .bind(membership.digest().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_gf_member (cluster_id,node_id,verification_key,incarnation_id,node_generation,membership_generation,node_state,reconciled_digest) VALUES (?,?,?,NULL,0,1,'ISOLATED',NULL)")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .bind(node_id.as_bytes().as_slice())
        .bind(signer.verifying_key().to_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO unified_auth_sf_cluster_state (cluster_id,barrier_count,revision) VALUES (?,0,1)")
        .bind(membership.cluster_id().as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (membership, node_id)
}

async fn member_row(
    pool: &MySqlPool,
    membership: &FenceMembership,
    node_id: AuthorizationId,
) -> (String, u64, Option<String>) {
    let row = sqlx::query(
        "SELECT CAST(node_state AS CHAR) AS node_state,node_generation,incarnation_id FROM unified_auth_gf_member WHERE cluster_id=? AND node_id=?",
    )
    .bind(membership.cluster_id().as_bytes().as_slice())
    .bind(node_id.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let state: String = row.try_get("node_state").unwrap();
    let generation: u64 = row.try_get("node_generation").unwrap();
    let incarnation: Option<Vec<u8>> = row.try_get("incarnation_id").unwrap();
    (state, generation, incarnation.map(hex::encode))
}

type ParticipantSnapshot = (String, u64, Vec<u8>, Vec<u8>, i64, i64);
async fn participant_snapshot(
    pool: &MySqlPool,
    batch: AuthorizationId,
    node_id: AuthorizationId,
) -> Option<ParticipantSnapshot> {
    let row = sqlx::query(
        "SELECT CAST(p.participant_state AS CHAR) AS participant_state,p.node_generation,p.fenced_evidence,p.applied_evidence, \
         (SELECT COUNT(*) FROM unified_auth_gf_ack_history h WHERE h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.ack_phase='FENCED') AS fenced_acks, \
         (SELECT COUNT(*) FROM unified_auth_gf_ack_history h WHERE h.batch_id=p.batch_id AND h.node_id=p.node_id AND h.ack_phase='APPLIED') AS applied_acks \
         FROM unified_auth_gf_participant p WHERE p.batch_id=? AND p.node_id=?",
    )
    .bind(batch.as_bytes().as_slice())
    .bind(node_id.as_bytes().as_slice())
    .fetch_optional(pool)
    .await
    .unwrap();
    row.map(|row| {
        let generation: Option<u64> = row.try_get("node_generation").unwrap();
        let fenced: Option<Vec<u8>> = row.try_get("fenced_evidence").unwrap();
        let applied: Option<Vec<u8>> = row.try_get("applied_evidence").unwrap();
        (
            row.try_get("participant_state").unwrap(),
            generation.unwrap_or(0),
            fenced.unwrap_or_default(),
            applied.unwrap_or_default(),
            row.try_get("fenced_acks").unwrap(),
            row.try_get("applied_acks").unwrap(),
        )
    })
}

async fn wait_participant(
    pool: &MySqlPool,
    batch: AuthorizationId,
    node_id: AuthorizationId,
    want: &str,
    fence: &LocalRequestFence,
    start: Instant,
    timeout_d: Duration,
) -> Option<(String, u64, Vec<u8>, i64, i64)> {
    timeout(timeout_d, async {
        loop {
            if let Some((state, generation, fenced, _applied, fenced_acks, applied_acks)) =
                participant_snapshot(pool, batch, node_id).await
            {
                let matched = match want {
                    "FENCED" => state == "FENCED" && fenced_acks >= 1,
                    "APPLIED" => state == "APPLIED" && applied_acks >= 1,
                    _ => false,
                };
                if matched {
                    let sample = sample_lease(fence, start);
                    lease_trace(
                        "participant",
                        start,
                        json!({"want": want, "state": state, "generation": generation,
                            "fenced_acks": fenced_acks, "applied_acks": applied_acks,
                            "lease": sample}),
                    );
                    return Some((state, generation, fenced, applied_acks, fenced_acks));
                }
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .ok()
    .flatten()
}

async fn wait_operation_status(
    fence: &LocalRequestFence,
    batch: AuthorizationId,
    digest: [u8; 32],
    want: &str,
    timeout_d: Duration,
) -> Option<String> {
    timeout(timeout_d, async {
        loop {
            let status = fence
                .operation_status(batch, digest)
                .map(|status| format!("{status:?}"))
                .unwrap_or_else(|error| format!("Err({error:?})"));
            if status == want {
                return status;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .ok()
}

async fn wait_node_subscription(
    worker: &GovernanceFenceNodeWorker,
    expected: NodeSubscriptionObservation,
    timeout_d: Duration,
) -> bool {
    let mut observation = worker.observation();
    if *observation.borrow() == expected {
        return true;
    }
    timeout(timeout_d, async {
        loop {
            if observation.changed().await.is_err() {
                return false;
            }
            if *observation.borrow() == expected {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false)
}

fn spawn_watch_monitor<T>(
    mut receiver: watch::Receiver<T>,
    kind: &'static str,
    start: Instant,
) -> tokio::task::JoinHandle<()>
where
    T: Clone + std::fmt::Debug + PartialEq + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let mut last = { receiver.borrow().clone() };
        lease_trace(kind, start, json!({"state": format!("{last:?}")}));
        loop {
            if receiver.changed().await.is_err() {
                break;
            }
            let value = { receiver.borrow().clone() };
            if value != last {
                lease_trace(kind, start, json!({"state": format!("{value:?}")}));
                last = value;
            }
        }
    })
}

#[derive(Clone)]
struct RecoveryReport {
    member_before: (String, u64, Option<String>),
    member_after_ensure: (String, u64, Option<String>),
    member_ready: (String, u64, Option<String>),
    active_plans: usize,
    local_generation_before: u64,
    local_generation_after: u64,
    recovery_drain_matches: Vec<Value>,
    finished_completed: Vec<String>,
    witness_guard_checked: bool,
}

struct NodeRuntime {
    fence: Arc<LocalRequestFence>,
    _node: Arc<GovernanceFenceNode>,
    connection: lapin::Connection,
    _identity: NodeIdentity,
    worker: Option<GovernanceFenceNodeWorker>,
    ownership: Option<Arc<GovernanceFenceNodeOwnership>>,
    lease_worker: Option<GovernanceFenceLeaseWorker>,
    _session: SessionFenceVerifier,
}
impl NodeRuntime {
    async fn shutdown(mut self) {
        if let Some(lease_worker) = self.lease_worker.take() {
            let _ = lease_worker.shutdown().await;
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.shutdown().await;
        }
        self.ownership.take();
        let _ = self.connection.close(200, "r1r5 shutdown".into()).await;
    }
}

struct RecoveryNodeConfig<'a> {
    pool: &'a MySqlPool,
    ctx: &'a ServiceCtx,
    governance: &'a GovernanceRollback,
    membership: &'a FenceMembership,
    node_id: AuthorizationId,
    incarnation: AuthorizationId,
    generation: NonZeroU64,
    governance_pub: [u8; 32],
    fence: Arc<LocalRequestFence>,
    lease_mode: LeaseMode,
    start: Instant,
}

async fn start_owned_recovered_node(
    config: RecoveryNodeConfig<'_>,
) -> (NodeRuntime, RecoveryReport) {
    let RecoveryNodeConfig {
        pool,
        ctx,
        governance,
        membership,
        node_id,
        incarnation,
        generation,
        governance_pub,
        fence,
        lease_mode,
        start,
    } = config;

    let amqp = std::env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
    let member_before = member_row(pool, membership, node_id).await;
    let node = Arc::new(
        GovernanceFenceNode::new_owned(GovernanceFenceNodeConfig {
            pool: pool.clone(),
            database: ctx.db.clone(),
            membership: membership.clone(),
            node: node_id,
            incarnation,
            generation,
            signing_seed: NODE_SIGNER_SEED,
            governance_key: governance_pub,
            fence: Arc::clone(&fence),
        })
        .unwrap(),
    );
    node.ensure_pinned_recovery(Duration::from_secs(30))
        .await
        .unwrap();
    let member_after_ensure = member_row(pool, membership, node_id).await;
    lease_trace(
        "recovery",
        start,
        json!({"event": "after_ensure_pinned_recovery", "member": member_after_ensure}),
    );
    let connection = lapin::Connection::connect(
        &amqp,
        lapin::ConnectionProperties::default().enable_auto_recover(),
    )
    .await
    .unwrap();
    let identity = NodeIdentity::try_from_parts("alrt-r1r5", node_id.to_string()).unwrap();
    let identity_key = SigningKey::from_bytes(&NODE_IDENTITY_SEED)
        .verifying_key()
        .to_bytes();
    let session =
        SessionFenceVerifier::new(ctx.db.fingerprint(), membership.clone(), identity_key).unwrap();
    let worker =
        GovernanceFenceNodeWorker::start_with_full_session_fence(FullSessionWorkerConfig {
            node: Arc::clone(&node),
            session: session.clone(),
            authority: ctx.service.clone(),
            connection: &connection,
            identity: &identity,
            prefetch: 8,
            timeout: Duration::from_secs(25),
            limits: ContentMirrorLimits::new(4096, 4 * 1024 * 1024, Duration::from_secs(30))
                .unwrap(),
        })
        .await
        .unwrap();
    let _ = wait_node_subscription(
        &worker,
        NodeSubscriptionObservation::WaitingRecovery,
        Duration::from_secs(5),
    )
    .await;
    let ownership = Arc::new(
        GovernanceFenceNodeOwnership::acquire(&node, Duration::from_secs(10))
            .await
            .unwrap(),
    );
    lease_trace("recovery", start, json!({"event": "ownership_acquired"}));
    governance.observer().check().await.unwrap();
    let _ = wait_node_subscription(
        &worker,
        NodeSubscriptionObservation::WaitingRecovery,
        Duration::from_secs(5),
    )
    .await;

    let verifier = GovernanceFenceVerifier::new(ctx.db.fingerprint(), membership.clone()).unwrap();
    let governance_admission = ctx.service.governance_admission_verifier().unwrap();
    let operation_id = id();
    let mut tx = pool.begin().await.unwrap();
    let active = lock_active_fence_snapshot(
        &mut tx,
        &ctx.db,
        membership,
        &verifier,
        &governance_admission,
        Duration::from_secs(30),
    )
    .await
    .unwrap();
    let active_plans = active.plans().len();
    let boundary = ctx
        .service
        .begin_active_fenced_recovery(&active, node_id, incarnation, Duration::from_secs(30))
        .unwrap();
    let observed = node
        .observe_recovered_fences(&active, operation_id, Duration::from_secs(30))
        .unwrap();
    let drain_pairs: Vec<(AuthorizationId, [u8; 32])> = observed
        .signed()
        .map(|signed| {
            (
                signed.material.fence.batch_id,
                signed.material.fence.evidence_digest,
            )
        })
        .collect();
    let recovered_plans: Vec<(FencePlan, [u8; 32], bool)> = active
        .plans()
        .iter()
        .map(|item| {
            (
                item.plan().clone(),
                *item.request_digest(),
                item.phase() == astral_db::unified_governance_fence::ActiveFencePhase::Published,
            )
        })
        .collect();
    drop(active);
    tx.rollback().await.unwrap();
    let mut recovery_drain_matches = Vec::new();
    for (batch_id, local_digest) in drain_pairs {
        let persisted: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT fenced_evidence FROM unified_auth_gf_participant WHERE batch_id=? AND node_id=?",
        )
        .bind(batch_id.as_bytes().as_slice())
        .bind(node_id.as_bytes().as_slice())
        .fetch_optional(pool)
        .await
        .unwrap();
        let matches = persisted
            .as_ref()
            .is_some_and(|p| p.as_slice() == local_digest.as_slice());
        recovery_drain_matches.push(json!({
            "batch": batch_id.to_string(),
            "persisted_fenced": persisted.as_ref().map(hex::encode),
            "recovery_local_drain": hex::encode(local_digest),
            "matches": matches,
        }));
    }
    let checkpoint = fence.recovery_checkpoint().unwrap();
    let local_generation_next = checkpoint.next_local_generation().unwrap();
    let local_generation_before = local_generation_next - 1;
    lease_trace(
        "recovery",
        start,
        json!({"event": "prepared", "active_plans": active_plans,
            "local_generation": local_generation_before,
            "recovery_drain_matches": recovery_drain_matches}),
    );
    node.persist_recovered_fences(&observed, Duration::from_secs(30))
        .await
        .unwrap();
    if observed.preparing_acknowledgements().next().is_some() {
        node.persist_recovered_preparing_acks(&observed, Duration::from_secs(30))
            .await
            .unwrap();
    }
    let comparison = ctx
        .service
        .capture_fenced_recovery_proof(boundary)
        .await
        .unwrap();
    let completion = {
        let mut tx = pool.begin().await.unwrap();
        let mut locked = ctx
            .service
            .lock_unchanged_fenced_recovery(&mut tx, &comparison)
            .await
            .unwrap();
        let mut verified = locked
            .verify_candidate_node_recovery(&node, &observed, Duration::from_secs(30))
            .await
            .unwrap();
        let ownership_observation = ownership
            .observe(&node, Duration::from_secs(1))
            .await
            .unwrap();
        verified
            .install_owned_candidate_service_lease(&ownership_observation, LEASE_VALID_FOR)
            .unwrap();
        let completion = verified.prepare_recovery_completion(&observed).unwrap();
        drop(verified);
        drop(locked);
        tx.rollback().await.unwrap();
        completion
    };
    governance.observer().check().await.unwrap();
    let ready_receipt = node
        .persist_member_transition(&completion, Duration::from_secs(30))
        .await
        .unwrap();
    let epoch = node
        .release_recovered_fences(&observed, &completion)
        .unwrap();
    let mut finished_completed = Vec::new();
    for (plan, request_digest, published) in &recovered_plans {
        if !published {
            continue;
        }
        let mut check_tx = pool.begin().await.unwrap();
        let historically_applied =
            astral_db::unified_governance_fence::recover_published_fence_ledger_in_transaction(
                &mut check_tx,
                &ctx.db,
                plan,
                request_digest,
                &verifier,
                &governance_admission,
                Duration::from_secs(30),
            )
            .await
            .map(|ledger| ledger.all_historically_applied())
            .unwrap_or(false);
        check_tx.rollback().await.unwrap();
        if historically_applied {
            fence
                .finish_after_external_reconciliation(plan.batch_id(), *plan.batch_digest())
                .unwrap();
            finished_completed.push(plan.batch_id().to_string());
        }
    }
    lease_trace(
        "recovery",
        start,
        json!({"event": "released", "ready_generation": ready_receipt.generation(),
            "local_generation": local_generation_next, "witness_guard_check": true,
            "finished_completed": finished_completed}),
    );
    let member_ready = member_row(pool, membership, node_id).await;
    let consuming = wait_node_subscription(
        &worker,
        NodeSubscriptionObservation::Consuming,
        Duration::from_secs(5),
    )
    .await;
    assert!(
        consuming,
        "subscription did not become Consuming after recovery"
    );
    let renew_start = Instant::now();
    node.renew_owned_mixed_candidate_service_lease(
        &ownership,
        &session,
        &epoch,
        LEASE_VALID_FOR,
        LEASE_TIMEOUT,
    )
    .await
    .unwrap();
    lease_trace(
        "recovery",
        start,
        json!({"event": "initial_owned_lease_renewal", "elapsed_ms": renew_start.elapsed().as_millis(),
            "lease": sample_lease(&fence, start)}),
    );
    let lease_worker = match lease_mode {
        LeaseMode::Continuous => Some(
            GovernanceFenceLeaseWorker::start_owned(
                Arc::clone(&node),
                Arc::clone(&ownership),
                &session,
                &worker,
                LEASE_VALID_FOR,
                LEASE_TIMEOUT,
                LEASE_INTERVAL,
            )
            .await
            .unwrap(),
        ),
        LeaseMode::OneShot => None,
    };
    let report = RecoveryReport {
        member_before,
        member_after_ensure,
        member_ready,
        active_plans,
        local_generation_before,
        local_generation_after: local_generation_next,
        recovery_drain_matches,
        finished_completed,
        witness_guard_checked: true,
    };
    (
        NodeRuntime {
            fence,
            _node: node,
            connection,
            _identity: identity,
            worker: Some(worker),
            ownership: Some(ownership),
            lease_worker,
            _session: session,
        },
        report,
    )
}

// ============================ R1-R5 test scenarios ============================

struct BaseEnv {
    h: Harness,
    config: UnifiedBootstrapAuthorityConfig,
    membership: FenceMembership,
    node_id: AuthorizationId,
    governance_pub: [u8; 32],
    witness: WitnessSetup,
    fence: Arc<LocalRequestFence>,
    ctx: ServiceCtx,
}

async fn setup_base_env(pool: &MySqlPool) -> BaseEnv {
    let h = base_harness(pool).await;
    let (membership, node_id) = fresh_isolated_cluster(pool).await;
    let mut h = h;
    let config = h.fault_config.take().unwrap();
    let governance_pub = governance_key(config.signing_seed);
    let max_bindings = config.limits.max_bindings;
    let witness = setup_witness_rollback(pool, &authority(), governance_pub, max_bindings).await;
    let fence = Arc::new(LocalRequestFence::new_with_required_service_lease(128, 128).unwrap());
    let ctx = build_service(
        pool,
        clone_config(&config),
        fence.clone(),
        Some(&membership),
        Some((&witness.witness_db, witness.root_pub)),
    );
    BaseEnv {
        h,
        config,
        membership,
        node_id,
        governance_pub,
        witness,
        fence,
        ctx,
    }
}

fn new_context(env: &BaseEnv, pool: &MySqlPool, fence: Arc<LocalRequestFence>) -> ServiceCtx {
    build_service(
        pool,
        clone_config(&env.config),
        fence,
        Some(&env.membership),
        Some((&env.witness.witness_db, env.witness.root_pub)),
    )
}

async fn publish_and_wait_published(
    ctx: &ServiceCtx,
    publisher: &LapinGovernanceFencePublisher,
    trusted: &TrustedUnifiedGovernanceRequest,
    plan: &FencePlan,
    context: &SessionFenceContext,
    start: Instant,
    lease_label: &str,
) -> (Value, Value) {
    let request_digest = trusted.request().gateway().context().body_digest;
    let published = ctx
        .service
        .reconcile_fence_published(plan, trusted.request().batch(), &request_digest, context)
        .await
        .unwrap();
    let attempt = ctx
        .service
        .published_notice_delivery(
            FenceNoticeContext::new(plan, trusted.request().batch(), context),
            &published,
            0,
            FenceDeliveryLease::new(id(), id(), Duration::from_secs(30)),
        )
        .unwrap();
    let publish_start = Instant::now();
    let dispatch = ctx
        .service
        .dispatch_fence_notice(&attempt, publisher, Duration::from_secs(25))
        .await
        .unwrap();
    lease_trace(
        "published",
        start,
        json!({
            "event": "dispatched",
            "lease_label": lease_label,
            "dispatch": format!("{dispatch:?}"),
            "elapsed_ms": publish_start.elapsed().as_millis(),
            "message_id": published.message_id().to_string(),
            "wire_digest": hex::encode(published.wire_digest()),
        }),
    );
    (
        json!({
            "message_id": published.message_id().to_string(),
            "wire_digest": hex::encode(published.wire_digest()),
            "dispatch": format!("{dispatch:?}"),
        }),
        json!({
            "message_id": published.message_id().to_string(),
            "wire_digest": hex::encode(published.wire_digest()),
        }),
    )
}

async fn run_production_case(
    case_mode: CaseMode,
    lease_mode: LeaseMode,
    delay: Duration,
    suite: &str,
    label: &str,
    cross_host: bool,
) {
    require_isolated_remote_host();
    let start = Instant::now();
    let trace = TraceLog::install(label);
    let metrics_trace = LeaseMetrics {
        start,
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let _metrics_guard = metrics::set_default_local_recorder(&metrics_trace);

    let pool = isolated_pool().await;
    let env = setup_base_env(&pool).await;
    let first_incarnation = id();
    let (runtime, recovery) = start_owned_recovered_node(RecoveryNodeConfig {
        pool: &pool,
        ctx: &env.ctx,
        governance: &env.witness.governance,
        membership: &env.membership,
        node_id: env.node_id,
        incarnation: first_incarnation,
        generation: NonZeroU64::new(1).unwrap(),
        governance_pub: env.governance_pub,
        fence: env.fence.clone(),
        lease_mode,
        start,
    })
    .await;
    let sub_monitor = spawn_watch_monitor(
        runtime.worker.as_ref().unwrap().observation(),
        "subscription",
        start,
    );
    let lease_monitor = runtime
        .lease_worker
        .as_ref()
        .map(|w| spawn_watch_monitor(w.observation(), "lease_worker", start));
    lease_trace(
        "runtime",
        start,
        json!({"event": "ready", "suite": suite, "case": format!("{case_mode:?}"),
            "lease_mode": format!("{lease_mode:?}"), "lease": sample_lease(&runtime.fence, start)}),
    );

    let first_payment = if matches!(case_mode, CaseMode::B) {
        let pay = run_payment(&env.ctx.service, &env.h, &pool).await;
        assert_eq!(pay.outcome, "Applied");
        assert!(pay.dispatched);
        lease_trace(
            "payment",
            start,
            json!({"event": "first_payment", "outcome": pay.outcome, "dispatched": pay.dispatched}),
        );
        Some(pay)
    } else {
        None
    };

    let batch = build_pay_deny_batch(&pool, &env.h).await;
    let (_headers, trusted) = bind_governance(
        &env.ctx.service,
        &env.h.context,
        &env.h.secret,
        &batch,
        false,
    );
    let plan = FencePlan::prepare(trusted.request().batch(), env.membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-r1r5".into(), batch.batch.to_string()).unwrap();
    let publisher =
        LapinGovernanceFencePublisher::new(runtime.connection.create_channel().await.unwrap())
            .await
            .unwrap();
    let prepare_start = Instant::now();
    let started = env
        .ctx
        .service
        .start_distributed_governance(
            &trusted,
            &plan,
            &context,
            FenceDeliveryLease::new(id(), id(), Duration::from_secs(30)),
            Duration::from_secs(25),
            &publisher,
        )
        .await
        .unwrap();
    lease_trace(
        "prepare",
        start,
        json!({"event": "dispatched", "delivery": format!("{:?}", started.receipt().delivery()),
            "delivery_generation": started.receipt().delivery_generation(),
            "elapsed_ms": prepare_start.elapsed().as_millis(),
            "batch": batch.batch.to_string(), "lease": sample_lease(&runtime.fence, start)}),
    );
    let fenced = wait_participant(
        &pool,
        plan.batch_id(),
        env.node_id,
        "FENCED",
        &runtime.fence,
        start,
        Duration::from_secs(30),
    )
    .await
    .expect("FENCED acknowledgement not observed");
    let persisted_fenced = fenced.2.clone();
    let local_digest_match = match runtime.fence.drain_active_plan(&plan) {
        Ok(evidence) => evidence.digest().as_slice() == persisted_fenced.as_slice(),
        Err(error) => {
            lease_trace(
                "fenced",
                start,
                json!({"event": "local_drain_error", "error": format!("{error:?}")}),
            );
            false
        }
    };
    lease_trace(
        "fenced",
        start,
        json!({"event": "acked", "participant_state": fenced.0, "participant_generation": fenced.1,
            "fenced_acks": fenced.4, "persisted_fenced": hex::encode(&persisted_fenced),
            "local_digest_match": local_digest_match, "lease": sample_lease(&runtime.fence, start)}),
    );

    let reservation = Arc::new(
        env.witness
            .governance
            .reserve(trusted.request().batch())
            .await
            .unwrap(),
    );
    let pending_head = env
        .witness
        .governance
        .witness()
        .observe_head()
        .await
        .unwrap();
    lease_trace(
        "witness",
        start,
        json!({"event": "reserved", "head_generation": pending_head.checkpoint.generation.get(),
            "pending": pending_head.pending_operation.is_some()}),
    );
    let permit = runtime.fence.evaluation_permit_for_plan(&plan).unwrap();
    let intent = env
        .ctx
        .service
        .prepare_fenced_commit(&trusted, &plan)
        .unwrap();
    let commit_future = async {
        env.ctx
            .service
            .commit_reconciled_witnessed_prepared_fenced_governance(
                &intent,
                &trusted,
                &plan,
                &permit,
                WitnessedFencedCommitOptions {
                    source: env.witness.governance.source(),
                    witness: env.witness.governance.witness(),
                    reservation: &reservation,
                    timeout: CAPTURE_DEADLINE,
                },
                &env.witness.governance,
            )
            .await
            .unwrap()
    };
    let mut concurrent_payment: Option<PayOutcome> = None;
    let receipt = if matches!(case_mode, CaseMode::C) {
        sqlx::raw_sql("CREATE TRIGGER pause_gov_r1r5 BEFORE INSERT ON unified_auth_governance_batch FOR EACH ROW DO SLEEP(0.30)")
            .execute(&pool)
            .await
            .unwrap();
        let payment = async {
            pause_in_trigger(&pool).await;
            run_payment(&env.ctx.service, &env.h, &pool).await
        };
        let (pay, receipt) = tokio::join!(payment, commit_future);
        lease_trace(
            "concurrent",
            start,
            json!({"event": "overlap", "payment": pay.outcome, "dispatched": pay.dispatched,
                "operation": pay.operation}),
        );
        assert_eq!(pay.outcome, "Unknown");
        assert!(!pay.dispatched);
        concurrent_payment = Some(pay);
        receipt
    } else {
        commit_future.await
    };
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let isolated_after_commit = runtime.fence.is_isolated().unwrap();
    assert!(
        !isolated_after_commit,
        "inline witnessed completion must keep fence serving"
    );
    let operation_observation = env
        .witness
        .governance
        .witness()
        .observe_operation(reservation.signed())
        .await
        .unwrap();
    assert_eq!(operation_observation, WitnessOperationObservation::Current);
    let witness_head = env
        .witness
        .governance
        .witness()
        .observe_head()
        .await
        .unwrap();
    let mut source_tx = pool.begin().await.unwrap();
    let source_observation = env
        .witness
        .governance
        .source()
        .observe_in_transaction(&mut source_tx)
        .await
        .unwrap();
    source_tx.rollback().await.unwrap();
    compare_rollback_observations(&source_observation, &witness_head).unwrap();
    let local_digest_match_after = runtime
        .fence
        .drain_active_plan(&plan)
        .map(|evidence| evidence.digest().as_slice() == persisted_fenced.as_slice())
        .unwrap_or(false);
    lease_trace(
        "commit",
        start,
        json!({"event": "inline_reconciled_witnessed", "fence_isolated": isolated_after_commit,
            "witness_generation": witness_head.checkpoint.generation.get(),
            "witness_current": true, "source_matches": true,
            "local_digest_match": local_digest_match_after,
            "lease": sample_lease(&runtime.fence, start)}),
    );

    let before_delay = sample_lease(&runtime.fence, start);
    if !delay.is_zero() {
        sleep(delay).await;
    }
    let after_delay = sample_lease(&runtime.fence, start);
    let worker_state_mid = {
        let receiver = runtime.worker.as_ref().unwrap().observation();
        format!("{:?}", *receiver.borrow())
    };
    lease_trace(
        "delay",
        start,
        json!({"event": "waited", "delay_ms": delay.as_millis(), "before": before_delay,
            "after": after_delay, "worker_state": worker_state_mid,
            "fence_isolated": runtime.fence.is_isolated().ok()}),
    );

    let (_publish_summary, _) = publish_and_wait_published(
        &env.ctx, &publisher, &trusted, &plan, &context, start, label,
    )
    .await;
    let applied_wait = if matches!(lease_mode, LeaseMode::Continuous) {
        Duration::from_secs(20)
    } else {
        Duration::from_secs(3)
    };
    let applied = wait_participant(
        &pool,
        plan.batch_id(),
        env.node_id,
        "APPLIED",
        &runtime.fence,
        start,
        applied_wait,
    )
    .await;
    let observed_op_status = runtime
        .fence
        .operation_status(plan.batch_id(), *plan.batch_digest())
        .map(|status| format!("{status:?}"))
        .unwrap_or_else(|error| format!("Err({error:?})"));
    let op_status = if applied.is_some() {
        wait_operation_status(
            &runtime.fence,
            plan.batch_id(),
            *plan.batch_digest(),
            "Completed",
            Duration::from_secs(5),
        )
        .await
        .unwrap_or(observed_op_status)
    } else {
        observed_op_status
    };
    let worker_state_after = {
        let receiver = runtime.worker.as_ref().unwrap().observation();
        format!("{:?}", *receiver.borrow())
    };
    lease_trace(
        "applied",
        start,
        json!({"event": "observed", "applied": applied.is_some(),
            "applied_acks": applied.as_ref().map(|a| a.3),
            "operation_status": op_status,
            "worker_state": worker_state_after,
            "fence_isolated": runtime.fence.is_isolated().ok(),
            "lease": sample_lease(&runtime.fence, start)}),
    );
    if matches!(lease_mode, LeaseMode::Continuous) {
        assert!(
            applied.is_some(),
            "continuous lease flow did not reach APPLIED"
        );
        assert_eq!(op_status, "Completed");
    } else {
        assert!(
            applied.is_none(),
            "one-shot lease unexpectedly applied after expiry"
        );
    }

    let mut post_release_dispatched: Option<bool> = None;
    let post_payment = if applied.is_some() {
        match case_mode {
            CaseMode::B => {
                let write = env.h.admit_body(PAY).await;
                let probe = env
                    .ctx
                    .service
                    .probe_sdk_write(&env.h.admission, &write)
                    .await
                    .unwrap();
                let label = probe_label(probe.decision());
                assert!(label.starts_with("Rejected(Deny"), "probe {label}");
                lease_trace(
                    "payment",
                    start,
                    json!({"event": "post_release_probe", "decision": label}),
                );
                label
            }
            _ => {
                let pay = run_payment(&env.ctx.service, &env.h, &pool).await;
                assert_eq!(pay.outcome, "MatchingDeny");
                assert!(!pay.dispatched);
                post_release_dispatched = Some(pay.dispatched);
                lease_trace(
                    "payment",
                    start,
                    json!({"event": "post_release", "outcome": pay.outcome,
                        "dispatched": pay.dispatched, "operation": pay.operation}),
                );
                pay.outcome.to_string()
            }
        }
    } else {
        "NOT_REACHED".to_string()
    };
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    let trace_lines = trace.print_new();
    let stages = TraceLog::stages_in(&trace_lines);
    let rejection_stage = if applied.is_some() {
        None
    } else {
        TraceLog::last_stage_in(&trace_lines)
            .or_else(|| Some(format!("worker_state={worker_state_after}")))
    };
    let lease_events = metrics_trace.events.lock().unwrap().clone();
    let result = json!({
        "suite": suite,
        "label": label,
        "case": format!("{case_mode:?}"),
        "lease_mode": format!("{lease_mode:?}"),
        "cross_host": cross_host,
        "run": std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap_or_default(),
        "recovery": {
            "member_before": recovery.member_before,
            "member_after_ensure": recovery.member_after_ensure,
            "member_ready": recovery.member_ready,
            "active_plans": recovery.active_plans,
            "local_generation_before": recovery.local_generation_before,
            "local_generation_after": recovery.local_generation_after,
            "recovery_drain_matches": recovery.recovery_drain_matches,
            "finished_completed": recovery.finished_completed,
            "witness_guard_checked": recovery.witness_guard_checked,
        },
        "fenced": true,
        "fenced_local_digest_match": local_digest_match,
        "fenced_local_digest_match_after_commit": local_digest_match_after,
        "fence_isolated_after_commit": isolated_after_commit,
        "witness_generation": witness_head.checkpoint.generation.get(),
        "witness_current": true,
        "witness_source_matches": true,
        "applied": applied.is_some(),
        "applied_acks": applied.as_ref().map(|a| a.3),
        "operation_status": op_status,
        "worker_state_after_publish": worker_state_after,
        "first_payment": first_payment.as_ref().map(|p| p.outcome),
        "first_payment_dispatched": first_payment.as_ref().map(|p| p.dispatched),
        "first_payment_operation": first_payment.as_ref().map(|p| p.operation.clone()),
        "concurrent_payment": concurrent_payment.as_ref().map(|p| p.outcome),
        "concurrent_dispatched": concurrent_payment.as_ref().map(|p| p.dispatched),
        "concurrent_operation": concurrent_payment.as_ref().map(|p| p.operation.clone()),
        "post_release_payment": post_payment,
        "post_release_dispatched": post_release_dispatched,
        "payments": state.2,
        "paid_cents": state.1,
        "ledger": state.2,
        "business_audits": state.3,
        "deny_audits": state.4,
        "batch_committed": metrics.0,
        "barrier": metrics.1,
        "rule_version": metrics.2,
        "operations": metrics.3,
        "audited_operations": metrics.4,
        "rejection_stage": rejection_stage,
        "trace_stages": stages,
        "lease_events": lease_events,
    });
    println!("CASE3B_R1R5 {}", result);

    if let Some(monitor) = lease_monitor {
        monitor.abort();
    }
    sub_monitor.abort();
    runtime.shutdown().await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r1_a_revoke_first() {
    run_production_case(
        CaseMode::A,
        LeaseMode::Continuous,
        Duration::ZERO,
        "R1",
        "r1_a_revoke_first",
        false,
    )
    .await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r1_b_pay_first() {
    run_production_case(
        CaseMode::B,
        LeaseMode::Continuous,
        Duration::ZERO,
        "R1",
        "r1_b_pay_first",
        false,
    )
    .await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r1_c_concurrent_fence_order() {
    run_production_case(
        CaseMode::C,
        LeaseMode::Continuous,
        Duration::ZERO,
        "R1",
        "r1_c_concurrent_fence_order",
        false,
    )
    .await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r3_continuous_a() {
    run_production_case(
        CaseMode::A,
        LeaseMode::Continuous,
        Duration::from_millis(4600),
        "R3",
        "r3_continuous_a",
        true,
    )
    .await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r3_continuous_b() {
    run_production_case(
        CaseMode::B,
        LeaseMode::Continuous,
        Duration::from_millis(4600),
        "R3",
        "r3_continuous_b",
        true,
    )
    .await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r3_continuous_c() {
    run_production_case(
        CaseMode::C,
        LeaseMode::Continuous,
        Duration::from_millis(4600),
        "R3",
        "r3_continuous_c",
        true,
    )
    .await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r4_oneshot_a() {
    run_production_case(
        CaseMode::A,
        LeaseMode::OneShot,
        Duration::from_millis(4600),
        "R4",
        "r4_oneshot_a",
        true,
    )
    .await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r4_oneshot_b() {
    run_production_case(
        CaseMode::B,
        LeaseMode::OneShot,
        Duration::from_millis(4600),
        "R4",
        "r4_oneshot_b",
        true,
    )
    .await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r4_oneshot_c() {
    run_production_case(
        CaseMode::C,
        LeaseMode::OneShot,
        Duration::from_millis(4600),
        "R4",
        "r4_oneshot_c",
        true,
    )
    .await;
}

// ============================ R2 / R5 corrected scenarios ============================

fn recovery_report_json(report: &RecoveryReport) -> Value {
    json!({
        "member_before": report.member_before,
        "member_after_ensure": report.member_after_ensure,
        "member_ready": report.member_ready,
        "active_plans": report.active_plans,
        "local_generation_before": report.local_generation_before,
        "local_generation_after": report.local_generation_after,
        "recovery_drain_matches": report.recovery_drain_matches,
        "finished_completed": report.finished_completed,
        "witness_guard_checked": report.witness_guard_checked,
    })
}

fn participant_json(snapshot: &Option<ParticipantSnapshot>) -> Value {
    match snapshot {
        Some((state, generation, fenced, applied, fenced_acks, applied_acks)) => json!({
            "state": state,
            "node_generation": generation,
            "fenced_evidence": hex::encode(fenced),
            "applied_evidence": hex::encode(applied),
            "fenced_acks": fenced_acks,
            "applied_acks": applied_acks,
        }),
        None => Value::Null,
    }
}

async fn next_recovery_generation(
    pool: &MySqlPool,
    membership: &FenceMembership,
    node_id: AuthorizationId,
) -> NonZeroU64 {
    let (state, generation, _incarnation) = member_row(pool, membership, node_id).await;
    let next = match state.as_str() {
        "READY" => generation.checked_add(2).expect("generation overflow"),
        "ISOLATED" if generation == 0 => 1,
        "ISOLATED" => generation.checked_add(1).expect("generation overflow"),
        other => panic!("unexpected member state {other} at generation {generation}"),
    };
    NonZeroU64::new(next).expect("nonzero pinned generation")
}

async fn recovery_claim_rows(pool: &MySqlPool, batch: AuthorizationId) -> Vec<Value> {
    let rows = sqlx::query(
        "SELECT batch_id,CAST(claim_phase AS CHAR) AS claim_phase,evidence_digest,next_live_digest,signature FROM unified_auth_gf_recovery_claim WHERE batch_id=? ORDER BY operation_id",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|row| {
            let phase: String = row.try_get("claim_phase").unwrap();
            let evidence: Vec<u8> = row.try_get("evidence_digest").unwrap();
            let next_live: Option<Vec<u8>> = row.try_get("next_live_digest").unwrap();
            let signature: Vec<u8> = row.try_get("signature").unwrap();
            json!({
                "claim_phase": phase,
                "evidence_digest": hex::encode(evidence),
                "next_live_digest": next_live.map(hex::encode),
                "signature_len": signature.len(),
            })
        })
        .collect()
}

async fn recovery_set_count(pool: &MySqlPool, node_id: AuthorizationId) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_gf_recovery_set WHERE node_id=?")
        .bind(node_id.as_bytes().as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

fn metric_event_total(events: &Arc<Mutex<Vec<Value>>>, name: &str) -> u64 {
    events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "counter" && event["name"] == name)
        .map(|event| event["value"].as_u64().unwrap_or(0))
        .sum()
}

fn metric_event_count(events: &Arc<Mutex<Vec<Value>>>, name: &str) -> usize {
    events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "counter" && event["name"] == name)
        .count()
}

async fn wait_metric_count(
    events: &Arc<Mutex<Vec<Value>>>,
    name: &str,
    min_count: usize,
    timeout_d: Duration,
) -> bool {
    timeout(timeout_d, async {
        loop {
            if metric_event_count(events, name) >= min_count {
                return true;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false)
}

async fn outbox_published_wire(pool: &MySqlPool, batch: AuthorizationId) -> Vec<u8> {
    sqlx::query_scalar(
        "SELECT wire_bytes FROM unified_auth_gf_outbox WHERE batch_id=? AND transition_generation=3",
    )
    .bind(batch.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn source_witness_match(env: &BaseEnv, pool: &MySqlPool) -> (bool, u64, String) {
    let head = env
        .witness
        .governance
        .witness()
        .observe_head()
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let source = env
        .witness
        .governance
        .source()
        .observe_in_transaction(&mut tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let matches = compare_rollback_observations(&source, &head).is_ok();
    (
        matches,
        head.checkpoint.generation.get(),
        format!("{:?}", head.pending_operation),
    )
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r2_external_witness_formal_recovery() {
    require_isolated_remote_host();
    let start = Instant::now();
    let label = "r2_external_witness_formal_recovery";
    let trace = TraceLog::install(label);
    let metrics_trace = LeaseMetrics {
        start,
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let _metrics_guard = metrics::set_default_local_recorder(&metrics_trace);
    let pool = isolated_pool().await;
    let env = setup_base_env(&pool).await;

    let first_incarnation = id();
    let (runtime, _initial_recovery) = start_owned_recovered_node(RecoveryNodeConfig {
        pool: &pool,
        ctx: &env.ctx,
        governance: &env.witness.governance,
        membership: &env.membership,
        node_id: env.node_id,
        incarnation: first_incarnation,
        generation: NonZeroU64::new(1).unwrap(),
        governance_pub: env.governance_pub,
        fence: env.fence.clone(),
        lease_mode: LeaseMode::Continuous,
        start,
    })
    .await;
    let sub_monitor = spawn_watch_monitor(
        runtime.worker.as_ref().unwrap().observation(),
        "subscription",
        start,
    );
    let lease_monitor = runtime
        .lease_worker
        .as_ref()
        .map(|w| spawn_watch_monitor(w.observation(), "lease_worker", start));

    let batch = build_pay_deny_batch(&pool, &env.h).await;
    let (_headers, trusted) = bind_governance(
        &env.ctx.service,
        &env.h.context,
        &env.h.secret,
        &batch,
        false,
    );
    let plan = FencePlan::prepare(trusted.request().batch(), env.membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-r2".into(), batch.batch.to_string()).unwrap();
    let publisher =
        LapinGovernanceFencePublisher::new(runtime.connection.create_channel().await.unwrap())
            .await
            .unwrap();
    env.ctx
        .service
        .start_distributed_governance(
            &trusted,
            &plan,
            &context,
            FenceDeliveryLease::new(id(), id(), Duration::from_secs(30)),
            Duration::from_secs(25),
            &publisher,
        )
        .await
        .unwrap();
    let fenced = wait_participant(
        &pool,
        plan.batch_id(),
        env.node_id,
        "FENCED",
        &runtime.fence,
        start,
        Duration::from_secs(30),
    )
    .await
    .expect("FENCED acknowledgement not observed");
    let persisted_fenced = fenced.2.clone();
    let pre_commit_local_match = runtime
        .fence
        .drain_active_plan(&plan)
        .map(|evidence| evidence.digest().as_slice() == persisted_fenced.as_slice())
        .unwrap_or(false);
    lease_trace(
        "fenced",
        start,
        json!({"event": "acked", "participant_state": fenced.0, "participant_generation": fenced.1,
            "fenced_acks": fenced.4, "persisted_fenced": hex::encode(&persisted_fenced),
            "local_digest_match": pre_commit_local_match,
            "lease": sample_lease(&runtime.fence, start)}),
    );

    let reservation = Arc::new(
        env.witness
            .governance
            .reserve(trusted.request().batch())
            .await
            .unwrap(),
    );
    let witness_before = env
        .witness
        .governance
        .witness()
        .observe_head()
        .await
        .unwrap();
    let witness_pending_operation = match env
        .witness
        .governance
        .witness()
        .observe_operation(reservation.signed())
        .await
    {
        Ok(observation) => format!("{observation:?}"),
        Err(error) => format!("Err({error:?})"),
    };
    let permit = runtime.fence.evaluation_permit_for_plan(&plan).unwrap();
    let intent = env
        .ctx
        .service
        .prepare_fenced_commit(&trusted, &plan)
        .unwrap();
    let receipt = env
        .ctx
        .service
        .commit_witnessed_prepared_fenced_governance(
            &intent,
            &trusted,
            &plan,
            &permit,
            WitnessedFencedCommitOptions {
                source: env.witness.governance.source(),
                witness: env.witness.governance.witness(),
                reservation: &reservation,
                timeout: CAPTURE_DEADLINE,
            },
        )
        .await
        .unwrap();
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let isolated_after_external_commit = runtime.fence.is_isolated().unwrap();
    let old_checkpoint = runtime.fence.recovery_checkpoint().unwrap();
    let old_local_generation = old_checkpoint.next_local_generation().unwrap() - 1;
    let old_drain_after_commit = match runtime.fence.drain_active_plan(&plan) {
        Ok(evidence) => format!("Ok({})", hex::encode(evidence.digest())),
        Err(error) => format!("Err({error:?})"),
    };
    let participant_after_commit = participant_snapshot(&pool, batch.batch, env.node_id).await;
    let (source_matches_pending, pending_witness_gen, pending_op) =
        source_witness_match(&env, &pool).await;
    lease_trace(
        "external_commit",
        start,
        json!({"event": "external_witness_commit_returned", "batch": batch.batch.to_string(),
            "fence_isolated": isolated_after_external_commit,
            "local_generation": old_local_generation,
            "local_drain_after_commit": old_drain_after_commit,
            "participant": participant_json(&participant_after_commit),
            "witness_generation": witness_before.checkpoint.generation.get(),
            "witness_pending_operation": witness_pending_operation,
            "source_matches_pending": source_matches_pending,
            "source_pending_generation": pending_witness_gen,
            "source_pending_operation": pending_op,
            "persisted_fenced": hex::encode(&persisted_fenced),
            "local_digest_match_before_commit": pre_commit_local_match,
            "lease": sample_lease(&runtime.fence, start)}),
    );

    env.witness.governance.complete(&reservation).await.unwrap();
    let (source_matches_completed, completed_witness_gen, completed_pending) =
        source_witness_match(&env, &pool).await;
    let witness_operation = format!(
        "{:?}",
        env.witness
            .governance
            .witness()
            .observe_operation(reservation.signed())
            .await
            .unwrap()
    );
    let require_confirmed = env
        .witness
        .governance
        .require_confirmed(batch.batch, plan.batch_digest())
        .await
        .is_ok();
    lease_trace(
        "witness",
        start,
        json!({"event": "completed_externally",
            "before_generation": witness_before.checkpoint.generation.get(),
            "after_generation": completed_witness_gen,
            "operation": witness_operation,
            "source_matches": source_matches_completed,
            "source_pending_operation": completed_pending,
            "require_confirmed": require_confirmed,
            "fence_isolated": runtime.fence.is_isolated().ok(),
            "lease": sample_lease(&runtime.fence, start)}),
    );
    assert!(isolated_after_external_commit);
    assert!(source_matches_completed);
    assert!(require_confirmed);
    assert_eq!(completed_witness_gen, 2);

    sub_monitor.abort();
    if let Some(monitor) = lease_monitor {
        monitor.abort();
    }
    runtime.shutdown().await;

    let new_fence = Arc::new(LocalRequestFence::new_with_required_service_lease(128, 128).unwrap());
    let new_ctx = new_context(&env, &pool, new_fence.clone());
    let pinned_generation = next_recovery_generation(&pool, &env.membership, env.node_id).await;
    let second_incarnation = id();
    let (runtime2, recovery) = start_owned_recovered_node(RecoveryNodeConfig {
        pool: &pool,
        ctx: &new_ctx,
        governance: &env.witness.governance,
        membership: &env.membership,
        node_id: env.node_id,
        incarnation: second_incarnation,
        generation: pinned_generation,
        governance_pub: env.governance_pub,
        fence: new_fence.clone(),
        lease_mode: LeaseMode::Continuous,
        start,
    })
    .await;
    let sub_monitor2 = spawn_watch_monitor(
        runtime2.worker.as_ref().unwrap().observation(),
        "subscription",
        start,
    );
    let lease_monitor2 = runtime2
        .lease_worker
        .as_ref()
        .map(|w| spawn_watch_monitor(w.observation(), "lease_worker", start));
    let recovery_claims = recovery_claim_rows(&pool, batch.batch).await;
    let recovery_sets = recovery_set_count(&pool, env.node_id).await;
    let participant_after_recovery = participant_snapshot(&pool, batch.batch, env.node_id).await;
    let fence_after_recovery_isolated = runtime2.fence.is_isolated().unwrap();
    let old_persisted_vs_recovery_drain_match = recovery
        .recovery_drain_matches
        .iter()
        .all(|entry| entry["matches"] == Value::Bool(true));
    lease_trace(
        "recovery",
        start,
        json!({"event": "formal_recovery_completed",
            "recovery": recovery_report_json(&recovery),
            "second_incarnation": second_incarnation.to_string(),
            "pinned_generation": pinned_generation.get(),
            "fence_isolated": fence_after_recovery_isolated,
            "recovery_set_count": recovery_sets,
            "recovery_claims": recovery_claims,
            "participant": participant_json(&participant_after_recovery),
            "old_persisted_vs_recovery_drain_match": old_persisted_vs_recovery_drain_match,
            "lease": sample_lease(&runtime2.fence, start)}),
    );
    assert!(!fence_after_recovery_isolated);
    assert_eq!(recovery.member_ready.0, "READY");
    assert!(recovery.finished_completed.is_empty());
    assert!(!old_persisted_vs_recovery_drain_match);
    assert!(!recovery_claims.is_empty());

    let publisher2 =
        LapinGovernanceFencePublisher::new(runtime2.connection.create_channel().await.unwrap())
            .await
            .unwrap();
    let (publish_summary, _) = publish_and_wait_published(
        &new_ctx,
        &publisher2,
        &trusted,
        &plan,
        &context,
        start,
        label,
    )
    .await;
    let applied = wait_participant(
        &pool,
        plan.batch_id(),
        env.node_id,
        "APPLIED",
        &runtime2.fence,
        start,
        Duration::from_secs(8),
    )
    .await;
    let observed_operation_status = runtime2
        .fence
        .operation_status(plan.batch_id(), *plan.batch_digest())
        .map(|status| format!("{status:?}"))
        .unwrap_or_else(|error| format!("Err({error:?})"));
    let operation_status = if applied.is_some() {
        wait_operation_status(
            &runtime2.fence,
            plan.batch_id(),
            *plan.batch_digest(),
            "Completed",
            Duration::from_secs(3),
        )
        .await
        .unwrap_or(observed_operation_status)
    } else {
        observed_operation_status
    };
    let worker_state_after_publish = {
        let receiver = runtime2.worker.as_ref().unwrap().observation();
        format!("{:?}", *receiver.borrow())
    };
    let fence_isolated_after_publish = runtime2.fence.is_isolated().ok();
    let participant_final = participant_snapshot(&pool, batch.batch, env.node_id).await;
    let state = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    let trace_lines = trace.print_new();
    let stages = TraceLog::stages_in(&trace_lines);
    let rejection_stage = if applied.is_some() {
        None
    } else {
        TraceLog::last_stage_in(&trace_lines)
            .or_else(|| Some(format!("worker_state={worker_state_after_publish}")))
    };
    let lease_events = metrics_trace.events.lock().unwrap().clone();
    let result = json!({
        "suite": "R2",
        "label": label,
        "case": "ExternalWitnessFormalRecovery",
        "lease_mode": "Continuous",
        "cross_host": false,
        "run": std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap_or_default(),
        "external_witness_commit": {
            "fence_isolated_after_commit": isolated_after_external_commit,
            "local_generation_isolated": old_local_generation,
            "local_drain_after_commit": old_drain_after_commit,
            "participant_after_commit": participant_after_commit.as_ref().map(|(s,g,e,_a,fa,aa)| json!({
                "state": s, "node_generation": g, "fenced_evidence": hex::encode(e),
                "fenced_acks": fa, "applied_acks": aa,
            })),
            "pre_commit_local_digest_match": pre_commit_local_match,
            "persisted_fenced": hex::encode(&persisted_fenced),
        },
        "witness": {
            "before_generation": witness_before.checkpoint.generation.get(),
            "pending_operation": witness_pending_operation,
            "after_generation": completed_witness_gen,
            "operation": witness_operation,
            "source_matches": source_matches_completed,
            "require_confirmed": require_confirmed,
        },
        "recovery": recovery_report_json(&recovery),
        "recovery_set_count": recovery_sets,
        "recovery_claims": recovery_claims,
        "old_persisted_vs_recovery_drain_match": old_persisted_vs_recovery_drain_match,
        "fence_isolated_after_recovery": fence_after_recovery_isolated,
        "publish_after_recovery": publish_summary,
        "applied": applied.is_some(),
        "applied_acks": applied.as_ref().map(|a| a.3),
        "participant_final": participant_json(&participant_final),
        "operation_status": operation_status,
        "worker_state_after_publish": worker_state_after_publish,
        "fence_isolated_after_publish": fence_isolated_after_publish,
        "rejection_stage": rejection_stage,
        "trace_stages": stages,
        "payments": state.2,
        "paid_cents": state.1,
        "ledger": state.2,
        "business_audits": state.3,
        "deny_audits": state.4,
        "batch_committed": metrics.0,
        "barrier": metrics.1,
        "rule_version": metrics.2,
        "lease_events": lease_events,
    });
    println!("CASE3B_R1R5 {}", result);

    if let Some(monitor) = lease_monitor2 {
        monitor.abort();
    }
    sub_monitor2.abort();
    runtime2.shutdown().await;
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r5_redelivery_recovery_probe() {
    require_isolated_remote_host();
    let start = Instant::now();
    let label = "r5_redelivery_recovery_probe";
    let trace = TraceLog::install(label);
    let metrics_trace = LeaseMetrics {
        start,
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let _metrics_guard = metrics::set_default_local_recorder(&metrics_trace);
    let pool = isolated_pool().await;
    let env = setup_base_env(&pool).await;

    let first_incarnation = id();
    let (runtime, initial_recovery) = start_owned_recovered_node(RecoveryNodeConfig {
        pool: &pool,
        ctx: &env.ctx,
        governance: &env.witness.governance,
        membership: &env.membership,
        node_id: env.node_id,
        incarnation: first_incarnation,
        generation: NonZeroU64::new(1).unwrap(),
        governance_pub: env.governance_pub,
        fence: env.fence.clone(),
        lease_mode: LeaseMode::Continuous,
        start,
    })
    .await;
    let sub_monitor = spawn_watch_monitor(
        runtime.worker.as_ref().unwrap().observation(),
        "subscription",
        start,
    );
    let lease_monitor = runtime
        .lease_worker
        .as_ref()
        .map(|w| spawn_watch_monitor(w.observation(), "lease_worker", start));

    let batch = build_pay_deny_batch(&pool, &env.h).await;
    let (_headers, trusted) = bind_governance(
        &env.ctx.service,
        &env.h.context,
        &env.h.secret,
        &batch,
        false,
    );
    let plan = FencePlan::prepare(trusted.request().batch(), env.membership.clone()).unwrap();
    let context = SessionFenceContext::new("case3b-r5".into(), batch.batch.to_string()).unwrap();
    let publisher =
        LapinGovernanceFencePublisher::new(runtime.connection.create_channel().await.unwrap())
            .await
            .unwrap();
    env.ctx
        .service
        .start_distributed_governance(
            &trusted,
            &plan,
            &context,
            FenceDeliveryLease::new(id(), id(), Duration::from_secs(30)),
            Duration::from_secs(25),
            &publisher,
        )
        .await
        .unwrap();
    let fenced = wait_participant(
        &pool,
        plan.batch_id(),
        env.node_id,
        "FENCED",
        &runtime.fence,
        start,
        Duration::from_secs(30),
    )
    .await
    .expect("FENCED acknowledgement not observed");
    let persisted_fenced = fenced.2.clone();
    let pre_commit_local_match = runtime
        .fence
        .drain_active_plan(&plan)
        .map(|evidence| evidence.digest().as_slice() == persisted_fenced.as_slice())
        .unwrap_or(false);

    let reservation = Arc::new(
        env.witness
            .governance
            .reserve(trusted.request().batch())
            .await
            .unwrap(),
    );
    let permit = runtime.fence.evaluation_permit_for_plan(&plan).unwrap();
    let intent = env
        .ctx
        .service
        .prepare_fenced_commit(&trusted, &plan)
        .unwrap();
    let receipt = env
        .ctx
        .service
        .commit_reconciled_witnessed_prepared_fenced_governance(
            &intent,
            &trusted,
            &plan,
            &permit,
            WitnessedFencedCommitOptions {
                source: env.witness.governance.source(),
                witness: env.witness.governance.witness(),
                reservation: &reservation,
                timeout: CAPTURE_DEADLINE,
            },
            &env.witness.governance,
        )
        .await
        .unwrap();
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let isolated_after_commit = runtime.fence.is_isolated().unwrap();
    let (source_matches_after_commit, witness_gen_after_commit, _pending) =
        source_witness_match(&env, &pool).await;
    let witness_operation_after_commit = format!(
        "{:?}",
        env.witness
            .governance
            .witness()
            .observe_operation(reservation.signed())
            .await
            .unwrap()
    );
    lease_trace(
        "commit",
        start,
        json!({"event": "inline_reconciled_witnessed",
            "fence_isolated": isolated_after_commit,
            "witness_generation": witness_gen_after_commit,
            "witness_operation": witness_operation_after_commit,
            "source_matches": source_matches_after_commit,
            "pre_commit_local_digest_match": pre_commit_local_match,
            "persisted_fenced": hex::encode(&persisted_fenced),
            "lease": sample_lease(&runtime.fence, start)}),
    );
    assert!(!isolated_after_commit);
    assert!(source_matches_after_commit);
    assert_eq!(witness_gen_after_commit, 2);

    let (first_publish, _) = publish_and_wait_published(
        &env.ctx, &publisher, &trusted, &plan, &context, start, label,
    )
    .await;
    let applied_first = wait_participant(
        &pool,
        plan.batch_id(),
        env.node_id,
        "APPLIED",
        &runtime.fence,
        start,
        Duration::from_secs(20),
    )
    .await
    .expect("first production publication did not reach APPLIED");
    let operation_status_before_redelivery = wait_operation_status(
        &runtime.fence,
        plan.batch_id(),
        *plan.batch_digest(),
        "Completed",
        Duration::from_secs(5),
    )
    .await
    .unwrap_or_else(|| {
        runtime
            .fence
            .operation_status(plan.batch_id(), *plan.batch_digest())
            .map(|status| format!("{status:?}"))
            .unwrap_or_else(|error| format!("Err({error:?})"))
    });
    assert_eq!(operation_status_before_redelivery, "Completed");
    lease_trace(
        "applied",
        start,
        json!({"event": "first_applied", "applied_acks": applied_first.3,
            "operation_status": operation_status_before_redelivery,
            "participant": participant_json(&participant_snapshot(&pool, batch.batch, env.node_id).await),
            "lease": sample_lease(&runtime.fence, start)}),
    );

    // Real RabbitMQ delivery of the exact canonical outbox bytes after APPLIED.
    let published_wire = outbox_published_wire(&pool, batch.batch).await;
    let notice = UnifiedGovernanceFenceNotice::decode(&published_wire).unwrap();
    assert_eq!(
        notice.payload().phase,
        GovernanceFenceNoticePhase::Published
    );
    let publish_started = Instant::now();
    let outcome = publisher.publish_canonical(&published_wire).await;
    let redelivery_1_confirmed = outcome == GovernanceFencePublishOutcome::Confirmed;
    let redelivery_1_consumed = wait_metric_count(
        &metrics_trace.events,
        "astral_unified_governance_completed_redelivery_total",
        1,
        Duration::from_secs(8),
    )
    .await;
    lease_trace(
        "redelivery",
        start,
        json!({"event": "canonical_outbox_redelivered_after_applied",
            "phase": "before_recovery",
            "message_id": notice.message_id().to_string(),
            "publish_outcome": format!("{outcome:?}"),
            "confirmed": redelivery_1_confirmed,
            "consumed": redelivery_1_consumed,
            "elapsed_ms": publish_started.elapsed().as_millis(),
            "completed_redelivery_metric": metric_event_total(&metrics_trace.events, "astral_unified_governance_completed_redelivery_total"),
            "participant": participant_json(&participant_snapshot(&pool, batch.batch, env.node_id).await),
            "lease": sample_lease(&runtime.fence, start)}),
    );
    assert!(redelivery_1_confirmed);
    assert!(redelivery_1_consumed);

    let (_reconcile_headers, reconcile_trusted) = bind_governance(
        &env.ctx.service,
        &env.h.context,
        &env.h.secret,
        &batch,
        true,
    );
    let reconcile_result = env
        .ctx
        .service
        .reconcile_governance(&reconcile_trusted)
        .await;
    let reconcile_ok = reconcile_result.is_ok();
    let reconcile_error = reconcile_result.err().map(|error| format!("{error:?}"));
    let require_confirmed = env
        .witness
        .governance
        .require_confirmed(batch.batch, plan.batch_digest())
        .await
        .is_ok();
    let (source_matches_before_recovery, witness_gen_before_recovery, pending_before_recovery) =
        source_witness_match(&env, &pool).await;
    lease_trace(
        "reconcile",
        start,
        json!({"event": "governance_reconciled",
            "reconcile_ok": reconcile_ok,
            "reconcile_error": reconcile_error,
            "require_confirmed": require_confirmed,
            "source_matches": source_matches_before_recovery,
            "witness_generation": witness_gen_before_recovery,
            "pending": pending_before_recovery,
            "lease": sample_lease(&runtime.fence, start)}),
    );
    assert!(reconcile_ok);
    assert!(require_confirmed);
    assert!(source_matches_before_recovery);

    sub_monitor.abort();
    if let Some(monitor) = lease_monitor {
        monitor.abort();
    }
    runtime.shutdown().await;

    let new_fence = Arc::new(LocalRequestFence::new_with_required_service_lease(128, 128).unwrap());
    let new_ctx = new_context(&env, &pool, new_fence.clone());
    let pinned_generation = next_recovery_generation(&pool, &env.membership, env.node_id).await;
    let second_incarnation = id();
    let (runtime2, recovery) = start_owned_recovered_node(RecoveryNodeConfig {
        pool: &pool,
        ctx: &new_ctx,
        governance: &env.witness.governance,
        membership: &env.membership,
        node_id: env.node_id,
        incarnation: second_incarnation,
        generation: pinned_generation,
        governance_pub: env.governance_pub,
        fence: new_fence.clone(),
        lease_mode: LeaseMode::Continuous,
        start,
    })
    .await;
    let sub_monitor2 = spawn_watch_monitor(
        runtime2.worker.as_ref().unwrap().observation(),
        "subscription",
        start,
    );
    let lease_monitor2 = runtime2
        .lease_worker
        .as_ref()
        .map(|w| spawn_watch_monitor(w.observation(), "lease_worker", start));
    let operation_status_after_recovery = runtime2
        .fence
        .operation_status(plan.batch_id(), *plan.batch_digest())
        .map(|status| format!("{status:?}"))
        .unwrap_or_else(|error| format!("Err({error:?})"));
    let fence_after_recovery_isolated = runtime2.fence.is_isolated().unwrap();
    let recovery_claims = recovery_claim_rows(&pool, batch.batch).await;
    let recovery_sets = recovery_set_count(&pool, env.node_id).await;
    lease_trace(
        "recovery",
        start,
        json!({"event": "formal_recovery_completed",
            "recovery": recovery_report_json(&recovery),
            "second_incarnation": second_incarnation.to_string(),
            "pinned_generation": pinned_generation.get(),
            "fence_isolated": fence_after_recovery_isolated,
            "operation_status": operation_status_after_recovery,
            "recovery_set_count": recovery_sets,
            "recovery_claims": recovery_claims,
            "lease": sample_lease(&runtime2.fence, start)}),
    );
    assert!(!fence_after_recovery_isolated);
    assert_eq!(recovery.member_ready.0, "READY");
    assert!(recovery
        .finished_completed
        .iter()
        .any(|item| item == &batch.batch.to_string()));
    assert_eq!(operation_status_after_recovery, "Completed");
    assert!(!recovery_claims.is_empty());

    let publisher2 =
        LapinGovernanceFencePublisher::new(runtime2.connection.create_channel().await.unwrap())
            .await
            .unwrap();
    let redelivery_2_started = Instant::now();
    let outcome2 = publisher2.publish_canonical(&published_wire).await;
    let redelivery_2_confirmed = outcome2 == GovernanceFencePublishOutcome::Confirmed;
    let redelivery_2_consumed = wait_metric_count(
        &metrics_trace.events,
        "astral_unified_governance_completed_redelivery_total",
        2,
        Duration::from_secs(8),
    )
    .await;
    let worker_state_after_redelivery2 = {
        let receiver = runtime2.worker.as_ref().unwrap().observation();
        format!("{:?}", *receiver.borrow())
    };
    lease_trace(
        "redelivery",
        start,
        json!({"event": "canonical_outbox_redelivered_after_recovery",
            "phase": "after_recovery",
            "message_id": notice.message_id().to_string(),
            "publish_outcome": format!("{outcome2:?}"),
            "confirmed": redelivery_2_confirmed,
            "consumed": redelivery_2_consumed,
            "elapsed_ms": redelivery_2_started.elapsed().as_millis(),
            "completed_redelivery_metric": metric_event_total(&metrics_trace.events, "astral_unified_governance_completed_redelivery_total"),
            "worker_state": worker_state_after_redelivery2,
            "fence_isolated": runtime2.fence.is_isolated().ok(),
            "lease": sample_lease(&runtime2.fence, start)}),
    );

    let post_release_payment = run_payment(&new_ctx.service, &env.h, &pool).await;
    lease_trace(
        "payment",
        start,
        json!({"event": "post_release_probe", "outcome": post_release_payment.outcome,
            "dispatched": post_release_payment.dispatched,
            "operation": post_release_payment.operation,
            "reason": post_release_payment.reason}),
    );
    let state_post = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    let trace_lines = trace.print_new();
    let stages = TraceLog::stages_in(&trace_lines);
    let rejection_stage = TraceLog::last_stage_in(&trace_lines);
    let lease_events = metrics_trace.events.lock().unwrap().clone();
    let participant_final = participant_snapshot(&pool, batch.batch, env.node_id).await;
    let result = json!({
        "suite": "R5",
        "label": label,
        "case": "RedeliveryReconcileRecoveryReleaseProbe",
        "redelivery_kind": "publish_canonical_active_resend",
        "lease_mode": "Continuous",
        "cross_host": false,
        "run": std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap_or_default(),
        "recovery": recovery_report_json(&recovery),
        "initial_recovery": recovery_report_json(&initial_recovery),
        "fenced": true,
        "pre_commit_local_digest_match": pre_commit_local_match,
        "witness_generation_after_commit": witness_gen_after_commit,
        "witness_operation": witness_operation_after_commit,
        "source_matches_after_commit": source_matches_after_commit,
        "first_publish": first_publish,
        "applied": true,
        "applied_acks": applied_first.3,
        "operation_status_before_redelivery": operation_status_before_redelivery,
        "participant_after_recovery": participant_json(&participant_final),
        "redelivery_before_recovery": {
            "confirmed": redelivery_1_confirmed,
            "consumed": redelivery_1_consumed,
            "message_id": notice.message_id().to_string(),
        },
        "reconcile": {
            "ok": reconcile_ok,
            "error": reconcile_error,
            "require_confirmed": require_confirmed,
            "source_matches": source_matches_before_recovery,
            "witness_generation": witness_gen_before_recovery,
            "pending": pending_before_recovery,
        },
        "recovery_completed": {
            "pinned_generation": pinned_generation.get(),
            "second_incarnation": second_incarnation.to_string(),
            "fence_isolated": fence_after_recovery_isolated,
            "operation_status": operation_status_after_recovery,
            "recovery_set_count": recovery_sets,
            "recovery_claims": recovery_claims,
            "finished_completed": recovery.finished_completed,
        },
        "redelivery_after_recovery": {
            "confirmed": redelivery_2_confirmed,
            "consumed": redelivery_2_consumed,
            "worker_state": worker_state_after_redelivery2,
        },
        "post_release_payment": post_release_payment.outcome,
        "post_release_dispatched": post_release_payment.dispatched,
        "post_release_reason": post_release_payment.reason,
        "payments": state_post.2,
        "paid_cents": state_post.1,
        "ledger": state_post.2,
        "business_audits": state_post.3,
        "deny_audits": state_post.4,
        "batch_committed": metrics.0,
        "barrier": metrics.1,
        "rule_version": metrics.2,
        "operations": metrics.3,
        "audited_operations": metrics.4,
        "rejection_stage": rejection_stage,
        "trace_stages": stages,
        "completed_redelivery_count": metric_event_count(
            &metrics_trace.events,
            "astral_unified_governance_completed_redelivery_total",
        ),
        "lease_events": lease_events,
    });
    println!("CASE3B_R1R5 {}", result);

    if let Some(monitor) = lease_monitor2 {
        monitor.abort();
    }
    sub_monitor2.abort();
    runtime2.shutdown().await;

    assert!(redelivery_2_confirmed);
    assert!(redelivery_2_consumed);
    assert_eq!(post_release_payment.outcome, "MatchingDeny");
    assert!(!post_release_payment.dispatched);
    assert_eq!(state_post.2, 0);
    assert_eq!(metrics.2, "v2");
}

async fn fence_queue_ready(channel: &lapin::Channel, queue_name: &str) -> u32 {
    let ok = channel
        .queue_declare(
            queue_name.into(),
            lapin::options::QueueDeclareOptions {
                passive: true,
                ..Default::default()
            },
            lapin::types::FieldTable::default(),
        )
        .await
        .unwrap();
    ok.message_count()
}

#[tokio::test]
#[ignore = "R1-R5 remote isolated MySQL x2 + RabbitMQ"]
async fn case_3b_r5_unacked_requeue_recovery() {
    require_isolated_remote_host();
    let start = Instant::now();
    let label = "r5_unacked_requeue_recovery";
    let trace = TraceLog::install(label);
    let metrics_trace = LeaseMetrics {
        start,
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let _metrics_guard = metrics::set_default_local_recorder(&metrics_trace);
    let pool = isolated_pool().await;
    let env = setup_base_env(&pool).await;

    let first_incarnation = id();
    let (runtime, initial_recovery) = start_owned_recovered_node(RecoveryNodeConfig {
        pool: &pool,
        ctx: &env.ctx,
        governance: &env.witness.governance,
        membership: &env.membership,
        node_id: env.node_id,
        incarnation: first_incarnation,
        generation: NonZeroU64::new(1).unwrap(),
        governance_pub: env.governance_pub,
        fence: env.fence.clone(),
        lease_mode: LeaseMode::Continuous,
        start,
    })
    .await;
    let sub_monitor = spawn_watch_monitor(
        runtime.worker.as_ref().unwrap().observation(),
        "subscription",
        start,
    );
    let lease_monitor = runtime
        .lease_worker
        .as_ref()
        .map(|w| spawn_watch_monitor(w.observation(), "lease_worker", start));

    let batch = build_pay_deny_batch(&pool, &env.h).await;
    let (_headers, trusted) = bind_governance(
        &env.ctx.service,
        &env.h.context,
        &env.h.secret,
        &batch,
        false,
    );
    let plan = FencePlan::prepare(trusted.request().batch(), env.membership.clone()).unwrap();
    let context =
        SessionFenceContext::new("case3b-r5-unacked".into(), batch.batch.to_string()).unwrap();
    let publisher =
        LapinGovernanceFencePublisher::new(runtime.connection.create_channel().await.unwrap())
            .await
            .unwrap();
    env.ctx
        .service
        .start_distributed_governance(
            &trusted,
            &plan,
            &context,
            FenceDeliveryLease::new(id(), id(), Duration::from_secs(30)),
            Duration::from_secs(25),
            &publisher,
        )
        .await
        .unwrap();
    let _fenced = wait_participant(
        &pool,
        plan.batch_id(),
        env.node_id,
        "FENCED",
        &runtime.fence,
        start,
        Duration::from_secs(30),
    )
    .await
    .expect("FENCED acknowledgement not observed");
    let reservation = Arc::new(
        env.witness
            .governance
            .reserve(trusted.request().batch())
            .await
            .unwrap(),
    );
    let permit = runtime.fence.evaluation_permit_for_plan(&plan).unwrap();
    let intent = env
        .ctx
        .service
        .prepare_fenced_commit(&trusted, &plan)
        .unwrap();
    let receipt = env
        .ctx
        .service
        .commit_reconciled_witnessed_prepared_fenced_governance(
            &intent,
            &trusted,
            &plan,
            &permit,
            WitnessedFencedCommitOptions {
                source: env.witness.governance.source(),
                witness: env.witness.governance.witness(),
                reservation: &reservation,
                timeout: CAPTURE_DEADLINE,
            },
            &env.witness.governance,
        )
        .await
        .unwrap();
    assert_eq!(receipt.atomic().plan().batch_id(), batch.batch);
    let (first_publish, _) = publish_and_wait_published(
        &env.ctx, &publisher, &trusted, &plan, &context, start, label,
    )
    .await;
    let applied_first = wait_participant(
        &pool,
        plan.batch_id(),
        env.node_id,
        "APPLIED",
        &runtime.fence,
        start,
        Duration::from_secs(20),
    )
    .await
    .expect("initial publication did not reach APPLIED");
    let operation_status_before_requeue = wait_operation_status(
        &runtime.fence,
        plan.batch_id(),
        *plan.batch_digest(),
        "Completed",
        Duration::from_secs(5),
    )
    .await
    .unwrap_or_else(|| {
        runtime
            .fence
            .operation_status(plan.batch_id(), *plan.batch_digest())
            .map(|status| format!("{status:?}"))
            .unwrap_or_else(|error| format!("Err({error:?})"))
    });
    assert_eq!(operation_status_before_requeue, "Completed");

    let published_wire = outbox_published_wire(&pool, batch.batch).await;
    let notice = UnifiedGovernanceFenceNotice::decode(&published_wire).unwrap();
    let identity = NodeIdentity::try_from_parts("alrt-r1r5", env.node_id.to_string()).unwrap();
    let queue_name = astral_mq::unified_governance_fence::governance_fence_queue_name(&identity);
    let inspect_channel = runtime.connection.create_channel().await.unwrap();
    let ready_before = fence_queue_ready(&inspect_channel, &queue_name).await;

    // Hold the membership cluster row so the completed-redelivery worker
    // blocks inside settle_completed after taking the broker delivery.
    let mut admin_conn = pool.acquire().await.unwrap();
    let admin_id: u64 = sqlx::query_scalar("SELECT CONNECTION_ID()")
        .fetch_one(&mut *admin_conn)
        .await
        .unwrap();
    let mut lock_conn = pool.acquire().await.unwrap();
    let lock_id: u64 = sqlx::query_scalar("SELECT CONNECTION_ID()")
        .fetch_one(&mut *lock_conn)
        .await
        .unwrap();
    let mut lock_tx = lock_conn.begin().await.unwrap();
    let locked_history_phase: String = sqlx::query_scalar(
        "SELECT CAST(ack_phase AS CHAR) FROM unified_auth_gf_ack_history WHERE batch_id=? AND node_id=? AND ack_phase='FENCED' FOR UPDATE",
    )
    .bind(batch.batch.as_bytes().as_slice())
    .bind(env.node_id.as_bytes().as_slice())
    .fetch_one(&mut *lock_tx)
    .await
    .unwrap();
    let publish_started = Instant::now();
    let outcome = publisher.publish_canonical(&published_wire).await;
    let publish_confirmed = outcome == GovernanceFencePublishOutcome::Confirmed;
    let mut ready_zero_seen = false;
    let mut blocked_worker_connection = None;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let ready = fence_queue_ready(&inspect_channel, &queue_name).await;
        if ready == 0 {
            ready_zero_seen = true;
        }
        let rows = sqlx::query(
            "SELECT ID AS conn_id,CAST(STATE AS CHAR) AS state,LEFT(INFO,240) AS info FROM information_schema.PROCESSLIST WHERE DB=DATABASE() AND ID NOT IN (?,?) AND INFO LIKE '%unified_auth_gf_ack_history%' AND INFO LIKE '%FOR UPDATE%'",
        )
        .bind(admin_id)
        .bind(lock_id)
        .fetch_all(&mut *admin_conn)
        .await
        .unwrap();
        if let Some(row) = rows.first() {
            let id: u64 = row.try_get("conn_id").unwrap();
            let state: String = row.try_get("state").unwrap();
            let info: String = row.try_get("info").unwrap();
            blocked_worker_connection = Some(json!({
                "id": id, "state": state, "info": info, "ready_at_detect": ready,
            }));
            sqlx::query(&format!("KILL CONNECTION {id}"))
                .execute(&mut *admin_conn)
                .await
                .unwrap();
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    lock_tx.rollback().await.unwrap();
    drop(lock_conn);
    let killed_at_ms = start.elapsed().as_millis();
    let mut ready_restored = false;
    let requeue_deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < requeue_deadline {
        let ready = fence_queue_ready(&inspect_channel, &queue_name).await;
        if ready >= 1
            && metric_event_count(
                &metrics_trace.events,
                "astral_unified_governance_completed_redelivery_total",
            ) == 0
        {
            ready_restored = true;
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    let worker_state_after_requeue = {
        let receiver = runtime.worker.as_ref().unwrap().observation();
        format!("{:?}", *receiver.borrow())
    };
    let lease_worker_state_after_requeue = runtime
        .lease_worker
        .as_ref()
        .map(|w| format!("{:?}", *w.observation().borrow()))
        .unwrap_or_else(|| "None".to_string());
    let fence_isolated_after_requeue = runtime.fence.is_isolated().ok();
    let ready_after_requeue = fence_queue_ready(&inspect_channel, &queue_name).await;
    lease_trace(
        "redelivery",
        start,
        json!({"event": "unacked_requeue_before_recovery",
            "redelivery_kind": "rabbitmq_unacked_automatic_requeue",
            "initial_trigger": "publish_canonical",
            "message_id": notice.message_id().to_string(),
            "publish_confirmed": publish_confirmed,
            "locked_ack_history_phase": locked_history_phase,
            "ready_before": ready_before,
            "ready_zero_seen": ready_zero_seen,
            "blocked_worker_connection": blocked_worker_connection,
            "publish_to_kill_ms": publish_started.elapsed().as_millis(),
            "killed_at_ms": killed_at_ms,
            "ready_after_requeue": ready_after_requeue,
            "ready_restored": ready_restored,
            "completed_redelivery_metric": metric_event_total(&metrics_trace.events, "astral_unified_governance_completed_redelivery_total"),
            "worker_state": worker_state_after_requeue,
            "lease_worker_state": lease_worker_state_after_requeue,
            "fence_isolated": fence_isolated_after_requeue,
            "lease": sample_lease(&runtime.fence, start)}),
    );
    assert!(publish_confirmed);
    assert!(ready_zero_seen);
    assert!(blocked_worker_connection.is_some());
    assert!(ready_restored);
    assert_eq!(
        metric_event_count(
            &metrics_trace.events,
            "astral_unified_governance_completed_redelivery_total"
        ),
        0
    );

    sub_monitor.abort();
    if let Some(monitor) = lease_monitor {
        monitor.abort();
    }
    drop(inspect_channel);
    drop(admin_conn);
    runtime.shutdown().await;

    let new_fence = Arc::new(LocalRequestFence::new_with_required_service_lease(128, 128).unwrap());
    let new_ctx = new_context(&env, &pool, new_fence.clone());
    let pinned_generation = next_recovery_generation(&pool, &env.membership, env.node_id).await;
    let second_incarnation = id();
    let (runtime2, recovery) = start_owned_recovered_node(RecoveryNodeConfig {
        pool: &pool,
        ctx: &new_ctx,
        governance: &env.witness.governance,
        membership: &env.membership,
        node_id: env.node_id,
        incarnation: second_incarnation,
        generation: pinned_generation,
        governance_pub: env.governance_pub,
        fence: new_fence.clone(),
        lease_mode: LeaseMode::Continuous,
        start,
    })
    .await;
    let sub_monitor2 = spawn_watch_monitor(
        runtime2.worker.as_ref().unwrap().observation(),
        "subscription",
        start,
    );
    let lease_monitor2 = runtime2
        .lease_worker
        .as_ref()
        .map(|w| spawn_watch_monitor(w.observation(), "lease_worker", start));
    let redelivery_consumed_after_recovery = wait_metric_count(
        &metrics_trace.events,
        "astral_unified_governance_completed_redelivery_total",
        1,
        Duration::from_secs(10),
    )
    .await;
    let inspect_channel2 = runtime2.connection.create_channel().await.unwrap();
    let ready_after_recovery = fence_queue_ready(&inspect_channel2, &queue_name).await;
    let operation_status_after_recovery = runtime2
        .fence
        .operation_status(plan.batch_id(), *plan.batch_digest())
        .map(|status| format!("{status:?}"))
        .unwrap_or_else(|error| format!("Err({error:?})"));
    let fence_after_recovery_isolated = runtime2.fence.is_isolated().unwrap();
    let recovery_claims = recovery_claim_rows(&pool, batch.batch).await;
    let recovery_sets = recovery_set_count(&pool, env.node_id).await;
    let (_reconcile_headers, reconcile_trusted) = bind_governance(
        &new_ctx.service,
        &env.h.context,
        &env.h.secret,
        &batch,
        true,
    );
    let reconcile_ok = new_ctx
        .service
        .reconcile_governance(&reconcile_trusted)
        .await
        .is_ok();
    let require_confirmed = env
        .witness
        .governance
        .require_confirmed(batch.batch, plan.batch_digest())
        .await
        .is_ok();
    let (source_matches, witness_generation, pending) = source_witness_match(&env, &pool).await;
    lease_trace(
        "recovery",
        start,
        json!({"event": "automatic_requeue_recovered",
            "recovery": recovery_report_json(&recovery),
            "second_incarnation": second_incarnation.to_string(),
            "pinned_generation": pinned_generation.get(),
            "operation_status": operation_status_after_recovery,
            "fence_isolated": fence_after_recovery_isolated,
            "recovery_set_count": recovery_sets,
            "recovery_claims": recovery_claims,
            "redelivery_consumed_after_recovery": redelivery_consumed_after_recovery,
            "completed_redelivery_metric": metric_event_total(&metrics_trace.events, "astral_unified_governance_completed_redelivery_total"),
            "queue_ready_after_recovery": ready_after_recovery,
            "reconcile_ok": reconcile_ok,
            "require_confirmed": require_confirmed,
            "source_matches": source_matches,
            "witness_generation": witness_generation,
            "pending": pending,
            "lease": sample_lease(&runtime2.fence, start)}),
    );
    assert!(!fence_after_recovery_isolated);
    assert_eq!(recovery.member_ready.0, "READY");
    assert!(recovery
        .finished_completed
        .iter()
        .any(|item| item == &batch.batch.to_string()));
    assert_eq!(operation_status_after_recovery, "Completed");

    let post_release_payment = run_payment(&new_ctx.service, &env.h, &pool).await;
    lease_trace(
        "payment",
        start,
        json!({"event": "post_release_probe", "outcome": post_release_payment.outcome,
            "dispatched": post_release_payment.dispatched,
            "operation": post_release_payment.operation,
            "reason": post_release_payment.reason}),
    );
    let state_post = payment_state(&pool).await;
    let metrics = batch_metrics(&pool, batch.batch, batch.rule).await;
    let trace_lines = trace.print_new();
    let stages = TraceLog::stages_in(&trace_lines);
    let rejection_stage = TraceLog::last_stage_in(&trace_lines);
    let lease_events = metrics_trace.events.lock().unwrap().clone();
    let participant_final = participant_snapshot(&pool, batch.batch, env.node_id).await;
    let result = json!({
        "suite": "R5",
        "label": label,
        "case": "RabbitMqUnackedAutomaticRequeueRecoveryProbe",
        "redelivery_kind": "rabbitmq_unacked_automatic_requeue",
        "initial_trigger": "publish_canonical",
        "lease_mode": "Continuous",
        "cross_host": false,
        "run": std::env::var("ASTRAL_UNIFIED_TEST_RUN_ID").unwrap_or_default(),
        "recovery": recovery_report_json(&recovery),
        "initial_recovery": recovery_report_json(&initial_recovery),
        "first_publish": first_publish,
        "applied": true,
        "applied_acks": applied_first.3,
        "operation_status_before_requeue": operation_status_before_requeue,
        "requeue_before_recovery": {
            "message_id": notice.message_id().to_string(),
            "publish_confirmed": publish_confirmed,
            "ready_before": ready_before,
            "ready_zero_seen": ready_zero_seen,
            "blocked_worker_connection": blocked_worker_connection,
            "ready_after_requeue": ready_after_requeue,
            "ready_restored": ready_restored,
            "worker_state": worker_state_after_requeue,
            "lease_worker_state": lease_worker_state_after_requeue,
            "fence_isolated": fence_isolated_after_requeue,
            "completed_redelivery_metric": 0,
        },
        "recovery_completed": {
            "pinned_generation": pinned_generation.get(),
            "second_incarnation": second_incarnation.to_string(),
            "fence_isolated": fence_after_recovery_isolated,
            "operation_status": operation_status_after_recovery,
            "recovery_set_count": recovery_sets,
            "recovery_claims": recovery_claims,
            "finished_completed": recovery.finished_completed,
            "redelivery_consumed_after_recovery": redelivery_consumed_after_recovery,
            "completed_redelivery_metric": metric_event_total(&metrics_trace.events, "astral_unified_governance_completed_redelivery_total"),
            "queue_ready_after_recovery": ready_after_recovery,
        },
        "reconcile": {
            "ok": reconcile_ok,
            "require_confirmed": require_confirmed,
            "source_matches": source_matches,
            "witness_generation": witness_generation,
            "pending": pending,
        },
        "post_release_payment": post_release_payment.outcome,
        "post_release_dispatched": post_release_payment.dispatched,
        "post_release_reason": post_release_payment.reason,
        "payments": state_post.2,
        "paid_cents": state_post.1,
        "ledger": state_post.2,
        "business_audits": state_post.3,
        "deny_audits": state_post.4,
        "batch_committed": metrics.0,
        "barrier": metrics.1,
        "rule_version": metrics.2,
        "operations": metrics.3,
        "audited_operations": metrics.4,
        "rejection_stage": rejection_stage,
        "trace_stages": stages,
        "completed_redelivery_count": metric_event_count(
            &metrics_trace.events,
            "astral_unified_governance_completed_redelivery_total",
        ),
        "lease_events": lease_events,
    });
    println!("CASE3B_R1R5 {}", result);

    if let Some(monitor) = lease_monitor2 {
        monitor.abort();
    }
    sub_monitor2.abort();
    drop(inspect_channel2);
    runtime2.shutdown().await;

    assert!(redelivery_consumed_after_recovery);
    assert_eq!(ready_after_recovery, 0);
    assert!(reconcile_ok);
    assert!(require_confirmed);
    assert!(source_matches);
    assert_eq!(post_release_payment.outcome, "MatchingDeny");
    assert!(!post_release_payment.dispatched);
    assert_eq!(state_post.2, 0);
    assert_eq!(metrics.2, "v2");
    let _ = participant_final;
}
