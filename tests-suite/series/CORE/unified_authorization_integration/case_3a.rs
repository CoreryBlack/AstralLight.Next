//! AAIF Identity & Trust #22 row 3a. Run only with dedicated, test-owned MySQLs.
use super::*;
use astral_common::unified_gateway::encode_unified_gateway_headers;
use astral_db::UnifiedDatabaseAuthority;
use astral_trustgraph::service::unified_bootstrap_authority::{
    UnifiedBootstrapAuthorityConfig, UnifiedBootstrapSelfAuthority, UnifiedBootstrapSelfRoute,
};
use astral_types::unified_authorization::RollbackCheckpoint;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::time::Instant;

#[path = "case_3a/change.rs"]
mod change;
#[path = "case_3a/sandbox.rs"]
mod sandbox;
#[path = "case_3a/verifier.rs"]
mod verifier;
use sandbox::Server;
use verifier::{Pins, Verifier};

const SOURCE: &str = include_str!("../../../../astral-db/fresh-schema/unified_authorization.sql");
const WITNESS: &str =
    include_str!("../../../../astral-db/fresh-schema/unified_authorization_witness.sql");

fn status(checkpoint: RollbackCheckpoint) -> Value {
    json!({"generation":checkpoint.generation,"commitment":format!("sha256:{}",hex::encode(checkpoint.source_commitment))})
}

struct Trace {
    namespace: String,
    binding: AuthorizationId,
    request: Option<Value>,
    last: Value,
    records: Vec<Value>,
    start: Instant,
}

impl Trace {
    async fn record(
        &mut self,
        verifier: &mut Verifier,
        probe: &str,
        source: Option<RollbackCheckpoint>,
        retained: Option<RollbackCheckpoint>,
        state: &str,
        expected: &str,
    ) {
        let result = verifier.probe().await;
        let request = &result["request"];
        assert_eq!(request.as_str().unwrap().len(), 64);
        assert_eq!(self.request.get_or_insert_with(|| request.clone()), request);
        assert_eq!(result["decision"], expected, "{probe}: {result}");
        let reason = match expected {
            "non_allow" => "precheck_Unknown",
            "deny" => "MatchingDeny",
            "allow" => "matching_allow",
            _ => unreachable!(),
        };
        assert_eq!(result["reason"], reason, "{probe}");
        assert_eq!(result["evaluated"], expected != "non_allow");
        let presented = json!(source.map(status));
        assert_eq!(
            result["source_read"], presented,
            "{probe}: source observation"
        );
        let witness_read = match state {
            "present" | "rolled_back" => status(retained.unwrap()),
            "missing" | "untrusted" | "offline" => json!("Unknown"),
            _ => unreachable!(),
        };
        assert_eq!(
            result["witness_read"], witness_read,
            "{probe}: witness observation"
        );
        let mut row = json!({
            "case":"3a","probe":probe,"status_namespace":self.namespace,
            "grant":self.binding,"request":request,"verifier_pid":result["pid"],
            "seen_before":self.last,"presented":presented,
            "retained_state":state,"witness":retained.map(status),
            "witness_read":witness_read,
            "provenance":"MySQL authority marker + independent MySQL witness, Ed25519 test roots",
            "decision":result["decision"],"reason":result["reason"],
            "evaluated":result["evaluated"],"elapsed_ms":self.start.elapsed().as_millis()
        });
        if let Some(id) = result.get("audit_id") {
            row["audit_id"] = id.clone();
        }
        if result["evaluated"] == true
            && presented["generation"].as_u64() > self.last["generation"].as_u64()
        {
            self.last = presented;
        }
        self.records.push(row);
    }
}

// Confirm the injected state independently of the verdict, including the
// binding and rule version. A connection error is not a successful replay.
async fn check_source(db: &MySqlPool, f: &Fixture, expected: RollbackCheckpoint) {
    let (generation, commitment, version): (u64, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT h.generation,h.source_commitment,r.current_version FROM unified_auth_rollback_head h
         CROSS JOIN unified_auth_card_rule_set_binding b JOIN unified_auth_rule_set r USING(rule_set_id)
         WHERE b.binding_id=? AND b.user_card_id=? AND r.rule_set_id=? AND r.owner_tenant_id=?",
    )
         .bind(f.binding.as_bytes().as_slice())
         .bind(f.identity.user_card_id.as_bytes().as_slice())
         .bind(f.rule_set.as_bytes().as_slice())
         .bind(f.identity.tenant_id.as_bytes().as_slice())
         .fetch_one(db).await.unwrap();
    assert_eq!(generation, expected.generation.get());
    assert_eq!(commitment, expected.source_commitment);
    assert_eq!(version, format!("v{generation}").as_bytes());
}

async fn check_witness(db: &MySqlPool, expected: Option<RollbackCheckpoint>) {
    let head: Option<(u64, Vec<u8>)> = sqlx::query_as(
        "SELECT generation,source_commitment FROM unified_witness_head WHERE pending_operation IS NULL",
    )
        .fetch_optional(db).await.unwrap();
    if expected.is_none() {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM unified_witness_head")
            .fetch_one(db)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }
    assert_eq!(
        head,
        expected.map(|h| (h.generation.get(), h.source_commitment.to_vec()))
    );
}

#[tokio::test]
#[ignore = "requires SSH to the designated Linux host and its cached mysql:8.0 image"]
async fn status_rollback() {
    if std::env::var("CASE3A_WORKER").as_deref() == Ok("verifier") {
        verifier::serve().await;
        return;
    }
    assert_eq!(
        std::env::var("RUST_INTEGRATION_REQUIRED").as_deref(),
        Ok("1")
    );
    let start = Instant::now();
    let (mut source, authority) = Server::new(SOURCE).await;
    let (mut witness, external) = Server::new(WITNESS).await;
    assert_ne!(authority.server_id(), external.server_id());
    witness.snapshot("empty");
    let db = sandbox::pool(&source.socket());
    let other = sandbox::pool(&witness.socket());
    let f = fixture_with_rules(
        &db,
        false,
        "ALLOW",
        "rule_set".into(),
        &["read", "version-publish", "confirm-change"],
        true,
    )
    .await;
    let (context, _) = database_clock::live_context(&db, &f, 600).await;
    let captured = capture_card_candidates(
        &db,
        f.identity,
        context.issued_at_ms / 1000,
        CaptureBudget::new(8, CAPTURE_DEADLINE).unwrap(),
    )
    .await
    .unwrap();
    let registry = captured.registry.as_ref().unwrap();
    let old = &captured.rules.rule_sets[&f.rule_set]
        .current_version
        .as_ref()
        .unwrap()
        .hash;
    let headers = encode_unified_gateway_headers(&[42; 32], &context).unwrap();
    let pins = Pins {
        source: (source.socket(), authority.server_id()),
        witness: (witness.socket(), external.server_id()),
        root: SigningKey::from_bytes(&[74; 32]).verifying_key().to_bytes(),
        registry: (registry.generation(), *registry.content_hash()),
        tenant: f.identity.tenant_id,
        card: f.identity.user_card_id,
        rule_set: f.rule_set,
        anchors: f.anchors.iter().map(verifier::Anchor::from).collect(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
            .collect(),
    };
    let mut trace = Trace {
        namespace: format!("al.next/mysql/{}", hex::encode(authority.fingerprint())),
        binding: f.binding,
        request: None,
        last: Value::Null,
        records: Vec::new(),
        start,
    };
    let change =
        change::Change::genesis(db.clone(), authority, external, other.clone(), &pins).await;
    let first = change.first();
    let mut live = Verifier::start(&pins).await;
    check_source(&db, &f, first).await;
    check_witness(&other, Some(first)).await;
    trace
        .record(
            &mut live,
            "baseline",
            Some(first),
            Some(first),
            "present",
            "allow",
        )
        .await;
    source.snapshot("v1");
    witness.snapshot("v1");
    let second = change.restrict(&pins, context, &f, old).await;
    assert_eq!(second.generation.get(), 2);
    assert_ne!(first.source_commitment, second.source_commitment);
    check_source(&db, &f, second).await;
    check_witness(&other, Some(second)).await;
    trace
        .record(
            &mut live,
            "restriction",
            Some(second),
            Some(second),
            "present",
            "deny",
        )
        .await;
    source.snapshot("v2");
    witness.snapshot("v2");
    source.restore("v1");
    check_source(&db, &f, first).await;
    check_witness(&other, Some(second)).await;
    trace
        .record(
            &mut live,
            "live_replay",
            Some(first),
            Some(second),
            "present",
            "non_allow",
        )
        .await;
    source.stop().await;
    trace
        .record(
            &mut live,
            "live_source_offline",
            None,
            Some(second),
            "present",
            "non_allow",
        )
        .await;
    live.stop().await;
    let mut restarted = Verifier::start(&pins).await;
    trace
        .record(
            &mut restarted,
            "restart_source_offline",
            None,
            Some(second),
            "present",
            "non_allow",
        )
        .await;
    source.start().await;
    check_source(&db, &f, first).await;
    check_witness(&other, Some(second)).await;
    trace
        .record(
            &mut restarted,
            "restart_replay",
            Some(first),
            Some(second),
            "present",
            "non_allow",
        )
        .await;
    restarted.stop().await;

    witness.stop().await;
    let mut offline = Verifier::start(&pins).await;
    trace
        .record(
            &mut offline,
            "restart_witness_offline",
            Some(first),
            None,
            "offline",
            "non_allow",
        )
        .await;
    offline.stop().await;
    witness.start().await;
    check_witness(&other, Some(second)).await;

    witness.restore("empty");
    check_witness(&other, None).await;
    let mut missing = Verifier::start(&pins).await;
    trace
        .record(
            &mut missing,
            "restart_missing",
            Some(first),
            None,
            "missing",
            "non_allow",
        )
        .await;
    missing.stop().await;
    check_witness(&other, None).await;
    // Match V1 on both sides except for the witness's root schedule pin.
    // A generation mismatch alone must not explain this result.
    witness.restore("v1");
    let changed = sqlx::query(
        "UPDATE unified_witness_head SET root_schedule_commitment=? WHERE generation=1",
    )
    .bind([93u8; 32].as_slice())
    .execute(&other)
    .await
    .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    check_witness(&other, Some(first)).await;
    let mut invalid = Verifier::start(&pins).await;
    trace
        .record(
            &mut invalid,
            "restart_untrusted",
            Some(first),
            Some(first),
            "untrusted",
            "non_allow",
        )
        .await;
    invalid.stop().await;

    // Outside the trust assumption: a consistent rollback of BOTH stores.
    witness.restore("v1");
    check_witness(&other, Some(first)).await;
    check_source(&db, &f, first).await;
    let mut joint = Verifier::start(&pins).await;
    trace
        .record(
            &mut joint,
            "joint_rollback_control",
            Some(first),
            Some(first),
            "rolled_back",
            "allow",
        )
        .await;
    joint.stop().await;
    witness.restore("v2");
    source.restore("v2");
    check_source(&db, &f, second).await;
    check_witness(&other, Some(second)).await;
    let mut recovered = Verifier::start(&pins).await;
    trace
        .record(
            &mut recovered,
            "recovered",
            Some(second),
            Some(second),
            "present",
            "deny",
        )
        .await;
    recovered.stop().await;
    assert_ne!(
        trace.records[2]["verifier_pid"],
        trace.records[5]["verifier_pid"]
    );
    source.stop().await;
    witness.stop().await;
    source.finish();
    witness.finish();
    assert_eq!(trace.records.len(), 11);
    for row in trace.records {
        println!("CASE3A {row}");
    }
}
