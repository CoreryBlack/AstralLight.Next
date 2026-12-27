//! Each fresh process gets the same pins and signed request over stdin.
//! The driver never sends an expected version, decision or probe name.
use super::*;
use astral_db::unified_rollback_request_guard::UnifiedRollbackRequestGuard;
use astral_db::unified_rollback_roots::RootKeySchedule;
use astral_db::unified_rollback_source::RollbackSourceWriter;
use astral_db::unified_rollback_witness::IndependentRollbackWitness;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, process::Stdio};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdout, Command},
};

#[derive(Serialize, Deserialize)]
pub(super) struct Anchor {
    id: AuthorizationId,
    pub artifact: [u8; 32],
    approval: [u8; 32],
    evidence: Vec<u8>,
    time: i64,
}

impl From<&PublicationBootstrapAnchor> for Anchor {
    fn from(a: &PublicationBootstrapAnchor) -> Self {
        Self {
            id: a.bootstrap_id(),
            artifact: a.boundary().artifact_hash,
            approval: *a.approval_digest(),
            evidence: a.evidence_reference().to_vec(),
            time: a.created_at(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Pins {
    pub source: (PathBuf, AuthorizationId),
    pub witness: (PathBuf, AuthorizationId),
    pub root: [u8; 32],
    pub registry: (NonZeroU64, [u8; 32]),
    pub tenant: AuthorizationId,
    pub card: AuthorizationId,
    pub rule_set: AuthorizationId,
    pub anchors: Vec<Anchor>,
    pub headers: Vec<(String, String)>,
}

impl Pins {
    pub(super) fn service(&self, db: MySqlPool) -> UnifiedBootstrapSelfAuthority {
        let anchors = self
            .anchors
            .iter()
            .zip([
                (PublicationScopeKind::CardBindings, self.card),
                (PublicationScopeKind::SharedRuleSet, self.rule_set),
            ])
            .map(|(anchor, (kind, aggregate_id))| {
                PublicationBootstrapAnchor::prepare(
                    PublicationScope {
                        kind,
                        tenant_id: self.tenant,
                        aggregate_id,
                    },
                    anchor.id,
                    anchor.artifact,
                    anchor.approval,
                    anchor.evidence.clone(),
                    anchor.time,
                )
                .unwrap()
            })
            .collect();
        UnifiedBootstrapSelfAuthority::new(
            db,
            UnifiedBootstrapAuthorityConfig {
                database: UnifiedDatabaseAuthority::new(self.source.1, "case3a".into()).unwrap(),
                gateway_secret: vec![42; 32],
                signing_seed: [43; 32],
                route: UnifiedBootstrapSelfRoute::new(
                    "trustgraph".into(),
                    "/main/api/v1/test".into(),
                    "rule_set".into(),
                    "read".into(),
                )
                .unwrap(),
                registry_generation: self.registry.0,
                registry_hash: self.registry.1,
                anchors,
                limits: UnifiedSnapshotLimits {
                    max_revisions: 8,
                    max_batches: 8,
                    max_events: 8,
                    max_batch_items: 16,
                    ..limits()
                },
                max_gateway_skew_ms: 60_000,
            },
        )
        .unwrap()
    }
}

pub(super) async fn serve() {
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let pins: Pins = serde_json::from_str(&input.next_line().await.unwrap().unwrap()).unwrap();
    let source = UnifiedDatabaseAuthority::new(pins.source.1, "case3a".into()).unwrap();
    let witness = UnifiedDatabaseAuthority::new(pins.witness.1, "case3a".into()).unwrap();
    assert_ne!(source.server_id(), witness.server_id());
    let roots =
        RootKeySchedule::single_root(source.fingerprint(), witness.fingerprint(), pins.root)
            .unwrap();
    let db = sandbox::pool(&pins.source.0);
    let other = sandbox::pool(&pins.witness.0);
    let timeout = Duration::from_secs(3);
    let source_reader =
        RollbackSourceWriter::new_with_root_schedule(source.clone(), roots.clone(), timeout)
            .unwrap();
    let witness_reader = IndependentRollbackWitness::new_with_root_schedule(
        other.clone(),
        witness.clone(),
        &source,
        roots.clone(),
        timeout,
    )
    .unwrap();
    let guard =
        UnifiedRollbackRequestGuard::new(db.clone(), source, other, witness, roots, timeout)
            .unwrap();
    let service = pins.service(db.clone());
    let engine = service.policy_engine().unwrap();
    let mut headers = axum::http::HeaderMap::new();
    for (k, v) in pins.headers {
        headers.append(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    let observed = ObservedGatewayRequest {
        audience: "trustgraph",
        method: "GET",
        path_and_query: "/main/api/v1/test",
        body: b"",
        operation_id: None,
    };
    while let Some(line) = input.next_line().await.unwrap() {
        assert_eq!(line, "probe");
        let bound = service.bind(&headers, &observed).unwrap();
        let request = bound.policy_request(id(), CAPTURE_DEADLINE).unwrap();
        // Exercise the production checks in TrustGraph order. No policy evaluation
        // is possible on a failed precheck. Never promote guard success to ALLOW.
        let result = match guard.check().await {
            Err(e) => {
                json!({"decision":"non_allow","reason":format!("precheck_{e:?}"),"evaluated":false})
            }
            Ok(()) => {
                let decision = engine.evaluate(&request, &bound).await;
                guard.check().await.expect("postcheck failed");
                match decision {
                    UnifiedPolicyDecision::Allow { .. } => {
                        json!({"decision":"allow","reason":"matching_allow","evaluated":true})
                    }
                    UnifiedPolicyDecision::Deny {
                        reason, audit_id, ..
                    } => {
                        let count: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*) FROM unified_auth_deny_audit
                             WHERE audit_id=? AND tenant_id=? AND resource_type='rule_set' AND action_code='read'",
                        )
                        .bind(audit_id.as_bytes().as_slice())
                        .bind(pins.tenant.as_bytes().as_slice())
                        .fetch_one(&db).await.unwrap();
                        assert_eq!(count, 1);
                        json!({"decision":"deny","reason":format!("{reason:?}"),"audit_id":audit_id,"evaluated":true})
                    }
                    UnifiedPolicyDecision::WithheldDeny { cause, intent } => {
                        panic!(
                            "denial lacks delivery proof for {} ({cause:?})",
                            intent.audit_id
                        )
                    }
                    UnifiedPolicyDecision::Pending { reason } => {
                        panic!("unexpected policy result: {reason:?}")
                    }
                }
            }
        };
        let mut result = result;
        // Separate diagnostics after the decision while the driver holds the
        // fixture still. These are never used to authorize a request.
        result["source_read"] = match db.begin().await {
            Ok(mut tx) => {
                let observed = source_reader.observe_in_transaction(&mut tx).await.unwrap();
                tx.rollback().await.unwrap();
                status(observed.checkpoint)
            }
            Err(_) => Value::Null,
        };
        result["witness_read"] = match witness_reader.observe_head().await {
            Ok(head) => {
                assert!(head.pending_operation.is_none());
                status(head.checkpoint)
            }
            Err(err) => json!(format!("{err:?}")),
        };
        result["request"] = json!(hex::encode(request.request_digest()));
        result["pid"] = json!(std::process::id());
        println!("\nCASE3A_RESULT {result}");
    }
}

pub(super) struct Verifier {
    child: Child,
    output: Lines<BufReader<ChildStdout>>,
}

impl Verifier {
    pub(super) async fn start(pins: &Pins) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "snapshot::case_3a::status_rollback",
                "--nocapture",
            ])
            .env_clear()
            .env("CASE3A_WORKER", "verifier")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut bytes = serde_json::to_vec(pins).unwrap();
        bytes.push(b'\n');
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&bytes)
            .await
            .unwrap();
        Self { child, output }
    }
    pub(super) async fn probe(&mut self) -> serde_json::Value {
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"probe\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(12), async {
            while let Some(line) = self.output.next_line().await.unwrap() {
                if let Some(data) = line.strip_prefix("CASE3A_RESULT ") {
                    let result: serde_json::Value = serde_json::from_str(data).unwrap();
                    assert_eq!(result["pid"], self.child.id().unwrap());
                    return result;
                }
            }
            panic!("verifier exited without a decision")
        })
        .await
        .expect("verifier timed out")
    }
    pub(super) async fn stop(mut self) {
        drop(self.child.stdin.take());
        assert!(
            tokio::time::timeout(Duration::from_secs(5), self.child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
}
