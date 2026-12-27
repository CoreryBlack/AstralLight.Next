//! Real composite services. Traces synchronize injection only. The writer,
//! signed operations, exact holder set and witness determine the outcome.
use super::*;
use crate::snapshot::sdk_policy::payment_process::Payments;
use astral_common::unified_gateway::UNIFIED_GOVERNANCE_RECONCILE_PATH;
use reqwest::StatusCode;
use serde_json::Value;
use tokio::time::{sleep, timeout};
#[path = "sdk_faults/links.rs"]
mod links;
pub(super) use links::Links;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Mode {
    Normal,
    RevokeFirst,
    PaymentFirst,
    Staged,
    Window,
    Hold,
    CommitLost,
    HttpLost,
    BeforeCommit,
    AfterCommit,
}
impl Mode {
    pub(super) fn crash(self) -> bool {
        matches!(self, Self::BeforeCommit | Self::AfterCommit)
    }
}
#[path = "sdk_faults/takeover.rs"]
mod takeover;

pub(super) struct Scenario<'a> {
    pub links: &'a Links,
    pub evidence: &'a offline::Evidence<'a>,
    pub writer: &'a MySqlPool,
    pub payment: &'a Payments,
    pub client: &'a reqwest::Client,
    pub bases: [&'a str; 3],
    pub access: [&'a str; 3],
    pub secret: &'a str,
    pub nodes: [&'a Service; 3],
    pub temporary: &'a TemporaryFiles,
    pub batch: AuthorizationId,
    pub change: Value,
}

impl Scenario<'_> {
    fn observed(&self, n: usize, phase: &str) -> bool {
        std::fs::read_to_string(&self.nodes[n].log)
            .unwrap()
            .lines()
            .any(|line| {
                line.contains(phase)
                    && line.contains(&self.batch.to_string())
                    && line.contains(r#""completed":true"#)
            })
    }
    async fn wait(&self, phase: &str, nodes: &[usize]) {
        timeout(Duration::from_secs(35), async {
            while !nodes.iter().all(|i| self.observed(*i, phase)) {
                sleep(Duration::from_millis(20)).await
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "missing {phase} on {nodes:?} for {} {}",
                self.batch,
                self.nodes[0].diagnostics()
            )
        })
    }
    async fn pay(&self, n: usize, expected: &str) -> Value {
        let claims = verified_claims(self.access[n], self.secret);
        let boot = Uuid::parse_str(claims.issuer.strip_prefix("identity/").unwrap()).unwrap();
        let token = astral_common::unified_gateway::UnifiedAccessVerifier::new(
            &astral_common::config::JwtTokenProfile {
                secret: self.secret.to_owned(),
                issuer: format!("identity/{}", boot.simple()),
                audience: "gateway".into(),
                kid: "process-access".into(),
                ..Default::default()
            },
        )
        .unwrap()
        .verify(self.access[n])
        .unwrap()
        .claims()
        .token_id
        .to_string();
        self.payment
            .probe(self.writer, self.bases[n], self.access[n], &token, expected)
            .await
    }
    async fn submit(&self) {
        let reply = self
            .client
            .post(format!(
                "{}{}",
                self.bases[1], UNIFIED_GOVERNANCE_BATCH_PATH
            ))
            .bearer_auth(self.access[1])
            .json(&self.change)
            .send()
            .await
            .unwrap();
        assert_eq!(
            reply.status(),
            StatusCode::ACCEPTED,
            "{}",
            self.nodes[1].diagnostics()
        );
        let accepted: Value = reply.json().await.unwrap();
        assert_eq!(accepted["operationId"], self.batch.to_string());
        assert_eq!(accepted["state"], "LOCAL_APPLIED");
        assert_eq!(accepted["activation"], "PENDING");
        assert_eq!(accepted["restrictionInstalled"], true);
    }
    async fn lookup(&self, i: usize, request: &Value) -> reqwest::Response {
        self.client
            .post(format!(
                "{}{}",
                self.bases[i], UNIFIED_GOVERNANCE_RECONCILE_PATH
            ))
            .bearer_auth(self.access[i])
            .json(request)
            .send()
            .await
            .unwrap()
    }
    async fn staged(&self) {
        self.temporary.write("pause-before-recheck", b"");
        let revoke = async {
            timeout(Duration::from_secs(12), async {
                while !self.temporary.0.join("payment-staged").exists() {
                    sleep(Duration::from_millis(10)).await
                }
            })
            .await
            .expect("writer never staged");
            self.submit().await;
            self.wait("cut_install", &[0]).await;
            self.temporary.write("resume-recheck", b"");
        };
        let (_, observed) = tokio::join!(revoke, self.pay(0, "Unknown"));
        assert_eq!(
            std::fs::read_to_string(self.temporary.0.join("payment-staged")).unwrap(),
            observed["operation"]
        );
        println!(
            "ISSUE22_STAGED batch={} receiver_unchanged=true",
            self.batch
        );
    }
    // The independent business writer bounds both observations. It does
    // not order authorization. Only the signed generation evidence does.
    async fn writer_millis(&self) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT CAST(FLOOR(UNIX_TIMESTAMP(NOW(6))*1000) AS SIGNED)")
            .fetch_one(self.writer)
            .await
            .unwrap()
    }
    async fn align_second(&self) -> i64 {
        timeout(Duration::from_secs(3), async {
            loop {
                let t = self.writer_millis().await;
                if t % 1000 < 80 {
                    return t;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap()
    }
    async fn window(&self, local: bool) {
        let start = self.align_second().await;
        if local {
            self.temporary.write("assert-no-stage", b"");
        }
        self.links.hold(true);
        self.submit().await;
        // B has already closed its local scope. A has received neither
        // the priority notice nor the committed prefix from the broker.
        let observed = if local {
            self.pay(1, "Unknown").await
        } else {
            self.pay(0, "Applied").await
        };
        let end = self.writer_millis().await;
        assert_eq!(observed["before"], serde_json::json!([7, null, 0, 0, 0]));
        assert!(!self.observed(0, "priority_cut") && !self.observed(0, "cut_install"));
        assert!((0..3).all(|n| !self.observed(n, "t0_to_t1")));
        self.wait("priority_send", &[1]).await;
        assert!(!self.observed(0, "priority_received"));
        assert!(!self.observed(0, "cut_install"));
        assert!((0..3).all(|n| !self.observed(n, "t0_to_t1")));
        println!("NOTICE batch={} origin=B sent=true receiver=A received=false installed=false drained=false",self.batch);
        self.links.hold(false);
        self.wait("priority_received", &[0, 2]).await;
        self.wait("cut_install", &[0, 1, 2]).await;
        println!(
            "RECEIPT batch={} authenticated_receivers=2 installed=3",
            self.batch
        );
        if local {
            assert!(!self.temporary.0.join("unexpected-stage").exists());
            assert!(
                end >= start && start / 1000 == end / 1000,
                "writer observation crossed a second"
            );
        }
        println!(
            "WINDOW issuer={} from_ms={start} to_ms={end} batch={} operation={}",
            if local { "B" } else { "A" },
            self.batch,
            observed["operation"]
        );
    }
    async fn lost_commit(&self) {
        self.links.hold(true);
        let observed = self.pay(0, "CommittedWithoutReply").await;
        self.links.verify_lost().await;
        self.submit().await;
        self.wait("cut_install", &[0, 1, 2]).await;
        // The original SDK request is gone. A has no readback from the
        // writer and B must still report an unresolved original operation.
        for _ in 0..3 {
            let response = self.lookup(1, &self.change).await;
            match response.status() {
                StatusCode::SERVICE_UNAVAILABLE => {}
                StatusCode::OK => {
                    let pending: Value = response.json().await.unwrap();
                    assert_eq!(pending["batchId"], self.change["batchId"]);
                    assert_eq!(pending["state"], "LOCAL_BLOCKED");
                    assert!(
                        pending["blockedPosition"].is_null()
                            && pending["activatedPosition"].is_null()
                    );
                }
                other => panic!("unexpected receipt {other}"),
            }
            assert!((0..3).all(|n| !self.observed(n, "t0_to_t1")));
            sleep(Duration::from_millis(100)).await;
        }
        println!(
            "PENDING_DRAIN batch={} cut_installed=3 t1=false",
            self.batch
        );
        self.peer_observations(true, &observed).await;
        println!(
            "COMMIT_LOST batch={} operation={} blocked_until_readback=true",
            self.batch, observed["operation"]
        );
        self.links.hold(false);
    }
    async fn recover_http(&self) -> u64 {
        sleep(Duration::from_millis(1100)).await;
        let mut original = None;
        for i in [2, 0, 1] {
            let r = self.lookup(i, &self.change).await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "{}",
                self.nodes[i].diagnostics()
            );
            let mut receipt: Value = r.json().await.unwrap();
            assert_eq!(receipt["state"], "COMPLETED");
            assert_eq!(receipt["batchId"], self.change["batchId"]);
            receipt.as_object_mut().unwrap().remove("auditId");
            if let Some(first) = &original {
                assert_eq!(&receipt, first);
            }
            original = Some(receipt);
        }
        let mut different = self.change.clone();
        different["changes"][0]["action"]["confirmation"]["confirmationId"] =
            serde_json::json!(id());
        assert_eq!(
            self.lookup(2, &different).await.status(),
            StatusCode::CONFLICT
        );
        let pos = original.unwrap()["activatedPosition"].as_u64().unwrap();
        println!(
            "HTTP_LOST batch={} identical_receipts=3 activation={pos}",
            self.batch
        );
        pos
    }
    pub(super) async fn run(self) {
        let offline = env::var("ASTRAL_SDK_OFFLINE").as_deref() == Ok("1");
        if offline {
            offline::wait_database(false).await;
        }
        let aligned = if matches!(self.links.mode, Mode::PaymentFirst | Mode::RevokeFirst) {
            Some(self.align_second().await)
        } else {
            None
        };
        match self.links.mode {
            Mode::RevokeFirst => {
                self.temporary.write("assert-no-stage", b"");
                self.submit().await;
            }
            Mode::Normal | Mode::PaymentFirst => {
                self.pay(0, "Applied").await;
                self.submit().await;
            }
            Mode::Window => self.window(false).await,
            Mode::Hold => self.window(true).await,
            Mode::Staged => self.staged().await,
            Mode::CommitLost => self.lost_commit().await,
            Mode::BeforeCommit | Mode::AfterCommit => {
                self.crash().await;
                if offline {
                    offline::wait_database(true).await;
                }
                return;
            }
            Mode::HttpLost => {
                links::lose_http(self.client, self.bases[1], self.access[1], &self.change).await
            }
        }
        self.wait("t1_to_t2", &[0, 1, 2]).await;
        let recovered = if self.links.mode == Mode::HttpLost {
            Some(self.recover_http().await)
        } else {
            None
        };
        let denied = self.pay(0, "Denied").await;
        if let Some(start) = aligned {
            let end = self.writer_millis().await;
            assert!(
                end >= start && end / 1000 == start / 1000,
                "ordered case crossed a second: {start}..{end}"
            );
            println!(
                "SAME_SECOND order={:?} from_ms={start} to_ms={end}",
                self.links.mode
            );
        }
        assert!(!self.temporary.0.join("unexpected-stage").exists());
        for i in 0..3 {
            let response = self
                .client
                .get(format!("{}{}", self.bases[i], UNIFIED_SELF_CONTEXT_PATH))
                .bearer_auth(self.access[i])
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{}",
                self.nodes[i].diagnostics()
            );
        }
        if offline {
            offline::wait_database(true).await;
        }
        let audit = denied["audit"].as_str().unwrap().parse().unwrap();
        let committed = matches!(
            self.links.mode,
            Mode::Normal | Mode::PaymentFirst | Mode::Window | Mode::CommitLost
        );
        let effect = if committed {
            use sha2::{Digest, Sha256};
            let (operation,request):(Vec<u8>,Vec<u8>)=sqlx::query_as(
                "SELECT l.operation_digest,l.request_digest FROM unified_auth_sdk_business_operation l JOIN unified_rehearsal_sdk_business_audit a ON l.operation_id=a.operation_id AND l.result_digest=a.result_digest")
                .fetch_one(self.writer).await.unwrap();
            let key = Sha256::new()
                .chain_update(b"astral/sdk/effect/v1")
                .chain_update(operation)
                .chain_update(request)
                .finalize();
            Some(AuthorizationId::from_bytes(key[..16].try_into().unwrap()))
        } else {
            None
        };
        let boots = self.access.map(|token| issuer_boot(token, self.secret));
        let pos = self
            .evidence
            .verify_payment(
                self.batch,
                audit,
                self.links.mode,
                effect,
                boots.into_iter().collect(),
                boots[0],
            )
            .await;
        if let Some(expected) = recovered {
            assert_eq!(pos, expected)
        }
    }
}
