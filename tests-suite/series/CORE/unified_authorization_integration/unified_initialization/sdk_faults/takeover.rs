use super::*;
impl Scenario<'_> {
    async fn marker(&self, name: &str) -> Vec<u8> {
        let path = self.temporary.0.join(name);
        timeout(Duration::from_secs(48), async {
            loop {
                if let Ok(bytes) = std::fs::read(&path) {
                    return bytes;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "missing {name} {} {} {}",
                self.nodes[0].diagnostics(),
                self.nodes[1].diagnostics(),
                self.nodes[2].diagnostics()
            )
        })
    }
    pub(super) async fn peer_observations(&self, committed: bool, observed: &Value) {
        let wire_bytes = self.marker("intent-wire").await;
        let wire: Value = serde_json::from_slice(&wire_bytes).unwrap();
        let binding = &wire["payload"]["payload"]["Effect"]["dispatch"];
        assert_eq!(binding["operation"], observed["operation"]);
        if self.links.mode == Mode::BeforeCommit {
            self.temporary.write("offline-reviewer", b"");
        }
        self.temporary.write("request-review", b"");
        let mut results = Vec::new();
        for peer in ["composite-b", "composite-c"] {
            let observation: Value =
                serde_json::from_slice(&self.marker(&format!("review-{peer}")).await).unwrap();
            results.push(observation);
        }
        let snapshots: Vec<astral_generation::accountability::Snapshot> =
            serde_json::from_slice(&self.marker("journal").await).unwrap();
        assert_eq!(snapshots.len(), 12);
        let final_snapshot: astral_generation::accountability::Snapshot =
            serde_json::from_slice(&self.marker("journal-final").await).unwrap();
        assert_eq!(snapshots.last(), Some(&final_snapshot));
        let mut wins = 0;
        for node in ["composite-b", "composite-c"] {
            let vote: Value =
                serde_json::from_slice(&self.marker(&format!("accepted-{node}")).await).unwrap();
            assert_eq!(vote["head"], serde_json::json!(snapshots[4].head));
            wins += usize::from(vote["accepted"].as_bool().unwrap());
        }
        assert_eq!(wins, 1);
        let mut prev = [0; 32];
        for snapshot in &snapshots {
            assert_eq!(snapshot.last.previous, prev);
            prev = snapshot.head;
        }
        println!(
            "INCIDENT {}",
            serde_json::json!({"operation":observed["operation"],"snapshots":snapshots,"winners":wins,"old_holder_rejected":true,"agreement":2,"technical_hold":true})
        );
        let r = &results[0]["result"];
        assert_ne!(results[0]["reader"], results[1]["reader"]);
        assert_eq!(r, &results[1]["result"]);
        assert_eq!(r["committed"], committed);
        let signed_message = String::from_utf8(self.marker("intent-id").await).unwrap();
        assert_eq!(
            serde_json::json!(hex::decode(&signed_message).unwrap()),
            r["message"]
        );
        self.evidence.dispatch(&signed_message, &wire_bytes);
        assert!(results.iter().any(|o| o["reader"] == r["by"]));
        assert_eq!(
            r["owner"]["boot"],
            issuer_boot(self.access[0], self.secret).to_string()
        );
        assert!(r["position"].as_u64().unwrap() > 0);
        assert!((0..3).all(|n| !self.observed(n, "t0_to_t1")));
        let state = crate::snapshot::sdk_policy::payment_process::state(self.writer).await;
        assert_eq!(serde_json::to_value(state).unwrap(), observed["after"]);
        println!(
            "TAKEOVER {}",
            serde_json::json!({"batch":self.batch,"operation":observed["operation"],"fault":format!("{:?}",self.links.mode),"before":observed["before"],"after":observed["after"],"observations":results,"t1":false,"tampered_rejected":true})
        );
    }
    pub(super) async fn crash(&self) {
        let post = self.links.mode == Mode::AfterCommit;
        self.links.hold(true);
        let interrupt = async {
            self.links.intercepted().await;
            self.marker("intent-wire").await;
            self.submit().await;
            self.wait("cut_install", &[0, 1, 2]).await;
            assert!((0..3).all(|n| !self.observed(n, "t0_to_t1")));
            let pid = i32::try_from(self.nodes[0].child.id().unwrap()).unwrap();
            assert!(pid > 1);
            // Parent retains the Child and verifies wait status before success.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        };
        let (_, observed) = tokio::join!(
            interrupt,
            self.pay(
                0,
                if post {
                    "CommittedWithoutReply"
                } else {
                    "Unknown"
                }
            )
        );
        self.temporary.write("restart-allowed", b"");
        self.peer_observations(post, &observed).await;
        self.marker("replacement-rejected").await;
        assert!((0..3).all(|n| !self.observed(n, "t0_to_t1")));
        let state = crate::snapshot::sdk_policy::payment_process::state(self.writer).await;
        assert_eq!(serde_json::to_value(state).unwrap(), observed["after"]);
        println!(
            "CRASH batch={} writer_ok={} target=A signal=SIGKILL absent_holder_blocks_t1=true",
            self.batch, post
        );
    }
}
