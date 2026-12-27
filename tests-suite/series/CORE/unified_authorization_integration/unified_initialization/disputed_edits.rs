//! Observe both concurrent OPENs and verify their final disposition.
use super::*;
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::collections::BTreeSet;
fn remember(ids: &mut BTreeSet<AuthorizationId>, value: &Value) {
    let id = serde_json::from_value(value["auditId"].clone()).expect("missing audit id");
    assert!(ids.insert(id), "reused read audit {id}");
}

pub(super) fn edit(set: AuthorizationId, head: &Value, label: &str) -> Value {
    let rules = json!({"rules":[{"ruleId":label,"effect":"DENY","resource":"rule_set","action":"read","ownerScope":"all"}]});
    json!({"schemaVersion":1,"batchId":id(),"targetTenantId":head["tenantId"],
        "changes":[{"operationId":id(),"messageId":id(),"expectedRuleSet":{
            "ruleSetId":set,"generation":head["generation"],"currentVersion":head["version"],"currentHash":head["hash"]},
            "expectedBindingSet":null,"action":{"kind":"REPLACE_RULE_SET_VERSION",
                "ruleSetId":set,"version":"v2","content":rules.to_string(),
                "confirmation":{"confirmationId":id(),"affectedScope":"tenant"}}}]})
}
async fn visible(client: &reqwest::Client, url: &str, access: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(15), async {
        for _ in 0..80 {
            let response = client.get(url).bearer_auth(access).send().await.unwrap();
            if response.status() == StatusCode::SERVICE_UNAVAILABLE {
                tokio::time::sleep(Duration::from_millis(150)).await;
                continue;
            }
            assert_eq!(response.status(), StatusCode::OK);
            return response.json().await.unwrap();
        }
        panic!("view stayed closed")
    })
    .await
    .unwrap()
}

pub(super) async fn run(
    pool: &MySqlPool,
    client: &reqwest::Client,
    bases: [&str; 2],
    access: [&str; 2],
    spec: &UnifiedInitialSpec,
    nodes: [&Service; 2],
) {
    let mut ids = BTreeSet::new();
    let set = id();
    composite_business::create_once(client,bases[0],access[0],UNIFIED_RULE_SET_CREATION_PATH,
        UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,json!({"schemaVersion":1,"operationId":id(),"ruleSetId":set,
            "version":"v1","content":r#"{"rules":[]}"#,"changeConfirmationId":id(),"affectedScope":"tenant"}),nodes[0]).await;
    let detail = format!("{}/main/api/v1/rule-sets/{set}", bases[1]);
    let head = visible(client, &detail, access[1]).await;
    assert_eq!(head["tenantId"], spec.tenant_id.to_string());
    let left = edit(set, &head, "first");
    let right = edit(set, &head, "second");
    let send = |n: usize, p: &Value| {
        client
            .post(format!("{}{}", bases[n], UNIFIED_GOVERNANCE_BATCH_PATH))
            .bearer_auth(access[n])
            .json(p)
            .send()
    };
    let lookup = |n: usize, p: &Value| {
        client
            .post(format!("{}{}", bases[n], UNIFIED_GOVERNANCE_RECONCILE_PATH))
            .bearer_auth(access[n])
            .json(p)
            .send()
    };
    // Observe the local installation of each committed OPEN on one replica.
    // The trace is only a rendezvous signal. The HTTP receipts, publication
    // archive and resulting content below independently establish the outcome.
    let mut events = tokio::fs::File::open(&nodes[0].log).await.unwrap();
    use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
    events.seek(std::io::SeekFrom::End(0)).await.unwrap();
    let mut events = BufReader::new(events);
    let (one, two, ()) = tokio::join!(send(0, &left), send(1, &right), async {
        let opened = tokio::time::timeout(Duration::from_secs(22), async {
            let mut installed = [false; 2];
            let mut line = String::new();
            while !installed.iter().all(|&seen| seen) {
                if events.read_line(&mut line).await.unwrap() == 0 {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
                if !line.ends_with('\n') {
                    continue;
                }
                if let Ok(event) = serde_json::from_str::<Value>(&line) {
                    let fields = &event["fields"];
                    if event["target"] == "astral::generation_phase"
                        && fields["phase"] == "cut_install"
                        && fields["completed"] == true
                    {
                        for (i, draft) in [&left, &right].into_iter().enumerate() {
                            installed[i] |= fields["operation"].is_string()
                                && fields["operation"] == draft["batchId"];
                        }
                    }
                }
                line.clear();
            }
        })
        .await;

        opened.expect("both drafts must reach OPEN")
    });
    for (i, response) in [one, two].into_iter().enumerate() {
        let response = response.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::ACCEPTED,
            "{}",
            nodes[i].diagnostics()
        );
        let local = response.json::<Value>().await.unwrap();
        assert_eq!(local["operationId"], [&left, &right][i]["batchId"]);
        assert_eq!(local["state"], "LOCAL_APPLIED");
        assert_eq!(local["activation"], "PENDING");
        assert_eq!(local["restrictionInstalled"], true);
    }
    tokio::time::timeout(Duration::from_secs(20), async {
        for (index, draft) in [(0, &left), (1, &right)] {
            loop {
                let r = lookup(index, draft).await.unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                let value: Value = r.json().await.unwrap();
                remember(&mut ids, &value);
                assert_eq!(value["batchId"], draft["batchId"]);
                assert!(value["decisionIndex"].is_null() && value["activatedPosition"].is_null());
                if value["state"] == "REVIEW_REQUIRED" {
                    break;
                }
                assert!(matches!(
                    value["state"].as_str(),
                    Some("LOCAL_BLOCKED" | "GLOBALLY_BLOCKED" | "PUBLICATION_BARRIER")
                ));
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await
    .expect("no disputed review reached");
    let blocked_receipt = lookup(1, &right).await.unwrap();
    assert_eq!(
        blocked_receipt.status(),
        StatusCode::OK,
        "{}",
        nodes[1].diagnostics()
    );
    let blocked_receipt = blocked_receipt.json::<Value>().await.unwrap();
    remember(&mut ids, &blocked_receipt);
    assert_eq!(blocked_receipt["batchId"], right["batchId"]);
    assert!(blocked_receipt["openedPosition"].is_u64());
    assert_eq!(blocked_receipt["state"], "REVIEW_REQUIRED");
    assert_eq!(blocked_receipt["globallyBlocked"], true);
    assert!(blocked_receipt["decisionIndex"].is_null());
    let repeated = send(0, &left).await.unwrap();
    assert_eq!(
        repeated.status(),
        StatusCode::OK,
        "{}",
        nodes[0].diagnostics()
    );
    let before = repeated.json::<Value>().await.unwrap();
    remember(&mut ids, &before);
    assert_eq!(before["batchId"], left["batchId"]);
    assert!(before["openedPosition"].is_u64());
    assert!(before["decisionIndex"].is_null());
    assert_eq!(before["state"], "REVIEW_REQUIRED");
    let mut mismatch = left.clone();
    mismatch["changes"][0]["action"]["content"] = right["changes"][0]["action"]["content"].clone();
    let conflict = send(0, &mismatch).await.unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    remember(&mut ids, &conflict.json().await.unwrap());
    for pending in [&before, &blocked_receipt] {
        assert!(pending["finalizedPosition"].is_null() && pending["activatedPosition"].is_null());
        assert!(pending["installationProof"].is_null() && pending["publicationId"].is_null());
    }
    let blocked = client
        .get(&detail)
        .bearer_auth(access[1])
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
    let url = format!(
        "{detail}?view=conflict&candidate={}",
        left["batchId"].as_str().unwrap()
    );
    let view = visible(client, &url, access[1]).await;
    remember(&mut ids, &view);
    assert_eq!(view["current"]["hash"], head["hash"]);
    assert_eq!(view["candidate"]["diff"]["added"], json!(["first"]));
    assert_eq!(view["releaseIds"].as_array().unwrap().len(), 2);
    let selected = view["submissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["operationId"] == left["batchId"])
        .unwrap();
    let mut resolved = edit(set, &head, "first");
    resolved["editConfirmation"] = json!({"chosenDigest":selected["chosenDigest"],"resolution":{
        "candidateSetDigest":view["candidateSetDigest"],"conflictEpoch":view["conflictEpoch"],
        "releaseIds":view["releaseIds"]}});
    let accepted = send(0, &resolved).await.unwrap();
    assert_eq!(
        accepted.status(),
        StatusCode::ACCEPTED,
        "{} {}",
        nodes[0].diagnostics(),
        nodes[1].diagnostics()
    );
    let acknowledgement: Value = accepted.json().await.unwrap();
    assert_eq!(acknowledgement["operationId"], resolved["batchId"]);
    assert_eq!(acknowledgement["state"], "LOCAL_APPLIED");
    assert_eq!(acknowledgement["activation"], "PENDING");
    // A 202 proves only local registration. Require the same batch to reach activation
    // before measuring the secondary's visibility. Never resubmit on timeout.
    let activation = tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            let response = lookup(0, &resolved).await.unwrap();
            match response.status() {
                StatusCode::OK => {
                    let receipt: Value = response.json().await.unwrap();
                    remember(&mut ids, &receipt);
                    assert_eq!(receipt["batchId"], resolved["batchId"]);
                    if receipt["state"] == "COMPLETED" {
                        assert_eq!(receipt["reconciliationRequired"], false);
                        break receipt["activatedPosition"].as_u64().unwrap();
                    }
                    // Local acceptance may precede even the first OPEN.
                    // Check the required proof at each observed phase.
                    assert_eq!(receipt["reconciliationRequired"], true);
                    assert!(receipt["openedPosition"].is_u64());
                    match receipt["state"].as_str().unwrap() {
                        "LOCAL_BLOCKED"
                        | "PUBLICATION_BARRIER"
                        | "GLOBALLY_BLOCKED"
                        | "CONDITIONAL" => {
                            assert!(receipt["finalizedPosition"].is_null());
                            assert!(receipt["installationProof"].is_null());
                        }
                        "DECIDED_PENDING_INSTALLATION" => {
                            assert!(receipt["finalizedPosition"].is_u64());
                            assert!(receipt["installationProof"].is_null());
                        }
                        "COMMITTED_PENDING_APPLICATION" => {
                            assert!(receipt["finalizedPosition"].is_u64());
                            assert_eq!(receipt["installationProof"].as_str().unwrap().len(), 64);
                        }
                        other => panic!("unexpected resolution phase {other}"),
                    }
                    assert!(receipt["activatedPosition"].is_null());
                }
                StatusCode::SERVICE_UNAVAILABLE => {}
                status => panic!("unexpected resolution receipt status {status}"),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("committed resolution did not activate");
    let after = visible(client, &detail, access[1]).await;
    assert_eq!(after["generation"], 2);
    assert_eq!(after["content"], left["changes"][0]["action"]["content"]);
    for (n, item, prior, state) in [
        (0, &left, &before, "SATISFIED"),
        (1, &right, &blocked_receipt, "SUPERSEDED"),
    ] {
        let response = lookup(n, item).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            nodes[n].diagnostics()
        );
        let outcome = response.json::<Value>().await.unwrap();
        remember(&mut ids, &outcome);
        assert_eq!(outcome["state"], state);
        assert_eq!(outcome["publicationId"], resolved["batchId"]);
        assert_eq!(outcome["proposalDigest"], prior["proposalDigest"]);
        assert!(outcome["decisionIndex"].is_null());
        assert_eq!(outcome["activatedPosition"], activation);
        assert_eq!(outcome["globallyBlocked"], false);
        assert_eq!(outcome["reconciliationRequired"], false);
    }
    // Simulate a lost activation response on the original submitting session.
    // A fresh gateway clock must not change the already signed action time.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut signed = None;
    for response in [
        lookup(0, &resolved).await.unwrap(),
        send(0, &resolved).await.unwrap(),
    ] {
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            nodes[0].diagnostics()
        );
        let outcome = response.json::<Value>().await.unwrap();
        remember(&mut ids, &outcome);
        assert_eq!(outcome["state"], "COMPLETED");
        assert_eq!(outcome["batchId"], resolved["batchId"]);
        assert_eq!(outcome["operationCount"], 1);
        assert!(outcome["committedAt"].as_i64().unwrap() > 0);
        for key in [
            "admissionDigest",
            "scopeDigest",
            "batchDigest",
            "proposalDigest",
            "installationProof",
        ] {
            let bytes = hex::decode(outcome[key].as_str().unwrap()).unwrap();
            assert_eq!(bytes.len(), 32);
            assert_ne!(bytes, [0u8; 32]);
        }
        assert!(
            outcome["activatedPosition"].as_u64().unwrap()
                > outcome["decisionIndex"].as_u64().unwrap()
        );
        let mut fields = outcome;
        fields.as_object_mut().unwrap().remove("auditId");
        if let Some(ref first) = signed {
            assert_eq!(&fields, first)
        }
        signed = Some(fields);
    }
    let operation: AuthorizationId = serde_json::from_value(resolved["batchId"].clone()).unwrap();
    let drafts: Vec<AuthorizationId> = [&left, &right]
        .into_iter()
        .map(|v| serde_json::from_value(v["batchId"].clone()).unwrap())
        .collect();
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let active:Vec<(Vec<u8>,u64)>=sqlx::query_as("SELECT operation_id, control_position FROM unified_auth_generation_archive WHERE operation_id IN (?,?,?) AND phase='ACTIVATED'")
                .bind(operation.as_bytes().as_slice()).bind(drafts[0].as_bytes().as_slice()).bind(drafts[1].as_bytes().as_slice()).fetch_all(pool).await.unwrap();
            if !active.is_empty(){assert_eq!(active,[(operation.as_bytes().to_vec(),activation)]);}
            // Each poll has its own sensitive read. Compare exact response IDs
            // and one-to-one archive mappings, including the mismatched POST.
            let rows:Vec<(Vec<u8>,Option<Vec<u8>>)>=sqlx::query_as(
                "SELECT a.audit_id, f.message_id FROM unified_auth_sensitive_read_audit a LEFT JOIN unified_auth_generation_archive f ON f.operation_id=a.audit_id AND f.phase='READ_ATTEMPT' WHERE a.target_id=?")
                .bind(set.as_bytes().as_slice()).fetch_all(pool).await.unwrap();
            let mut actual=BTreeSet::new();
            let mut frames=BTreeSet::new();
            for (key,frame) in rows {
                let id=AuthorizationId::from_bytes(key.try_into().unwrap());
                assert!(ids.contains(&id) && actual.insert(id),"unexpected or duplicate read {id}");
                if let Some(msg)=frame {assert!(frames.insert(msg));}
            }
            if !active.is_empty() && actual==ids && frames.len()==ids.len(){
                println!("DISPUTE winner={operation} activated={activation} satisfied=1 superseded=1 receipts={} frames={}",ids.len(),frames.len());
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }).await.expect("missing activation or linked review audit");
}
