//! Both isolated MySQL services must actually be unreachable at the HTTP
//! boundaries. The operator controls only the run's two database containers.
use super::*;
use astral_common::unified_login_transport::{
    UNIFIED_CREDENTIAL_RECONCILE_PATH, UNIFIED_CREDENTIAL_REVOCATION_PATH, UNIFIED_REFRESH_PATH,
    UNIFIED_SESSION_RECONCILE_PATH, UNIFIED_SWITCH_PATH,
};
use reqwest::StatusCode;
use serde_json::{json, Value};
async fn reachable(name: &str) -> bool {
    use sqlx::Connection;
    let url = env::var(name).unwrap();
    matches!(
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut c = sqlx::MySqlConnection::connect(&url).await?;
            c.ping().await
        })
        .await,
        Ok(Ok(()))
    )
}
async fn databases() -> (bool, bool) {
    tokio::join!(
        reachable("ASTRAL_UNIFIED_TEST_DATABASE_URL"),
        reachable("ASTRAL_WITNESS_TEST_DATABASE_URL")
    )
}
pub(super) async fn wait_database(up: bool) {
    assert_eq!(databases().await, (!up, !up));
    eprintln!("ISOLATED_DATABASE_SWITCH requested_up={up}");
    for _ in 0..180 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if databases().await == (up, up) {
            eprintln!("ISOLATED_DATABASE_SWITCH confirmed_up={up}");
            return;
        }
    }
    panic!("test database transition timed out")
}
use astral_generation::{archive::VerifiedFact, Roster};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Outage {
    card: AuthorizationId,
    set: AuthorizationId,
    hash: Value,
    principal: Value,
    operations: BTreeSet<AuthorizationId>,
}

pub(super) async fn verify_archive(
    pool: &MySqlPool,
    expected: BTreeSet<AuthorizationId>,
    membership: &Value,
    fingerprint: [u8; 32],
) {
    use astral_types::unified_authorization::{FenceMember, FenceMembership};
    use sqlx::Row;
    let members: Vec<FenceMember> = serde_json::from_value(membership["members"].clone()).unwrap();
    let pins = FenceMembership::prepare(
        serde_json::from_value(membership["clusterId"].clone()).unwrap(),
        fingerprint,
        serde_json::from_value(membership["membershipGeneration"].clone()).unwrap(),
        members,
    )
    .unwrap();
    let roster = Roster::from_membership(&pins);
    let witness = sqlx::MySqlPool::connect(&env::var("ASTRAL_WITNESS_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    assert_eq!(expected.len(), 10);
    for _ in 0..180 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let rows=sqlx::query("SELECT cluster_id,message_id,operation_id,proposal,CAST(phase AS CHAR) AS phase,control_position,part_no,content_digest,signed_frame FROM unified_auth_generation_archive ORDER BY operation_id,part_no")
            .fetch_all(pool).await.unwrap();
        let audit: i64 = sqlx::query_scalar(
            "SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_sensitive_read_audit",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if audit < 3 {
            continue;
        }
        let mut facts = BTreeMap::new();
        let mut activations = BTreeSet::new();
        let mut attestations = BTreeSet::new();
        let mut read_count = 0;
        let mut issued = 0;
        let mut discovery = 0;
        for row in rows {
            let msg = row.get::<Vec<u8>, _>("message_id");
            let fact =
                VerifiedFact::verify(&roster, &hex::encode(&msg), row.get("signed_frame")).unwrap();
            assert_eq!(row.get::<&[u8], _>("cluster_id"), fact.cluster);
            assert_eq!(
                row.get::<&[u8], _>("operation_id"),
                fact.operation.as_bytes()
            );
            assert_eq!(row.get::<&[u8], _>("proposal"), fact.proposal);
            assert_eq!(row.get::<String, _>("phase"), fact.phase);
            assert_eq!(row.get::<u64, _>("control_position"), fact.position);
            assert_eq!(row.get::<u32, _>("part_no"), fact.part);
            assert_eq!(row.get::<&[u8], _>("content_digest"), fact.digest);
            attestations.insert((
                msg,
                fact.operation.as_bytes().to_vec(),
                fact.digest.to_vec(),
            ));
            match fact.phase {
                "ACTIVATED" => assert!(activations.insert(fact.operation)),
                "READ_ATTEMPT" => read_count += 1,
                "ISSUED" => issued += 1,
                "CARD_OPTIONS" => discovery += 1,
                _ => {}
            }
            facts
                .entry(fact.operation)
                .or_insert_with(Vec::new)
                .push(fact);
        }
        if activations != expected || audit != read_count || issued < 6 || discovery < 1 {
            continue;
        }
        let attest: Vec<(Vec<u8>,Vec<u8>,Vec<u8>)> = sqlx::query_as(
            "SELECT message_id,operation_id,content_digest FROM unified_auth_generation_witness WHERE cluster_id=?"
        ).bind(pins.digest().as_slice()).fetch_all(&witness).await.unwrap();
        if attestations != attest.into_iter().collect() {
            continue;
        }
        let mut complete = 0;
        for op in &expected {
            let events = &facts[op];
            let phase = |label: &str| events.iter().find(|f| f.phase == label);
            let (Some(intent), Some(open), Some(decision), Some(active)) = (
                phase("INTENT_RECORDED"),
                phase("OPENED"),
                phase("DECIDED"),
                phase("ACTIVATED"),
            ) else {
                continue;
            };
            let pieces = events.iter().filter(|f| f.phase == "CONTENT_PART");
            assert!(events.iter().all(|f| f.proposal == active.proposal));
            if let Some(blocked) = phase("BLOCKED") {
                let drains: Vec<_> = events
                    .iter()
                    .filter(|f| f.phase == "EFFECT_DRAIN")
                    .collect();
                if drains.len() < 3 {
                    continue;
                }
                assert_eq!(blocked.verify_drain(&roster, drains).unwrap().len(), 3);
            }
            assert!(open.position < decision.position && decision.position < active.position);
            if open.verify_body(&roster, pieces.clone()).is_ok()
                && intent.verify_body(&roster, pieces).is_ok()
            {
                complete += 1;
            }
        }
        if complete == expected.len() {
            eprintln!("ISOLATED_ARCHIVE verified={complete} audits={audit} signed_frames={} issued={issued}",attestations.len());
            return;
        }
    }
    panic!("incomplete signed archive, operation set, audits or witnesses")
}
async fn read(client: &reqwest::Client, base: &str, path: &str, token: &str) -> Value {
    let url = format!("{base}/main/api/v1/{path}");
    let r = client.get(url).bearer_auth(token).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{path}");
    r.json().await.unwrap()
}
pub(super) async fn exercise(
    client: &reqwest::Client,
    bases: [&str; 2],
    spec: &UnifiedInitialSpec,
    password: &str,
    tokens: &[String],
    refreshes: &[String],
    nodes: [&Service; 2],
) -> Outage {
    let mut operations = BTreeSet::new();
    let op = |value: &Value| serde_json::from_value::<AuthorizationId>(value.clone()).unwrap();
    let [base, peer] = bases;
    let login = |here: &str, body: Value| {
        client
            .post(format!("{here}/api/v1/auth/sessions"))
            .json(&body)
            .send()
    };
    let post = |here: &str, route: &str, body: &Value| {
        client.post(format!("{here}{route}")).json(body).send()
    };
    let credentials = json!({"operationId":id(),"loginName":spec.login_name,"password":password});
    let discovery = post(base, "/api/v1/auth/sessions/card-options", &credentials)
        .await
        .unwrap();
    assert_eq!(discovery.status(), StatusCode::OK);
    let result: Value = discovery.json().await.unwrap();
    assert_eq!(
        result["cards"][0]["userCardId"],
        spec.admin_user_card_id.to_string()
    );
    let user = id();
    let card = id();
    let name = format!("peer-{}", Uuid::new_v4());
    let secret = Uuid::new_v4().to_string();
    let input = json!({"schemaVersion":1,"operationId":id(),"userId":user,"identityCardId":id(),"credentialId":id(),"loginName":name,"passwordHash":astral_identity::auth::hash_password(&secret).unwrap()});
    let created = client
        .post(format!("{base}/api/v1/auth/users"))
        .bearer_auth(&tokens[0])
        .json(&input)
        .send()
        .await
        .unwrap();
    assert_eq!(
        created.status(),
        StatusCode::CREATED,
        "identity: {} {}",
        nodes[0].diagnostics(),
        nodes[1].diagnostics()
    );
    operations.insert(op(&input["operationId"]));
    eprintln!("OFFLINE identity created");
    let issue = |beneficiary, card| json!({"schemaVersion":1,"operationId":id(),"beneficiaryUserId":beneficiary,"userCardId":card});
    let alternate = id();
    for (beneficiary, key) in [(user, card), (spec.admin_user_id, alternate)] {
        let issuance = issue(beneficiary, key);
        operations.insert(op(&issuance["operationId"]));
        let r = composite_business::create_once(
            client,
            base,
            &tokens[0],
            UNIFIED_USER_CARD_ISSUANCE_PATH,
            astral_common::unified_gateway::UNIFIED_USER_CARD_ISSUANCE_RECONCILE_PATH,
            issuance,
            nodes[0],
        )
        .await;
        assert_eq!(r.json::<Value>().await.unwrap()["initialState"], "UNBOUND");
        let data = read(client, peer, &format!("user-cards/{key}"), &tokens[1]).await;
        assert_eq!(data["userId"], beneficiary.to_string());
    }
    let beneficiary =
        json!({"operationId":id(),"loginName":name,"password":secret,"userCardId":card});
    assert_eq!(
        login(peer, beneficiary.clone()).await.unwrap().status(),
        StatusCode::OK
    );
    eprintln!("OFFLINE cards and peer login verified");
    let set = id();
    let creation = id();
    operations.insert(creation);
    let created=composite_business::create_once(client,base,&tokens[0],UNIFIED_RULE_SET_CREATION_PATH,astral_common::unified_gateway::UNIFIED_RULE_SET_CREATION_RECONCILE_PATH,json!({"schemaVersion":1,"operationId":creation,"ruleSetId":set,"version":"v1","content":r#"{"rules":[]}"#,"changeConfirmationId":id(),"affectedScope":"tenant"}),nodes[0]).await;
    let version = created.json::<Value>().await.unwrap();
    let path = format!("rule-sets/{set}");
    let head = read(client, peer, &path, &tokens[1]).await;
    assert_eq!(head["hash"], version["initialHash"]);
    let edit = disputed_edits::edit(set, &head, "offline");
    operations.insert(op(&edit["batchId"]));
    let submit = client
        .post(format!("{base}{UNIFIED_GOVERNANCE_BATCH_PATH}"))
        .bearer_auth(&tokens[0])
        .json(&edit)
        .send()
        .await
        .unwrap();
    assert_eq!(
        submit.status(),
        StatusCode::ACCEPTED,
        "{}",
        nodes[0].diagnostics()
    );
    let mut applied = None;
    for _ in 0..80 {
        let r = client
            .get(format!("{peer}/main/api/v1/{path}"))
            .bearer_auth(&tokens[1])
            .send()
            .await
            .unwrap();
        if r.status() == StatusCode::OK {
            let v = r.json::<Value>().await.unwrap();
            if v["version"] == "v2" {
                assert!(v["hash"].is_string());
                applied = Some(v["hash"].clone());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        applied.is_some(),
        "edit: {} {}",
        nodes[0].diagnostics(),
        nodes[1].diagnostics()
    );
    eprintln!("OFFLINE rule set created and changed");
    let mut refresh = refreshes[1].clone();
    let mut access = tokens[1].clone();
    for target in [None, Some(alternate), Some(spec.admin_user_card_id)] {
        let mut body = json!({"operationId":id(),"refreshToken":refresh});
        let (route, kind) = if let Some(next) = target {
            body["targetUserCardId"] = json!(next);
            body["targetTenantId"] = json!(spec.tenant_id);
            (UNIFIED_SWITCH_PATH, "SWITCH")
        } else {
            (UNIFIED_REFRESH_PATH, "REFRESH")
        };
        operations.insert(op(&body["operationId"]));
        let r = post(peer, route, &body).await.unwrap();
        assert_eq!(
            r.status(),
            StatusCode::OK,
            "{kind} {}",
            nodes[1].diagnostics()
        );
        let session: Value = r.json().await.unwrap();
        body["kind"] = json!(kind);
        assert_eq!(
            post(base, UNIFIED_SESSION_RECONCILE_PATH, &body)
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let same = post(peer, UNIFIED_SESSION_RECONCILE_PATH, &body)
            .await
            .unwrap();
        assert_eq!(same.status(), StatusCode::OK);
        assert!(session == same.json::<Value>().await.unwrap());
        assert!(!client
            .get(format!("{peer}{UNIFIED_SELF_CONTEXT_PATH}"))
            .bearer_auth(&access)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());
        access = session["accessToken"].as_str().unwrap().to_owned();
        refresh = session["refreshToken"].as_str().unwrap().to_owned();
    }
    eprintln!("OFFLINE refresh and card switches verified");
    let logout = json!({"operationId":id(),"refreshToken":refresh});
    assert_eq!(
        post(peer, "/api/v1/auth/sessions/logout", &logout)
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    operations.insert(op(&logout["operationId"]));
    assert_eq!(databases().await, (false, false));
    eprintln!("OFFLINE logout verified");
    Outage {
        card,
        set,
        hash: applied.unwrap(),
        principal: beneficiary,
        operations,
    }
}
pub(super) async fn recovered(
    client: &reqwest::Client,
    bases: [&str; 2],
    spec: &UnifiedInitialSpec,
    password: &str,
    old: &str,
    other: (&str, &str),
    outage: Outage,
) -> BTreeSet<AuthorizationId> {
    let [base, peer] = bases;
    let Outage {
        card,
        set,
        hash,
        mut principal,
        mut operations,
    } = outage;
    assert_eq!(databases().await, (false, false));
    principal["operationId"] = json!(id());
    let login = client
        .post(format!("{base}/api/v1/auth/sessions"))
        .json(&principal)
        .send()
        .await
        .unwrap();
    assert_eq!(
        login.status(),
        StatusCode::OK,
        "rebuilt credential and card"
    );

    assert!(!client
        .get(format!("{base}{UNIFIED_SELF_CONTEXT_PATH}"))
        .bearer_auth(old)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    assert_eq!(databases().await, (false, false));
    let admin = || json!({"operationId":id(),"loginName":spec.login_name,"password":password,"userCardId":spec.admin_user_card_id});
    let login = client
        .post(format!("{base}/api/v1/auth/sessions"))
        .json(&admin())
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let signed: Value = login.json().await.unwrap();
    let token = signed["accessToken"].as_str().unwrap();
    let restored = read(client, base, &format!("user-cards/{card}"), token).await;
    assert_eq!(restored["userCardId"], principal["userCardId"]);
    let head = read(client, base, &format!("rule-sets/{set}"), token).await;
    assert_eq!(head["version"], "v2");
    assert_eq!(head["hash"], hash);
    assert_eq!(head["tenantId"], spec.tenant_id.to_string());
    assert_eq!(card.to_string(), principal["userCardId"]);
    eprintln!("REBUILT root verified credential, card, old session rejection and edited rule set");
    let operation = id();
    operations.insert(operation);
    let revoke = json!({"operationId":operation,"refreshToken":signed["refreshToken"]});
    for route in [
        UNIFIED_CREDENTIAL_REVOCATION_PATH,
        UNIFIED_CREDENTIAL_RECONCILE_PATH,
    ] {
        assert_eq!(
            client
                .post(format!("{base}{route}"))
                .json(&revoke)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }
    for (address, access) in [(base, token), other] {
        assert!(!client
            .get(format!("{address}{UNIFIED_SELF_CONTEXT_PATH}"))
            .bearer_auth(access)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());
    }
    assert_eq!(
        client
            .post(format!("{peer}/api/v1/auth/sessions"))
            .json(&admin())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(databases().await, (false, false));
    eprintln!("OFFLINE rebuilt node revoked credential and invalidated remote session");
    operations
}

impl Evidence<'_> {
    pub(super) fn dispatch(&self, id: &str, wire: &[u8]) {
        let fact = VerifiedFact::verify(&self.roster, id, wire).unwrap();
        assert_eq!(fact.phase, "EFFECT_INTENT");
        println!(
            "DISPATCH {}",
            serde_json::json!({"message":id,"public_roster":&self.roster,"frame":hex::encode(wire)})
        );
    }
    pub(super) async fn verify_payment(
        &self,
        batch: AuthorizationId,
        audit: AuthorizationId,
        mode: sdk_faults::Mode,
        effect: Option<AuthorizationId>,
        boots: BTreeSet<AuthorizationId>,
        executor: AuthorizationId,
    ) -> u64 {
        use sqlx::Row;
        let pool = self.pool;
        let roster = &self.roster;
        let witness =
            sqlx::MySqlPool::connect(&env::var("ASTRAL_WITNESS_TEST_DATABASE_URL").unwrap())
                .await
                .unwrap();
        for _ in 0..90 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let rows=sqlx::query("SELECT message_id,signed_frame FROM unified_auth_generation_archive WHERE operation_id IN (?,?) OR phase IN ('EFFECT_INTENT','EFFECT_COMMIT','EFFECT_ABORT')").bind(batch.as_bytes().as_slice()).bind(audit.as_bytes().as_slice()).fetch_all(pool).await.unwrap();
            let facts: Vec<_> = rows
                .iter()
                .map(|row| {
                    VerifiedFact::verify(
                        roster,
                        &hex::encode(row.get::<Vec<u8>, _>("message_id")),
                        row.get("signed_frame"),
                    )
                    .unwrap()
                })
                .collect();
            let find = |phase: &str| {
                let mut items = facts.iter().filter(|f| f.phase == phase);
                let fact = items.next();
                assert!(items.next().is_none(), "duplicate {phase}");
                fact
            };
            let (Some(deny), Some(blocked), Some(active)) =
                (find("DENIED"), find("BLOCKED"), find("ACTIVATED"))
            else {
                continue;
            };
            assert_eq!(deny.operation, audit);
            assert_eq!(blocked.operation, batch);
            assert_eq!(active.operation, batch);
            let (Some(open), Some(decision), Some(intent)) =
                (find("OPENED"), find("DECIDED"), find("INTENT_RECORDED"))
            else {
                continue;
            };
            assert!(
                open.position < blocked.position
                    && blocked.position < decision.position
                    && decision.position < active.position
            );
            assert!(facts
                .iter()
                .filter(|f| f.operation == batch)
                .all(|f| f.proposal == active.proposal));
            let parts = facts.iter().filter(|f| f.phase == "CONTENT_PART");
            if open.verify_body(roster, parts.clone()).is_err()
                || intent.verify_body(roster, parts).is_err()
            {
                continue;
            }
            assert!(active.position <= deny.position);
            let drains: Vec<_> = facts.iter().filter(|f| f.phase == "EFFECT_DRAIN").collect();
            if drains.len() < 3 {
                continue;
            }
            let proof = blocked
                .verify_drain(roster, drains.iter().copied())
                .unwrap();
            assert_eq!(proof.len(), 3);
            assert!(blocked
                .verify_drain(roster, drains[..2].iter().copied())
                .is_err());
            assert!(blocked
                .verify_drain(roster, [drains[0], drains[1], drains[1]].into_iter())
                .is_err());
            assert_eq!(boots, proof.iter().map(|(i, _)| i.boot).collect());
            assert!(find("EFFECT_ABORT").is_none());
            if effect.is_none() {
                assert!(find("EFFECT_INTENT").is_none());
                assert!(find("EFFECT_COMMIT").is_none());
                assert!(proof
                    .iter()
                    .all(|(_, d)| d.committed == 0 && d.aborted == d.admitted));
            } else {
                let (Some(intent), Some(commit)) = (find("EFFECT_INTENT"), find("EFFECT_COMMIT"))
                else {
                    continue;
                };
                let (issuer, sequence, committed) = intent.verify_effect(roster, commit).unwrap();
                assert_eq!(Some(intent.operation), effect);
                assert_eq!(issuer.boot, executor);
                assert!(committed);
                if mode == sdk_faults::Mode::CommitLost {
                    assert!(intent.position < open.position && open.position <= commit.position);
                }
                println!(
                    "SDK_ORDER mode={mode:?} intent={} open={} commit={} t1={}",
                    intent.position, open.position, commit.position, blocked.position
                );
                assert!(intent.position <= commit.position && commit.position < blocked.position);
                assert_eq!(proof.iter().filter(|(_, d)| d.committed > 0).count(), 1);
                assert!(proof.iter().any(|(instance, d)| *instance == issuer
                    && d.through == sequence
                    && d.committed > 0));
            }
            let witnessed:Vec<(Vec<u8>,Vec<u8>)>=sqlx::query_as("SELECT message_id,content_digest FROM unified_auth_generation_witness WHERE cluster_id=?").bind(self.cluster.as_slice()).fetch_all(&witness).await.unwrap();
            if facts.iter().all(|f| {
                witnessed
                    .iter()
                    .any(|(id, digest)| id == &f.message && digest == &f.digest)
            }) {
                println!(
                    "SDK_ARCHIVE batch={batch} holders={} T1={} T2={} witnessed={} missing_or_duplicate_rejected=true forbidden=3",
                    proof.len(),
                    blocked.position,
                    active.position,
                    facts.len()
                );
                return active.position;
            }
        }
        panic!("missing payment, drain, activation, denial or witness evidence")
    }
}

/// Cold evidence is consulted only after HTTP has completed. Matching IDs
/// alone cannot substitute for the signed boot set or an activation.
pub(super) struct Evidence<'a> {
    pool: &'a MySqlPool,
    roster: Roster,
    cluster: [u8; 32],
}
impl<'a> Evidence<'a> {
    pub(super) fn new(pool: &'a MySqlPool, membership: &Value, fingerprint: [u8; 32]) -> Self {
        use astral_types::unified_authorization::FenceMembership;
        let pins = FenceMembership::prepare(
            serde_json::from_value(membership["clusterId"].clone()).unwrap(),
            fingerprint,
            serde_json::from_value(membership["membershipGeneration"].clone()).unwrap(),
            serde_json::from_value::<Vec<astral_types::unified_authorization::FenceMember>>(
                membership["members"].clone(),
            )
            .unwrap(),
        )
        .unwrap();
        Self {
            pool,
            roster: Roster::from_membership(&pins),
            cluster: *pins.digest(),
        }
    }

    async fn facts(&self, id: AuthorizationId) -> Vec<VerifiedFact> {
        let rows:Vec<(Vec<u8>,Vec<u8>)>=sqlx::query_as("SELECT message_id,signed_frame FROM unified_auth_generation_archive WHERE cluster_id=? AND operation_id=?")
            .bind(self.cluster.as_slice()).bind(id.as_bytes().as_slice()).fetch_all(self.pool).await.unwrap();
        rows.into_iter()
            .map(|(msg, wire)| {
                let f = VerifiedFact::verify(&self.roster, &hex::encode(msg), &wire).unwrap();
                assert_eq!(f.operation, id);
                f
            })
            .collect()
    }

    pub(super) async fn event(&self, id: AuthorizationId, phase: &str) {
        tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                let facts = self.facts(id).await;
                let count = facts.iter().filter(|f| f.phase == phase).count();
                if count > 0 {
                    assert_eq!(count, 1);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no signed {phase} for {id}"));
    }

    pub(super) async fn transition(&self, id: AuthorizationId) -> (u64, BTreeSet<AuthorizationId>) {
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                tokio::time::sleep(Duration::from_millis(150)).await;
                let frames = self.facts(id).await;
                let one = |phase: &str| {
                    let mut items = frames.iter().filter(|f| f.phase == phase);
                    let single = items.next();
                    assert!(items.next().is_none(), "duplicate {phase}");
                    single
                };
                let (Some(open), Some(blocked), Some(decision), Some(active)) = (
                    one("OPENED"),
                    one("BLOCKED"),
                    one("DECIDED"),
                    one("ACTIVATED"),
                ) else {
                    continue;
                };
                let drains: Vec<_> = frames
                    .iter()
                    .filter(|f| f.phase == "EFFECT_DRAIN")
                    .collect();
                if drains.len() < 3 {
                    continue;
                }
                assert!(frames.iter().all(|f| f.proposal == open.proposal));
                assert!(
                    open.position < blocked.position
                        && blocked.position < decision.position
                        && decision.position < active.position
                );
                let proof = blocked.verify_drain(&self.roster, drains).unwrap();
                assert_eq!(proof.len(), 3);
                let boots: BTreeSet<_> = proof
                    .into_iter()
                    .map(|(instance, _)| instance.boot)
                    .collect();
                assert_eq!(boots.len(), 3);
                println!(
                    "TRANSITION op={id} T1={} T2={} holders=3",
                    blocked.position, active.position
                );
                return (active.position, boots);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no verified drain and activation for {id}"))
    }
}
