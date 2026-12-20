//! Two loopback paths share a writer and admission store. Local fence delivery
//! is controlled by the test, independently of the broker.
use super::*;
use astral_sdk::SdkBusinessReadError;
use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout, Instant},
};

struct Pair {
    pool: MySqlPool,
    h: Harness,
    key: SigningKey,
    bearer: AccessToken,
    urls: Vec<String>,
    fences: [Arc<LocalRequestFence>; 2],
    _servers: Vec<http::LoopbackServer>,
}
fn client(url: &str, key: &SigningKey, ms: u64) -> SdkClient {
    SdkClient::new(
        ClientConfig::new(
            url.parse().unwrap(),
            Duration::from_millis(ms),
            8192,
            "decision_key",
            key.verifying_key(),
        )
        .with_insecure_loopback_http(true),
    )
    .unwrap()
}
impl Pair {
    async fn start(grant: &str) -> Self {
        let pool = isolated_pool().await;
        let mut h = scoped_harness(&pool, "ALLOW", "source", "approve", grant).await;
        tables(&pool).await;
        let key = key();
        let (profile, token) = super::super::super::sdk_mapping_governance::gateway_bearer(
            &pool,
            &h.context,
            h.context.token_expires_at,
        )
        .await;
        let second =
            UnifiedBootstrapSelfAuthority::new(pool.clone(), h.fault_config.take().unwrap())
                .unwrap();
        let first = Arc::try_unwrap(std::mem::replace(&mut h.authority, Arc::new(second)))
            .ok()
            .unwrap();
        let fences = std::array::from_fn(|_| Arc::new(LocalRequestFence::new(64, 64).unwrap()));
        let mut servers = vec![];
        let mut urls = vec![];
        let other = Arc::try_unwrap(std::mem::replace(
            &mut h.authority,
            Arc::new(first.with_local_request_fence(fences[0].clone())),
        ))
        .ok()
        .unwrap();
        for (i, authority) in [
            h.authority.clone(),
            Arc::new(other.with_local_request_fence(fences[1].clone())),
        ]
        .into_iter()
        .enumerate()
        {
            let fence = &fences[i];
            fence
                .record_externally_reconciled(&fence.recovery_checkpoint().unwrap())
                .unwrap();
            let (url, tg) = http::serve(routes(&h, authority, &key).await).await;
            let (gateway, gw) = http::serve(
                astral_gateway::unified_sdk_business_routers_for_test(
                    &profile,
                    h.secret.clone(),
                    &url,
                )
                .unwrap(),
            )
            .await;
            servers.extend([tg, gw]);
            urls.push(gateway);
        }
        Self {
            pool,
            h,
            key,
            bearer: AccessToken::new(token).unwrap(),
            urls,
            fences,
            _servers: servers,
        }
    }
    fn sdk(&self, i: usize) -> SdkClient {
        client(&self.urls[i], &self.key, 5000)
    }
    fn approval(&self) -> SignedUnifiedWriteBundle {
        let mut req = self.h.signed_request().1.request;
        req.method = "POST".into();
        req.action = "approve".into();
        SignedUnifiedWriteBundle::sign(
            &self.h.app_key,
            UnifiedWriteIntent::from_actual(req, PURCHASE, b"if-match:7").unwrap(),
        )
        .unwrap()
    }
    async fn approve(&self, sdk: &SdkClient, b: &SignedUnifiedWriteBundle) -> String {
        match sdk
            .execute_unified_business_write(b, PURCHASE, b"if-match:7", &self.bearer)
            .await
        {
            Err(SdkWriteExecutionError::Unknown) => "Unknown".into(),
            Err(SdkWriteExecutionError::Denied { audit_id }) => {
                let id: AuthorizationId = audit_id.parse().unwrap();
                let n:i64=sqlx::query_scalar("SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=? AND action_code='approve'").bind(id.as_bytes().as_slice()).fetch_one(&self.pool).await.unwrap();
                assert_eq!(n, 1);
                "Denied".into()
            }
            other => panic!("unexpected approval outcome {other:?}"),
        }
    }
    async fn source(&self, sdk: &SdkClient) -> (&'static str, String) {
        let mut r = self.h.signed_request().1.request;
        r.action = "source".into();
        let signed = SignedUnifiedSdkBusinessReadRequest::sign(&self.h.app_key, r.clone()).unwrap();
        let result = sdk
            .execute_unified_business_read(
                &signed,
                &self.bearer,
                UnifiedReadContext {
                    app_id: &r.app_id,
                    subject: &r.subject,
                    session_token_id: &r.session_token_id,
                    method: "GET",
                    path_and_query: &r.path,
                    action: &r.action,
                    body: b"",
                },
                1024,
            )
            .await;
        let outcome = match result {
            Ok(v) => {
                assert_eq!(v.body, br#"{"vendors":["north","south"]}"#);
                "Allow"
            }
            Err(SdkBusinessReadError::Pending { .. }) => "Pending",
            other => panic!("unexpected source result {other:?}"),
        };
        (outcome, r.operation_id)
    }
    async fn record(&self, probe: &str, detail: serde_json::Value, denied: i64, reads: i64) {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM unified_auth_sensitive_read_audit WHERE action_code='source'",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap();
        assert_eq!(n, reads);
        println!(
            "NET2 {}",
            json!({"probe":probe,"app":self.h.manifest.app_id,"subject":"subject-1","target":"tenant-a/7","detail":detail,"source_audits":n,"receiver":check_receiver(&self.pool,denied).await})
        );
    }
    async fn step(&self, i: usize, phase: &str, expected: (&str, &str), counts: (i64, i64)) {
        let sdk = self.sdk(i);
        let (read, op) = self.source(&sdk).await;
        let b = self.approval();
        let write = self.approve(&sdk, &b).await;
        assert_eq!((read, write.as_str()), expected, "{phase}");
        self.record(phase,json!({"node":i,"source":read,"read_op":op,"approve":write,"write_op":b.authorization.request.operation_id,"isolated":self.fences[i].is_isolated().unwrap()}),counts.0,counts.1).await;
    }
    fn block(&self, i: usize, op: AuthorizationId) {
        let actor = &self.h.context.identity;
        self.fences[i]
            .begin(
                op,
                [91; 32],
                &[LocalFenceScope::Card {
                    tenant: actor.tenant_id,
                    card: actor.user_card_id,
                }],
            )
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "fresh isolated MySQL 8"]
async fn case_2_network_convergence() {
    let p = Pair::start("source").await;
    let normal = ("Allow", "Denied");
    let blocked = ("Pending", "Unknown");
    p.step(0, "baseline", normal, (1, 1)).await;
    let op = id();
    p.block(0, op);
    p.step(0, "first_fenced", blocked, (1, 1)).await;
    p.step(1, "notice_not_delivered", normal, (2, 2)).await;
    p.block(1, op);
    p.step(1, "both_fenced", blocked, (2, 2)).await;
    for f in &p.fences {
        assert_eq!(f.operation_drained(op, [91; 32]), Ok(true));
        f.finish_after_external_reconciliation(op, [91; 32])
            .unwrap();
    }
    p.fences[1].isolate().unwrap();
    let old = p.fences[1].recovery_checkpoint().unwrap();
    p.fences[1].isolate().unwrap();
    assert!(p.fences[1].record_externally_reconciled(&old).is_err());
    p.step(1, "isolated_stale_checkpoint", blocked, (2, 2))
        .await;
    p.step(0, "healthy_peer", normal, (3, 3)).await;
    let current = p.fences[1].recovery_checkpoint().unwrap();
    p.fences[1].record_externally_reconciled(&current).unwrap();
    p.step(1, "rejoined", normal, (4, 4)).await;
}

// Single-use TCP link. The SDK starts one request on a fresh connection.
// No application bytes are parsed or changed by the relay.
struct Link {
    listener: TcpListener,
    sdk: SdkClient,
}
impl Link {
    async fn new(p: &Pair, ms: u64) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let sdk = client(
            &format!("http://{}/", listener.local_addr().unwrap()),
            &p.key,
            ms,
        );
        Self { listener, sdk }
    }
    async fn arrived(&self) -> TcpStream {
        let (stream, _) = self.listener.accept().await.unwrap();
        assert_eq!(stream.peek(&mut [0]).await.unwrap(), 1);
        stream
    }
    async fn upstream(p: &Pair) -> TcpStream {
        let url = reqwest::Url::parse(&p.urls[0]).unwrap();
        TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, url.port().unwrap()))
            .await
            .unwrap()
    }
}
#[tokio::test]
#[ignore = "fresh isolated MySQL 8"]
async fn case_2_network_transport() {
    timeout(Duration::from_secs(25), transport())
        .await
        .expect("bounded network rehearsal");
}
async fn transport() {
    let p = Pair::start("source").await;
    for (i, mode) in [
        "cut_before_forward",
        "blackhole",
        "drop_reply",
        "slow_reply",
        "jitter",
    ]
    .into_iter()
    .enumerate()
    {
        let limit = if i == 1 || i == 3 { 400 } else { 5000 };
        let link = Link::new(&p, limit).await;
        let b = p.approval();
        let start = Instant::now();
        let relay = async {
            let mut down = link.arrived().await;
            if i == 0 {
                return 0;
            }
            if i == 1 {
                sleep(Duration::from_millis(650)).await;
                return 0;
            }
            let mut up = Link::upstream(&p).await;
            let (mut dr, mut dw) = down.split();
            let (mut ur, mut uw) = up.split();
            let forward = async {
                let mut buf = [0; 8192];
                loop {
                    let n = dr.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    if i == 4 {
                        for (j, part) in buf[..n].chunks(512).enumerate() {
                            sleep(Duration::from_millis([12, 2, 25, 6][j % 4])).await;
                            uw.write_all(part).await.unwrap();
                        }
                    } else {
                        uw.write_all(&buf[..n]).await.unwrap();
                    }
                }
                std::future::pending::<()>().await;
            };
            let reply = async {
                let mut buf = [0; 8192];
                let n = ur.read(&mut buf).await.unwrap();
                assert!(n > 0);
                if i == 3 {
                    sleep(Duration::from_millis(650)).await;
                }
                if i == 4 {
                    sleep(Duration::from_millis(80)).await;
                    dw.write_all(&buf[..n]).await.unwrap();
                    tokio::io::copy(&mut ur, &mut dw).await.ok();
                }
                n
            };
            tokio::select! {_ = forward=>unreachable!(), n=reply=>n}
        };
        let send = async {
            let outcome = p.approve(&link.sdk, &b).await;
            (outcome, start.elapsed().as_millis() as u64)
        };
        tokio::pin!(relay);
        let ((result, ms), observed) = if i == 4 {
            tokio::select! {r=send=>(r,true),_= &mut relay=>panic!("relay ended early")}
        } else {
            let (r, n) = tokio::join!(send, &mut relay);
            (r, n > 0)
        };
        assert_eq!(observed, i >= 2);
        assert_eq!(result, if i == 4 { "Denied" } else { "Unknown" });
        if i == 1 || i == 3 {
            assert!(ms >= limit - 10);
        }
        p.record(mode,json!({"operation":b.authorization.request.operation_id,"sdk":result,"elapsed_ms":ms,"timeout_ms":limit,"reply_seen_by_proxy":observed}),[0,0,1,2,3][i],0).await;
    }
    // An earlier source request arrives after a later approval and a fence.
    let link = Link::new(&p, 5000).await;
    let start = Instant::now();
    let op = id();
    let reorder = async {
        let mut down = link.arrived().await;
        let b = p.approval();
        assert_eq!(p.approve(&p.sdk(1), &b).await, "Denied");
        p.record(
            "overtaking_approval",
            json!({"node":1,"operation":b.authorization.request.operation_id,"sdk":"Denied"}),
            4,
            0,
        )
        .await;
        p.block(0, op);
        sleep(Duration::from_millis(150)).await;
        let mut up = Link::upstream(&p).await;
        tokio::io::copy_bidirectional(&mut down, &mut up).await.ok();
    };
    let (read, rid) =
        tokio::select! {r=p.source(&link.sdk)=>r,_=reorder=>panic!("relay ended early")};
    assert_eq!(read, "Pending");
    p.record("late_source_after_fence",json!({"node":0,"operation":rid,"sdk":read,"elapsed_ms":start.elapsed().as_millis() as u64}),4,0).await;
    p.fences[0]
        .finish_after_external_reconciliation(op, [91; 32])
        .unwrap();
    p.step(0, "link_restored", ("Allow", "Denied"), (5, 1))
        .await;
}

#[tokio::test]
#[ignore = "fresh isolated MySQL 8"]
async fn case_2_network_duplicate() {
    let p = Pair::start("source").await;
    let (a, b) = (p.sdk(0), p.sdk(1));
    for round in 1..=5 {
        let req = p.approval();
        let (left, right) = tokio::join!(p.approve(&a, &req), p.approve(&b, &req));
        assert!(matches!(
            (left.as_str(), right.as_str()),
            ("Denied", "Unknown") | ("Unknown", "Denied")
        ));
        p.record("concurrent_duplicate",json!({"round":round,"node0":left,"node1":right,"operation":req.authorization.request.operation_id}),round,0).await;
    }
}

#[tokio::test]
#[ignore = "fresh isolated MySQL 8"]
async fn case_2_network_mapping_change() {
    let p = Pair::start("source").await;
    p.step(0, "mapping_current", ("Allow", "Denied"), (1, 1))
        .await;
    let link = Link::new(&p, 5000).await;
    let change = async {
        let mut down = link.arrived().await;
        // Simulate a newer source generation with stale signed mapping material.
        let changed=sqlx::query("UPDATE unified_auth_sdk_mapping_subject SET generation=2 WHERE app_id=? AND generation=1")
            .bind(p.h.manifest.app_id.as_bytes()).execute(&p.pool).await.unwrap();
        assert_eq!(changed.rows_affected(), 1);
        let mut up = Link::upstream(&p).await;
        tokio::io::copy_bidirectional(&mut down, &mut up).await.ok();
    };
    let (read, rid) =
        tokio::select! {r=p.source(&link.sdk)=>r,_=change=>panic!("relay ended early")};
    assert_eq!(read, "Pending");
    p.record(
        "mapping_changed_in_transit",
        json!({"node":0,"source":read,"operation":rid,"generation":[1,2]}),
        1,
        1,
    )
    .await;
    p.step(1, "peer_stale_mapping", ("Pending", "Unknown"), (1, 1))
        .await;
}

#[tokio::test]
#[ignore = "fresh isolated MySQL 8"]
async fn case_2_network_authorized() {
    let p = Pair::start("approve").await;
    let req = p.approval();
    let link = Link::new(&p, 5000).await;
    let loss = async {
        let mut down = link.arrived().await;
        let mut up = Link::upstream(&p).await;
        let (mut ur, mut uw) = up.split();
        tokio::select! {
            _=tokio::io::copy(&mut down,&mut uw)=>panic!("client closed before response"),
            n=ur.read_u8()=>assert_eq!(n.unwrap(),b'H')
        }
    };
    let (_, result) = timeout(Duration::from_secs(8), async {
        tokio::join!(loss, p.approve(&link.sdk, &req))
    })
    .await
    .unwrap();
    assert_eq!(result, "Unknown");
    let peer = p.sdk(1);
    let r = &req.authorization.request;
    let lookup = UnifiedSdkBusinessRecoveryLookup {
        app_id: r.app_id.clone(),
        operation_id: r.operation_id.clone(),
    };
    let observed = peer
        .observe_unified_business_recovery(
            &lookup,
            &req.write.intent.operation_digest().unwrap(),
            &r.digest().unwrap(),
            &p.bearer,
        )
        .await
        .unwrap();
    observed.validate_for(&lookup).unwrap();
    // Deliberate replay probe after successful recovery, never an automatic retry.
    let duplicate = p.approve(&peer, &req).await;
    assert_eq!(duplicate, "Unknown");
    let state:(u64,i64,i64,i64)=sqlx::query_as("SELECT generation,approved_cents,(SELECT COUNT(*) FROM unified_auth_sdk_business_operation WHERE app_id=? AND operation_id=?),(SELECT COUNT(*) FROM unified_rehearsal_sdk_business_audit WHERE operation_id=?) FROM unified_rehearsal_sdk_target WHERE target_id=7")
        .bind(r.app_id.as_bytes()).bind(r.operation_id.as_bytes()).bind(r.operation_id.as_bytes()).fetch_one(&p.pool).await.unwrap();
    assert_eq!(state, (8, 175000, 1, 1));
    println!(
        "NET2 {}",
        json!({"probe":"authorized_reply_lost_peer_recovery","app":r.app_id,"operation":r.operation_id,"node0":result,"node1":"reconciled","peer_replay":duplicate,"recorded_at":observed.recorded_at,"observed_at":observed.observed_at,"receiver":{"generation":state.0,"approved_eur_cents":state.1,"ledger":state.2,"business_audit":state.3}})
    );
}
