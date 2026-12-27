//! Single normal GET through the loopback Gateway and its hosted authority. No client retry.
//! The complete fixture root must be installed before the first request.
use super::super::phase_probe::Elapsed;
use super::{configured_route, self_read_fixture, UnifiedSelfReadGateway};
use astral_common::{
    unified_gateway::UNIFIED_SELF_CONTEXT_PATH as PATH, unified_runtime::scoped_requests,
};
use policy_engine::unified_request_fence::{LocalRequestFence, MAX_RECOVERY_WINDOW};
use std::{cell::RefCell, io::Write, sync::Arc, time::Instant};
use tracing::{Event, Subscriber};
use tracing_subscriber::{layer::Context, prelude::*};

struct Samples {
    start: Instant,
    cuts: Vec<(&'static str, u128)>,
    sql: Vec<(usize, Option<u128>)>,
}
thread_local! {
static ACTIVE:RefCell<Option<Samples>>=const{RefCell::new(None)};}
fn boundary(name: &'static str) {
    ACTIVE.with_borrow_mut(|s| {
        if let Some(s) = s {
            assert!(s.cuts.len() < 256);
            s.cuts.push((name, s.start.elapsed().as_nanos()));
        }
    });
}
struct Layer;
impl<S: Subscriber> tracing_subscriber::Layer<S> for Layer {
    fn on_event(&self, e: &Event<'_>, _: Context<'_, S>) {
        match e.metadata().target() {
            "astral::read_phase" => boundary(e.metadata().name()),
            "sqlx::query" => {
                let mut time = Elapsed::default();
                e.record(&mut time);
                ACTIVE.with_borrow_mut(|s| {
                    if let Some(s) = s {
                        assert!(s.sql.len() < 2048);
                        s.sql.push((s.cuts.len() - 1, time.0));
                    }
                });
            }
            _ => {}
        }
    }
}
impl Samples {
    fn write(&self, out: &mut impl Write, kind: &str, id: usize, status: u16, total: u128) {
        let mut sum = 0;
        for (i, &(name, start)) in self.cuts.iter().enumerate() {
            let end = self.cuts.get(i + 1).map_or(total, |v| v.1);
            let elapsed = end - start;
            sum += elapsed;
            let mut count = 0;
            let mut sql = Some(0);
            for &(pos, ns) in &self.sql {
                if pos == i {
                    count += 1;
                    sql = sql.zip(ns).map(|(a, b)| a + b);
                }
            }
            let sql = sql.map(|v| v.to_string()).unwrap_or_default();
            writeln!(
                out,
                "{kind},{id},{status},{name},{start},{elapsed},{count},{sql}"
            )
            .unwrap();
        }
        assert_eq!(sum, total);
    }
}
async fn serve(
    app: axum::Router,
) -> (
    String,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let sock = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let url = format!("http://{}", sock.local_addr().unwrap());
    let (stop, rx) = tokio::sync::oneshot::channel();
    let owner = tokio::spawn(async move {
        axum::serve(sock, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (url, stop, owner)
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "release, run-owned isolated MySQL and ASTRAL_READ_CSV"]
async fn ordinary_self_read_release() {
    assert!(!std::hint::black_box(cfg!(debug_assertions)));
    let mut out = std::io::BufWriter::new(
        std::fs::File::create_new(std::env::var_os("ASTRAL_READ_CSV").unwrap()).unwrap(),
    );
    writeln!(
        out,
        "mode,id,status,stage,start_ns,elapsed_ns,sql_count,sql_ns"
    )
    .unwrap();
    let (pool, f, context, profile, token) = self_read_fixture().await;
    super::complete_replica_fixture(&pool, &f).await;
    let user = f.identity.user_id.to_string();
    let card = f.identity.user_card_id.to_string();
    for memory in [false, true] {
        let authority = configured_route(&pool, &f, context.issued_at_ms / 1000, PATH).await;
        let router = if memory {
            let fence = Arc::new(LocalRequestFence::new_generation_bound(64, 64).unwrap());
            let checkpoint = fence.recovery_checkpoint().unwrap();
            let now = Instant::now();
            fence
                .install_recovery_window(&checkpoint, now, MAX_RECOVERY_WINDOW)
                .unwrap();
            fence.record_externally_reconciled(&checkpoint).unwrap();
            let mut binding = context.clone();
            binding.path_and_query = PATH.into();
            binding.token_digest = <sha2::Sha256 as sha2::Digest>::digest(token.as_bytes()).into();
            let headers = super::encode_unified_gateway_headers(&[42; 32], &binding).unwrap();
            let actual = super::ObservedGatewayRequest {
                path_and_query: PATH,
                ..super::observed()
            };
            Arc::new(authority.with_local_request_fence(fence))
                .memory_self_router_for_test(&headers, &actual, now + MAX_RECOVERY_WINDOW)
                .await
                .unwrap()
        } else {
            scoped_requests(Arc::new(authority).self_read_router())
        };
        let gateway = Arc::new(
            UnifiedSelfReadGateway::new(&profile, vec![42; 32], router, PATH.into()).unwrap(),
        );
        let (base, stop_gateway, gw) = serve(gateway.hosted_read_fixture()).await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .retry(reqwest::retry::never())
            .build()
            .unwrap();
        let url = format!("{base}{PATH}");
        let sub = tracing_subscriber::registry().with(Layer.with_filter(
            tracing_subscriber::filter::filter_fn(|m| {
                matches!(m.target(), "astral::read_phase" | "sqlx::query")
            }),
        ));
        let guard = tracing::subscriber::set_default(sub);
        let mut hits = 0;
        // Preserve the first request, then warm up before measuring 128 hot
        // requests. Warmups remain in the raw CSV and are excluded in reports.
        for i in 0..if memory { 193 } else { 1 } {
            let request = client.get(&url).bearer_auth(&token).build().unwrap();
            let mut cuts = Vec::with_capacity(64);
            cuts.push(("to_gateway", 0));
            let sql = Vec::with_capacity(if memory { 0 } else { 256 });
            let start = Instant::now();
            ACTIVE.set(Some(Samples { start, cuts, sql }));
            let response = client.execute(request).await.unwrap();
            let status = response.status().as_u16();
            boundary("client_body");
            let bytes = response.bytes().await.unwrap();
            let total = start.elapsed().as_nanos();
            let trace = ACTIVE.take().unwrap();
            let saw = |name: &str| trace.cuts.iter().any(|v| v.0 == name);
            let kind = if !memory {
                "durable"
            } else if i == 0 {
                "first"
            } else if i <= 64 {
                "warmup"
            } else {
                "hot"
            };
            trace.write(&mut out, kind, i, status, total);
            if status != 200 {
                out.flush().unwrap();
            }
            assert_eq!(status, 200, "{kind} sample {i}");
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["userId"], user);
            assert_eq!(json["userCardId"], card);
            for stage in ["scope", "release", "jwt"] {
                assert_eq!(
                    trace.cuts.iter().filter(|v| v.0 == stage).count(),
                    1,
                    "{stage}"
                );
            }
            let captures = trace.cuts.iter().filter(|v| v.0 == "capture").count();
            if memory {
                assert_eq!(trace.cuts.iter().filter(|v| v.0 == "replica").count(), 1);
                assert!(!saw("miss") && trace.sql.is_empty());
                assert_eq!(captures, 1);
                assert!(!saw("compare"));
                assert!(
                    !saw("proof"),
                    "local read entered signed proof verification"
                );
                assert_eq!(trace.cuts.iter().filter(|v| v.0 == "analyze").count(), 1);
                hits += 1;
            } else {
                assert!(!trace.sql.is_empty());
                assert!(saw("compare"));
                assert_eq!(captures, 2);
            }
        }
        drop(guard);
        if memory {
            assert_eq!(hits, 193);
            for i in 0..128 {
                let request = client.get(&url).bearer_auth(&token).build().unwrap();
                let start = Instant::now();
                let response = client.execute(request).await.unwrap();
                let status = response.status().as_u16();
                let bytes = response.bytes().await.unwrap();
                let ns = start.elapsed().as_nanos();
                assert_eq!(status, 200);
                let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(json["userCardId"], card);
                writeln!(out, "control,{i},{status},client_total,0,{ns},,").unwrap();
            }
        }
        out.flush().unwrap();
        drop(client);
        stop_gateway.send(()).unwrap();
        gw.await.unwrap();
    }
    pool.close().await;
}
