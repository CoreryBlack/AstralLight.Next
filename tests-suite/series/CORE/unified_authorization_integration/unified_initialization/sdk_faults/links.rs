//! Faults are confined to one node's loopback sockets. The independent
//! observer keeps a direct connection to the same pinned business writer.
use super::*;
use crate::commit_fault_proxy::{forward_until, packet, CommitPoint};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    task::JoinSet,
};

pub(in super::super) struct Links {
    pub(super) mode: Mode,
    broker: Option<source_link::SourceLink>,
    writer: Option<String>,
    hold: watch::Sender<bool>,
    lost: watch::Receiver<bool>,
    readback: watch::Receiver<bool>,
    tasks: JoinSet<()>,
}
impl Links {
    pub(in super::super) async fn new(mode: Mode, url: &str) -> Self {
        let (hold, gate) = watch::channel(false);
        let (lost_tx, lost) = watch::channel(false);
        let (read_tx, readback) = watch::channel(false);
        let broker = if matches!(mode, Mode::Window | Mode::Hold) {
            Some(source_link::SourceLink::broker(url, gate.clone()).await)
        } else {
            None
        };
        let mut tasks = JoinSet::new();
        let writer = if mode == Mode::CommitLost || mode.crash() {
            let mut url =
                reqwest::Url::parse(&env::var("ASTRAL_SDK_BUSINESS_DATABASE_URL").unwrap())
                    .unwrap();
            assert_eq!(url.host_str(), Some("127.0.0.1"));
            assert_eq!(url.scheme(), "mysql");
            let dest = SocketAddr::from((Ipv4Addr::LOCALHOST, url.port().unwrap_or(3306)));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            url.set_port(Some(listener.local_addr().unwrap().port()))
                .unwrap();
            url.query_pairs_mut().append_pair("ssl-mode", "DISABLED");
            tasks.spawn(async move {
                let mut peers=JoinSet::new();
                loop {
                    tokio::select! {
                        Some(result) = peers.join_next(), if !peers.is_empty() => result.unwrap(),
                        inbound = listener.accept() => {
                            let (client,_) = inbound.unwrap();
                            peers.spawn(writer_connection(client, dest, gate.clone(), lost_tx.clone(), read_tx.clone(),mode));
                        }
                    }
                }
            });
            Some(url.to_string())
        } else {
            None
        };
        Self {
            mode,
            broker,
            writer,
            hold,
            lost,
            readback,
            tasks,
        }
    }
    pub(in super::super) fn route(&self, vars: &mut Vec<(String, String)>) {
        if let Some(b) = &self.broker {
            vars.push(("RABBITMQ_URL".into(), b.url.clone()));
        }
        if let Some(w) = &self.writer {
            vars.push(("ASTRAL_SDK_BUSINESS_DATABASE_URL".into(), w.clone()));
        }
    }
    pub(super) fn hold(&self, paused: bool) {
        if let Some(b) = &self.broker {
            assert!(b.bytes() > 0);
        }
        assert_eq!(self.hold.send_replace(paused), !paused);
    }
    pub(super) async fn intercepted(&self) {
        tokio::time::timeout(Duration::from_secs(15), self.lost.clone().wait_for(|v| *v))
            .await
            .expect("no staged COMMIT")
            .unwrap();
    }
    pub(super) async fn verify_lost(&self) {
        assert!(!self.tasks.is_empty());
        for rx in [&self.lost, &self.readback] {
            let mut state = rx.clone();
            tokio::time::timeout(Duration::from_secs(5), state.wait_for(|x| *x))
                .await
                .expect("no COMMIT loss or recovery attempt")
                .unwrap();
        }
    }
}

// Hold every readback route, including a pooled connection that was
// established before the COMMIT. The independent observer bypasses this link.
async fn writer_connection(
    client: TcpStream,
    dest: SocketAddr,
    mut gate: watch::Receiver<bool>,
    lost: watch::Sender<bool>,
    readback: watch::Sender<bool>,
    mode: Mode,
) {
    let pause = |gate: &watch::Receiver<bool>| {
        if *lost.borrow() && *gate.borrow() {
            readback.send_replace(true);
        }
        *lost.borrow()
    };
    if pause(&gate) && gate.wait_for(|held| !*held).await.is_err() {
        return;
    }
    let server = TcpStream::connect(dest).await.unwrap();
    client.set_nodelay(true).unwrap();
    server.set_nodelay(true).unwrap();
    let (mut s, up) = server.into_split();
    let (c, mut down) = client.into_split();
    let commit = Arc::new(AtomicBool::new(false));
    let forward = forward_until(
        c,
        up,
        commit.clone(),
        CommitPoint::AfterStatement(b"INSERT INTO unified_rehearsal_sdk_business_audit"),
        (mode == Mode::BeforeCommit).then(|| lost.clone()),
    );
    let response = async {
        while let Ok(bytes) = packet(&mut s).await {
            if commit.load(Ordering::SeqCst) {
                assert_eq!(bytes.get(4), Some(&0), "writer did not acknowledge COMMIT");
                assert!(!lost.send_replace(true), "second COMMIT");
                if mode == Mode::AfterCommit {
                    std::future::pending::<()>().await;
                }
                return;
            }
            if pause(&gate) && gate.wait_for(|held| !*held).await.is_err() {
                return;
            }
            if down.write_all(&bytes).await.is_err() {
                return;
            }
        }
    };
    tokio::select! { _ = forward => {}, _ = response => {} }
}

// Deliver the original request exactly once. Read the server's complete
// acknowledgement privately, then close the caller's stream without a byte.
pub(super) async fn lose_http(client: &reqwest::Client, base: &str, access: &str, change: &Value) {
    let dest: SocketAddr = base.strip_prefix("http://").unwrap().parse().unwrap();
    assert!(dest.ip().is_loopback());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!(
        "http://{}{}",
        listener.local_addr().unwrap(),
        UNIFIED_GOVERNANCE_BATCH_PATH
    );
    let forward = async {
        let (mut inbound, _) = listener.accept().await.unwrap();
        let mut upstream = TcpStream::connect(dest).await.unwrap();
        let (mut server, mut writer) = upstream.split();
        let mut response = Vec::new();
        let mut limited = (&mut server).take(16384);
        tokio::select! {
            result=tokio::io::copy(&mut inbound,&mut writer)=>panic!("caller closed early {result:?}"),
            result=limited.read_to_end(&mut response)=>{result.unwrap();}
        }
        let (header, body) = std::str::from_utf8(&response)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap();
        assert!(header.starts_with("HTTP/1.1 202 "));
        let accepted: Value = serde_json::from_str(body).unwrap();
        assert_eq!(accepted["operationId"], change["batchId"]);
        assert_eq!(accepted["state"], "LOCAL_APPLIED");
        assert_eq!(accepted["restrictionInstalled"], true);
    };
    let post = client
        .post(url)
        .header("connection", "close")
        .bearer_auth(access)
        .json(change)
        .send();
    let (_, reply) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(forward, post)
    })
    .await
    .unwrap();
    assert!(reply.unwrap_err().is_request());
}
