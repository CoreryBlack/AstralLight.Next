//! Run-owned loopback path to either isolated persistence endpoint.
//! No packet inspection, persistent state, or changes to the remote database.
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

pub(super) struct SourceLink {
    pub(super) url: String,
    bytes: Arc<AtomicU64>,
    tasks: JoinSet<()>,
    switch: tokio::sync::mpsc::Sender<(bool, tokio::sync::oneshot::Sender<()>)>,
}

impl SourceLink {
    pub(super) async fn connect(source: &str) -> Self {
        Self::open(source, None).await
    }
    pub(super) async fn broker(source: &str, gate: tokio::sync::watch::Receiver<bool>) -> Self {
        Self::open(source, Some(gate)).await
    }
    async fn open(source: &str, gate: Option<tokio::sync::watch::Receiver<bool>>) -> Self {
        let mut url = reqwest::Url::parse(source).expect("isolated source URL");
        assert_eq!(url.scheme(), if gate.is_some() { "amqp" } else { "mysql" });
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, url.port().unwrap_or(3306)));
        assert_eq!(
            url.host_str(),
            Some("127.0.0.1"),
            "requires the loopback SSH tunnel"
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        url.set_port(Some(listener.local_addr().unwrap().port()))
            .unwrap();
        let mut tasks = JoinSet::new();
        let bytes = Arc::new(AtomicU64::new(0));
        let meter = bytes.clone();
        let (switch, mut commands) =
            tokio::sync::mpsc::channel::<(bool, tokio::sync::oneshot::Sender<()>)>(1);
        tasks.spawn(async move {
            let mut disconnected=false;
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    Some((down,ack))=commands.recv()=>{
                        assert_ne!(down,disconnected);
                        disconnected=down;
                        if down {connections.shutdown().await;}
                        ack.send(()).unwrap();
                    }
                    inbound=listener.accept()=>{
                        let (local,_) = inbound.unwrap();
                        if disconnected {drop(local);continue;}
                        let sent=meter.clone();
                        let mut gate=gate.clone();
                        connections.spawn(async move{
                            let remote=TcpStream::connect(target).await.unwrap();
                            local.set_nodelay(true).unwrap();
                            remote.set_nodelay(true).unwrap();
                            let (mut source,mut response)=local.into_split();
                            let (mut reply,mut upstream)=remote.into_split();
                            let forward=async {
                                let mut buf=[0u8;16384];
                                loop {
                                    let n=source.read(&mut buf).await?;
                                    if n==0 {return upstream.shutdown().await;}
                                    sent.fetch_add(n as u64,Ordering::Relaxed);
                                    upstream.write_all(&buf[..n]).await?;
                                }
                            };
                            let inbound=async {
                                let mut buf=[0u8;16384];
                                loop {
                                    let n=reply.read(&mut buf).await?;
                                    if n==0 {return response.shutdown().await;}
                                    if let Some(rx)=&mut gate {
                                        if rx.wait_for(|hold| !*hold).await.is_err(){return response.shutdown().await;}
                                    }
                                    response.write_all(&buf[..n]).await?;
                                }
                            };
                            let _=tokio::try_join!(forward,inbound);
                        });
                    }
                    Some(done)=connections.join_next(), if !connections.is_empty()=>done.unwrap(),
                }
            }
        });
        Self {
            url: url.into(),
            bytes,
            tasks,
            switch,
        }
    }
    pub(super) async fn suspend(&self, down: bool) {
        assert!(self.bytes() > 0);
        let (ack, confirmed) = tokio::sync::oneshot::channel();
        self.switch.send((down, ack)).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), confirmed)
            .await
            .unwrap()
            .unwrap();
    }
    pub(super) fn bytes(&self) -> u64 {
        assert!(!self.tasks.is_empty());
        self.bytes.load(Ordering::Relaxed)
    }
    pub(super) async fn disconnect(mut self) {
        assert!(!self.tasks.is_empty());
        self.tasks.shutdown().await;
    }
}
