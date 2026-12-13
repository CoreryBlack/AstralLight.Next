//! TCP forwarding for a single TrustGraph process. Pause both directions,
//! including new connections, while leaving its HTTP and MySQL paths intact.
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet},
};

#[derive(Default)]
struct Traffic {
    streams: Vec<Vec<u8>>,
    held: usize,
    trigger: Option<watch::Sender<bool>>,
}

pub(super) struct Gate {
    pub(super) addr: SocketAddr,
    pause: watch::Sender<bool>,
    traffic: Arc<Mutex<Traffic>>,
    task: JoinHandle<()>,
}

impl Gate {
    pub(super) async fn new(target: SocketAddr) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (pause, rx) = watch::channel(false);
        let traffic = Arc::new(Mutex::new(Traffic::default()));
        let capture = traffic.clone();
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                let (client, _) = listener.accept().await.unwrap();
                let server = TcpStream::connect(target).await.unwrap();
                let (client_in, client_out) = client.into_split();
                let (server_in, server_out) = server.into_split();
                let index = {
                    let mut t = capture.lock().unwrap();
                    assert!(t.streams.len() < 32);
                    t.streams.push(Vec::new());
                    t.streams.len() - 1
                };
                let (a, b) = (rx.clone(), rx.clone());
                let record = capture.clone();
                tasks.spawn(async move {
                    tokio::select! {
                        _=forward(client_in,server_out,a,None)=>{},
                        _=forward(server_in,client_out,b,Some((record,index)))=>{},
                    }
                });
            }
        });
        Self {
            addr,
            pause,
            traffic,
            task,
        }
    }

    pub(super) fn block(&self, blocked: bool) {
        self.pause.send(blocked).unwrap()
    }

    pub(super) fn pause_on_publish(&self) {
        self.traffic.lock().unwrap().trigger = Some(self.pause.clone());
    }

    pub(super) fn held(&self) -> usize {
        self.traffic.lock().unwrap().held
    }

    pub(super) fn observed(&self, wire: &[u8]) -> bool {
        self.deliveries(wire) > 0
    }

    pub(super) fn deliveries(&self, wire: &[u8]) -> usize {
        self.traffic
            .lock()
            .unwrap()
            .streams
            .iter()
            .map(|s| s.windows(wire.len()).filter(|b| *b == wire).count())
            .sum()
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.task.abort()
    }
}

async fn forward(
    mut input: tokio::net::tcp::OwnedReadHalf,
    mut output: tokio::net::tcp::OwnedWriteHalf,
    mut blocked: watch::Receiver<bool>,
    capture: Option<(Arc<Mutex<Traffic>>, usize)>,
) -> std::io::Result<()> {
    let mut buf = [0; 16384];
    loop {
        let n = input.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        if let Some((state, index)) = &capture {
            let mut t = state.lock().unwrap();
            let stream = &mut t.streams[*index];
            assert!(stream.len() + n <= 2 * 1024 * 1024);
            stream.extend_from_slice(&buf[..n]);
            // Inspect a rolling byte window so splitting a frame across TCP reads
            // cannot bypass the pause. The canonical notice is verified separately.
            let marker = br#""phase":"PUBLISHED""#;
            if stream[stream.len().saturating_sub(n + marker.len())..]
                .windows(marker.len())
                .any(|w| w == marker)
            {
                if let Some(pause) = t.trigger.take() {
                    pause.send(true).unwrap();
                }
            }
            if *blocked.borrow() {
                t.held += n
            }
        }
        if blocked.wait_for(|stop| !*stop).await.is_err() {
            return Ok(());
        }
        output.write_all(&buf[..n]).await?;
    }
}
