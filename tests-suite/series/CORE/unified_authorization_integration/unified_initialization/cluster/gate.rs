//! Hold only the server-to-client stream carrying the selected business
//! notice. The other connections, including votes and priority cuts, stay live.
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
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
    trigger: Option<(&'static [u8], watch::Sender<bool>)>,
}

pub(super) struct Gate {
    pub(super) addr: SocketAddr,
    pause: watch::Sender<bool>,
    traffic: Arc<Mutex<Traffic>>,
    task: JoinHandle<()>,
    opened: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
}

struct ActiveConnection(Arc<AtomicUsize>);
impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Gate {
    pub(super) async fn new(target: SocketAddr) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (pause, rx) = watch::channel(false);
        let traffic = Arc::new(Mutex::new(Traffic::default()));
        let capture = traffic.clone();
        let opened = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let opened_task = opened.clone();
        let active_task = active.clone();
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                let (client, _) = listener.accept().await.unwrap();
                opened_task.fetch_add(1, Ordering::AcqRel);
                active_task.fetch_add(1, Ordering::AcqRel);
                let active_connection = ActiveConnection(active_task.clone());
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
                    let _active_connection = active_connection;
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
            opened,
            active,
        }
    }

    pub(super) fn opened(&self) -> usize {
        self.opened.load(Ordering::Acquire)
    }

    pub(super) fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub(super) fn blocked(&self) -> bool {
        *self.pause.borrow()
    }

    pub(super) fn block(&self, blocked: bool) {
        self.pause.send(blocked).unwrap()
    }

    pub(super) fn pause_on_prepare(&self) {
        self.traffic.lock().unwrap().trigger = Some((br#""phase":"PREPARE""#, self.pause.clone()));
    }
    pub(super) fn pause_on_publish(&self) {
        self.traffic.lock().unwrap().trigger =
            Some((br#""phase":"PUBLISHED""#, self.pause.clone()));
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
    let mut selected = false;
    loop {
        let n = input.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        if let Some((state, index)) = &capture {
            let mut t = state.lock().unwrap();
            let stream = &mut t.streams[*index];
            // Keep a bounded window of AMQP bytes per connection. This
            // also covers fragmented markers crossing a TCP read boundary.
            if stream.len() + n > 2 * 1024 * 1024 {
                stream.drain(..1024 * 1024);
            }
            stream.extend_from_slice(&buf[..n]);
            if let Some((marker, _)) = &t.trigger {
                let stream = &t.streams[*index];
                if stream[stream.len().saturating_sub(n + marker.len())..]
                    .windows(marker.len())
                    .any(|w| w == *marker)
                {
                    let (_, pause) = t.trigger.take().unwrap();
                    selected = true;
                    pause.send(true).unwrap();
                }
            }
            if selected && *blocked.borrow() {
                t.held += n;
            }
        }
        if selected && blocked.wait_for(|stop| !*stop).await.is_err() {
            return Ok(());
        }
        selected = false;
        output.write_all(&buf[..n]).await?;
    }
}
