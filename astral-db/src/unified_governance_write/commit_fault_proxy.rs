//! Loopback-only MySQL test proxy for COMMIT and post-COMMIT disconnects.

use std::{
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

/// Hold the first successful COMMIT reply until the test releases it, then
/// transparently serve the independent reconciliation connection.
pub(super) async fn start_holding_commit_response(
    upstream: SocketAddr,
) -> io::Result<(
    SocketAddr,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
    JoinHandle<io::Result<()>>,
)> {
    if !upstream.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-loopback upstream",
        ));
    }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let (seen_sender, seen) = tokio::sync::oneshot::channel();
    let (release, release_receiver) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut seen_sender = Some(seen_sender);
        let mut release_receiver = Some(release_receiver);
        loop {
            let (client, _) = listener.accept().await?;
            let server = TcpStream::connect(upstream).await?;
            client.set_nodelay(true)?;
            server.set_nodelay(true)?;
            let (client_read, mut client_write) = client.into_split();
            let (mut server_read, server_write) = server.into_split();
            let commit_sent = Arc::new(AtomicBool::new(false));
            let forward = forward_client(client_read, server_write, Arc::clone(&commit_sent));
            let response = async {
                loop {
                    let bytes = packet(&mut server_read).await?;
                    if commit_sent.load(Ordering::SeqCst) && seen_sender.is_some() {
                        if bytes.get(4) != Some(&0) {
                            return Err::<(), io::Error>(io::Error::other(
                                "COMMIT was not acknowledged",
                            ));
                        }
                        let _ = seen_sender.take().unwrap().send(());
                        release_receiver
                            .take()
                            .unwrap()
                            .await
                            .map_err(|_| io::Error::other("test release dropped"))?;
                    }
                    client_write.write_all(&bytes).await?;
                }
            };
            tokio::select! { _ = forward => {}, _ = response => {} }
            if commit_sent.load(Ordering::SeqCst) {
                break;
            }
        }
        loop {
            let (mut client, _) = listener.accept().await?;
            let mut server = TcpStream::connect(upstream).await?;
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    Ok((address, seen, release, task))
}

#[tokio::test]
async fn holding_proxy_rejects_non_loopback_upstream() {
    let remote = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 1));
    assert!(start_holding_commit_response(remote).await.is_err());
}

async fn packet<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let length =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    let mut bytes = Vec::with_capacity(length + header.len());
    bytes.extend_from_slice(&header);
    bytes.resize(length + header.len(), 0);
    reader.read_exact(&mut bytes[header.len()..]).await?;
    Ok(bytes)
}

async fn forward_client<R, W>(
    mut reader: R,
    mut writer: W,
    commit_sent: Arc<AtomicBool>,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let bytes = packet(&mut reader).await?;
        if bytes.get(4..) == Some(b"\x03COMMIT".as_slice()) {
            commit_sent.store(true, Ordering::SeqCst);
        }
        writer.write_all(&bytes).await?;
    }
}

/// Forward one connection until the server returns the COMMIT response, then
/// close. If forwarding the response, accept and drop the next connection as
/// evidence that post-COMMIT verification was attempted. The result reports
/// an OK packet; durable state must be inspected independently.
pub(super) async fn start(
    upstream: SocketAddr,
    forward_commit_response: bool,
) -> io::Result<(SocketAddr, JoinHandle<io::Result<bool>>)> {
    start_skipping_closed_connections(upstream, forward_commit_response, 0).await
}

/// Allow at most two earlier, uncommitted connections to close before faulting
/// the next COMMIT. This supports bounded independent schema checks before the
/// source transaction.
pub(super) async fn start_skipping_closed_connections(
    upstream: SocketAddr,
    forward_commit_response: bool,
    max_closed: usize,
) -> io::Result<(SocketAddr, JoinHandle<io::Result<bool>>)> {
    if !upstream.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-loopback upstream",
        ));
    }
    if max_closed > 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid close budget",
        ));
    }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let mut closed = 0;
        let committed = loop {
            let (client, _) = listener.accept().await?;
            let server = TcpStream::connect(upstream).await?;
            client.set_nodelay(true)?;
            server.set_nodelay(true)?;
            let (client_read, mut client_write) = client.into_split();
            let (mut server_read, server_write) = server.into_split();
            let commit_sent = Arc::new(AtomicBool::new(false));
            let request_flag = Arc::clone(&commit_sent);
            let response_flag = Arc::clone(&commit_sent);
            let to_server = forward_client(client_read, server_write, request_flag);
            let to_client = async move {
                loop {
                    let bytes = packet(&mut server_read).await?;
                    if response_flag.load(Ordering::SeqCst) {
                        let ok = bytes.get(4) == Some(&0);
                        if forward_commit_response {
                            client_write.write_all(&bytes).await?;
                        }
                        return Ok(ok);
                    }
                    client_write.write_all(&bytes).await?;
                }
            };
            let result = tokio::select! {
                result = to_server => result,
                result = to_client => result,
            };
            match result {
                Ok(committed) => break committed,
                Err(error)
                    if !commit_sent.load(Ordering::SeqCst)
                        && closed < max_closed
                        && matches!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                        ) =>
                {
                    closed += 1;
                }
                Err(error) => return Err(error),
            }
        };
        if committed && forward_commit_response {
            let (verification_connection, _) = listener.accept().await?;
            drop(verification_connection);
        }
        Ok(committed)
    });
    Ok((address, task))
}
