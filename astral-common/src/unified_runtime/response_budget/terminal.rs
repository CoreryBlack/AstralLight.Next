//! A single HTTP/1 response owns the connection until its last flush.
//! Hyper may already have consumed the body while bytes remain in its queue.
use super::{Arc, ArcSwapOption, Ordering, Slot};
use axum::{
    extract::{
        connect_info::{ConnectInfo, Connected},
        Request,
    },
    middleware::Next,
    response::Response,
    serve::{IncomingStream, Listener},
};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};

pub struct TerminalListener(pub TcpListener);
pub struct TerminalStream {
    stream: TcpStream,
    sink: TerminalConnection,
}

#[derive(Clone)]
pub struct TerminalConnection {
    slot: Arc<ArcSwapOption<Slot>>,
    peer: SocketAddr,
}

#[derive(Clone, Copy)]
pub(super) struct OnWire;
#[derive(Clone)]
pub(super) struct Pending(pub(super) Arc<Slot>);

impl TerminalConnection {
    fn new(peer: SocketAddr) -> Self {
        Self {
            slot: Arc::new(ArcSwapOption::empty()),
            peer,
        }
    }
    fn adopt(&self, mut response: Response) -> Result<Response, axum::http::StatusCode> {
        if let Some(Pending(slot)) = response.extensions_mut().remove::<Pending>() {
            if self
                .slot
                .compare_and_swap(&None::<Arc<Slot>>, Some(slot))
                .is_some()
            {
                return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        Ok(response)
    }
    fn write(&self, write: impl FnOnce() -> io::Result<usize>) -> io::Result<usize> {
        let slot = self.slot.load();
        let Some(slot) = slot.as_ref() else {
            return write();
        };
        let expired = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "revoked or expired response",
            )
        };
        let permit = slot.permit.load();
        let state = permit.as_ref().ok_or_else(expired)?;
        // A concurrent cut may concern a different tenant. Yield without
        // sending anything, then re-enter and validate again. A revoked or
        // expired response must never be rescheduled as a new admission.
        let busy = || {
            if state.current() {
                io::ErrorKind::WouldBlock.into()
            } else {
                expired()
            }
        };
        // The single-gate path does no heap allocation per socket write.
        let _first = match state.gates.first() {
            Some(gate) => Some(gate.enter().ok_or_else(busy)?),
            None => None,
        };
        let mut rest = Vec::new();
        for gate in state.gates.iter().skip(1) {
            rest.push(gate.enter().ok_or_else(busy)?);
        }
        if !state.current() {
            return Err(expired());
        }
        let written = write()?;
        if written != 0 {
            slot.submitted.store(true, Ordering::Release);
        }
        Ok(written)
    }
    fn flushed(&self) {
        let old = self.slot.load();
        // A flush while waiting for a handler or after rebuffering may be
        // empty. It cannot settle an unsent response, even a header-only
        // denial. Consume progress on partial flushes as well.
        if old.as_ref().is_some_and(|s| {
            s.submitted.swap(false, Ordering::AcqRel) && s.completed.load(Ordering::Acquire)
        }) {
            self.slot.compare_and_swap(&*old, None);
        }
    }
}

impl Listener for TerminalListener {
    type Io = TerminalStream;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, peer) = Listener::accept(&mut self.0).await;
        (
            TerminalStream {
                stream,
                sink: TerminalConnection::new(peer),
            },
            peer,
        )
    }
    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.0.local_addr()
    }
}
impl Connected<IncomingStream<'_, TerminalListener>> for TerminalConnection {
    fn connect_info(socket: IncomingStream<'_, TerminalListener>) -> Self {
        socket.io().sink.clone()
    }
}

pub async fn bind_terminal(
    ConnectInfo(sink): ConnectInfo<TerminalConnection>,
    mut request: Request,
    next: Next,
) -> Result<Response, axum::http::StatusCode> {
    // An HTTP/2 stream would need its own terminal, never share admission.
    if !matches!(
        request.version(),
        axum::http::Version::HTTP_10 | axum::http::Version::HTTP_11
    ) {
        return Err(axum::http::StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    request.extensions_mut().insert(ConnectInfo(sink.peer));
    // A local WAL acknowledgement may win the response while the original
    // handler continues in the background. Only the selected HTTP response
    // owns the socket. Late handlers must never arm a reused connection.
    request.extensions_mut().insert(OnWire);
    sink.adopt(next.run(request).await)
}

impl AsyncRead for TerminalStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for TerminalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.stream.poll_write_ready(cx))?;
        match this.sink.write(|| this.stream.try_write(data)) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // Never spin inside a poll, including when the gate, rather
                // than the TCP socket, temporarily prevented the submission.
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            result => Poll::Ready(result),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(Pin::new(&mut this.stream).poll_flush(cx))?;
        this.sink.flushed();
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{retain_output, DeliveryState};
    use super::*;
    use axum::body::{to_bytes, Body};
    use std::{sync::atomic::AtomicBool, time::Duration};
    use tokio::time::Instant;

    #[tokio::test]
    async fn detached_handler_cannot_reserve_the_next_http_response() {
        let sink = TerminalConnection::new(([127, 0, 0, 1], 0).into());
        let protected = || {
            retain_output(
                Response::new(Body::from("private")),
                DeliveryState::default(),
                Instant::now() + Duration::from_secs(2),
                true,
            )
        };
        let detached = protected();
        let receipt = sink.adopt(Response::new(Body::empty())).unwrap();
        assert!(sink.slot.load().is_none());
        drop(receipt);
        let selected = sink.adopt(protected()).unwrap();
        drop(detached);
        assert!(sink.slot.load().is_some());
        assert!(sink.adopt(protected()).is_err());
        assert_eq!(to_bytes(selected.into_body(), 16).await.unwrap(), "private");
        assert_eq!(sink.write(|| Ok(7)).unwrap(), 7);
        sink.flushed();
        assert!(sink.slot.load().is_none());
    }

    #[tokio::test]
    async fn revoked_after_last_body_poll_cannot_reach_socket() {
        for empty in [false, true] {
            let sink = TerminalConnection::new(([127, 0, 0, 1], 0).into());
            let valid = Arc::new(AtomicBool::new(true));
            let flag = valid.clone();
            let mut state = DeliveryState::default();
            state
                .checks
                .push(Box::new(move || flag.load(Ordering::Acquire)));
            let response = retain_output(
                Response::new(if empty {
                    Body::empty()
                } else {
                    Body::from("data")
                }),
                state,
                Instant::now() + Duration::from_secs(2),
                true,
            );
            let response = sink.adopt(response).unwrap();
            let _ = to_bytes(response.into_body(), 16).await.unwrap();
            sink.flushed();
            assert!(sink.slot.load().is_some());
            assert_eq!(sink.write(|| Ok(0)).unwrap(), 0);
            sink.flushed();
            assert!(sink.slot.load().is_some());
            assert_eq!(sink.write(|| Ok(42)).unwrap(), 42);
            valid.store(false, Ordering::Release);
            assert!(sink.write(|| panic!("sent revoked data")).is_err());
            sink.flushed();
            assert!(sink.slot.load().is_none());
        }
    }
}

#[cfg(test)]
mod socket;
