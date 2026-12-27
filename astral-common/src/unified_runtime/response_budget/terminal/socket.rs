//! Exercise the real AsyncWrite boundary on an ephemeral loopback pair.
//! The peer records bytes accepted by the kernel separately from any frames
//! already pulled by a buffering HTTP encoder.
use super::super::{retain_output, DeliveryState};
use super::*;
use astral_types::unified_authorization::AuthorizationId;
use axum::body::{Body, HttpBody};
use futures_util::{future::poll_fn, stream};
use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
use std::{convert::Infallible, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Semaphore,
    time::{timeout, Instant},
};

const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n";
fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

async fn pair() -> (TerminalStream, TcpStream) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let mut terminal = TerminalListener(listener);
    let (accepted, reader) =
        tokio::join!(Listener::accept(&mut terminal), TcpStream::connect(address));
    (accepted.0, reader.unwrap())
}

#[tokio::test]
async fn cut_at_each_http1_boundary_stops_only_unsubmitted_bytes() {
    // 0 before headers, 1 before first frame, 2 between frames,
    // 3 after the encoder has already consumed the final frame.
    for point in 0..=3 {
        let (mut writer, mut peer) = pair().await;
        let budget = Arc::new(Semaphore::new(1));
        let fence = Arc::new(LocalRequestFence::new(16, 16).unwrap());
        let initial = fence.recovery_checkpoint().unwrap();
        fence
            .record_recovery_completed(
                &initial,
                initial.next_local_generation().unwrap(),
                &[42; 32],
            )
            .unwrap();
        let target = LocalFenceScope::Card {
            tenant: id(1),
            card: id(2),
        };
        let observation = fence.observe(&[target]).unwrap();
        let mut state = DeliveryState::default();
        state.gates.push(fence.terminal_gate());
        state
            .slots
            .push(budget.clone().try_acquire_owned().unwrap());
        let check = fence.clone();
        state
            .checks
            .push(Box::new(move || check.can_finish_response(&observation)));
        let stream = stream::iter([Ok::<_, Infallible>("one"), Ok("two")]);
        let response = retain_output(
            Response::new(Body::from_stream(stream)),
            state,
            Instant::now() + Duration::from_secs(3),
            true,
        );
        let response = writer.sink.adopt(response).unwrap();
        let mut body = response.into_body();
        let mut emitted = Vec::new();
        if point >= 1 {
            writer.write_all(HEAD).await.unwrap();
            emitted.extend_from_slice(HEAD);
            writer.flush().await.unwrap();
        }
        if point >= 2 {
            let frame = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                .await
                .unwrap()
                .unwrap();
            let data = frame.into_data().unwrap();
            writer.write_all(&data).await.unwrap();
            emitted.extend_from_slice(&data);
            writer.flush().await.unwrap();
        }
        if point == 3 {
            let last = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(last.into_data().unwrap(), &b"two"[..]);
            assert!(poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                .await
                .is_none());
        }
        // An idle flush after polling the buffered last frame cannot
        // discharge an earlier successful write of headers or frame one.
        writer.flush().await.unwrap();
        fence.begin(id(3), [4; 32], &[target]).unwrap();
        assert_eq!(budget.available_permits(), 0);
        assert!(!fence.operation_drained(id(3), [4; 32]).unwrap());
        if point < 3 {
            assert!(poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                .await
                .unwrap()
                .is_err());
        }
        let refused = if point == 0 { HEAD } else { b"two" };
        assert_eq!(
            writer.write_all(refused).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(body);
        drop(writer);
        let mut accepted = Vec::new();
        timeout(Duration::from_secs(2), peer.read_to_end(&mut accepted))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted, emitted, "cut point {point}");
        assert_eq!(budget.available_permits(), 1);
        assert!(fence.operation_drained(id(3), [4; 32]).unwrap());
    }
}

#[tokio::test]
async fn cancellation_and_unpolled_disconnect_return_the_last_slot() {
    for disconnected in [true, false] {
        let (writer, peer) = pair().await;
        let budget = Arc::new(Semaphore::new(1));
        let mut state = DeliveryState::default();
        state
            .slots
            .push(budget.clone().try_acquire_owned().unwrap());
        let response = retain_output(
            Response::new(Body::from("not sent")),
            state,
            Instant::now() + Duration::from_secs(2),
            true,
        );
        let response = writer.sink.adopt(response).unwrap();
        assert_eq!(budget.available_permits(), 0);
        if disconnected {
            drop(peer);
        }
        drop(response);
        assert_eq!(budget.available_permits(), 0);
        drop(writer);
        assert_eq!(budget.available_permits(), 1);
    }
}
