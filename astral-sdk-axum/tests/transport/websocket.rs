use crate::{read, send_frame, Harness};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::Response,
    routing::get,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

#[derive(Clone)]
struct SocketState {
    server: Arc<Harness>,
    sequence: Arc<AtomicUsize>,
}
async fn upgrade(State(state): State<SocketState>, upgrade: WebSocketUpgrade) -> Response {
    upgrade
        .max_message_size(4096)
        .on_upgrade(move |socket| frames(state, socket))
}
async fn frames(state: SocketState, mut socket: WebSocket) {
    let server = &state.server;
    let next = || format!("frame-{}", state.sequence.fetch_add(1, Ordering::SeqCst));
    let facts = server.owner.lock().unwrap().stream("1", "stream");
    if !read(server, "/streams/1/open", &facts, &next())
        .await
        .is_ok_and(|r| r.body == b"READY")
    {
        let _ = socket.send(Message::Text("DENIED".into())).await;
        return;
    }
    socket.send(Message::Text("READY".into())).await.unwrap();
    while let Some(Ok(Message::Text(content))) = socket.next().await {
        let accepted = send_frame(server, &next(), content.as_bytes())
            .await
            .is_ok();
        socket
            .send(Message::Text(
                if accepted { "ACCEPTED" } else { "DENIED" }.into(),
            ))
            .await
            .unwrap();
        if !accepted {
            break;
        }
    }
}
struct Runner(tokio::task::JoinHandle<()>);
impl Drop for Runner {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[tokio::test]
async fn websocket_checks_handshake_every_frame_and_reconnect_after_revocation() {
    let state = SocketState {
        server: Arc::new(Harness::start().await),
        sequence: Arc::new(AtomicUsize::new(1)),
    };
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let url = format!("ws://{}/socket", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/socket", get(upgrade))
        .with_state(state.clone());
    let runner = Runner(tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    }));
    let exercise = async {
        let (mut socket, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert_eq!(
            socket.next().await.unwrap().unwrap().into_text().unwrap(),
            "READY"
        );
        socket
            .send(tokio_tungstenite::tungstenite::Message::Text(
                "hello".into(),
            ))
            .await
            .unwrap();
        assert_eq!(
            socket.next().await.unwrap().unwrap().into_text().unwrap(),
            "ACCEPTED"
        );
        state.server.owner.lock().unwrap().revoke();
        socket
            .send(tokio_tungstenite::tungstenite::Message::Text(
                "blocked".into(),
            ))
            .await
            .unwrap();
        assert_eq!(
            socket.next().await.unwrap().unwrap().into_text().unwrap(),
            "DENIED"
        );
        let (mut reconnect, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert_eq!(
            reconnect
                .next()
                .await
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap(),
            "DENIED"
        );
        assert_eq!(state.server.owner.lock().unwrap().effects(), 1);
        assert_eq!(state.server.calls(), 4);
    };
    tokio::time::timeout(Duration::from_secs(5), exercise)
        .await
        .unwrap();
    drop(runner);
}
