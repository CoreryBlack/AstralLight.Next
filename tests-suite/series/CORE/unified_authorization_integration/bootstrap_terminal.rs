//! Check the actual HTTP/1 write boundary, including header-only DENY.
//! Buffer after the final body poll, then cut the actor before socket output.
use super::{
    id, signed_collection_request, AuthorizationId, CandidateIdentity, UnifiedGatewayContext,
    CAPTURE_DEADLINE,
};
use astral_common::unified_runtime::{
    bind_terminal, scoped_requests, TerminalConnection, TerminalListener,
};
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::StatusCode,
    middleware::{from_fn, Next},
    response::Response,
    Router,
};
use policy_engine::unified_request_fence::{LocalFenceScope, LocalRequestFence};
use sqlx::MySqlPool;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, Notify},
};

struct Buffered {
    status: StatusCode,
    audit: Option<AuthorizationId>,
    bytes: usize,
}

async fn cut_before_write(
    router: Router,
    context: &UnifiedGatewayContext,
    path: &str,
    fence: &LocalRequestFence,
    identity: CandidateIdentity,
) -> Buffered {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, stop) = oneshot::channel();
    let (ready, mut buffered) = mpsc::channel(1);
    let resume = Arc::new(Notify::new());
    let release = resume.clone();
    let app = scoped_requests(router)
        .layer(from_fn(move |request: Request, next: Next| {
            let ready = ready.clone();
            let release = release.clone();
            async move {
                let (parts, body) = next.run(request).await.into_parts();
                let bytes = to_bytes(body, 64 * 1024).await.unwrap();
                let audit = parts
                    .headers
                    .get("x-authorization-audit-id")
                    .map(|value| value.to_str().unwrap().parse().unwrap());
                ready
                    .send(Buffered {
                        status: parts.status,
                        audit,
                        bytes: bytes.len(),
                    })
                    .await
                    .unwrap();
                release.notified().await;
                Response::from_parts(parts, Body::from(bytes))
            }
        }))
        .layer(from_fn(bind_terminal));
    let server = axum::serve(
        TerminalListener(listener),
        app.into_make_service_with_connect_info::<TerminalConnection>(),
    )
    .with_graceful_shutdown(async move {
        let _ = stop.await;
    });
    let operation = id();
    let digest = [86; 32];
    let scope = LocalFenceScope::Card {
        tenant: identity.tenant_id,
        card: identity.user_card_id,
    };
    let client = async {
        let mut peer = TcpStream::connect(addr).await.unwrap();
        let request = signed_collection_request(context, path);
        let mut data =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n").into_bytes();
        for (name, value) in request.headers() {
            data.extend_from_slice(name.as_str().as_bytes());
            data.extend_from_slice(b": ");
            data.extend_from_slice(value.as_bytes());
            data.extend_from_slice(b"\r\n");
        }
        data.extend_from_slice(b"\r\n");
        peer.write_all(&data).await.unwrap();
        let observed = buffered.recv().await.expect("missing buffered response");
        fence.begin(operation, digest, &[scope]).unwrap();
        assert_eq!(fence.operation_drained(operation, digest), Ok(false));
        resume.notify_one();
        let mut wire = [0_u8; 1];
        match peer.read(&mut wire).await {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            _ => panic!("revoked output reached the client"),
        }
        shutdown.send(()).unwrap();
        observed
    };
    let (server, observed) = tokio::time::timeout(CAPTURE_DEADLINE, async {
        tokio::join!(async { server.await }, client)
    })
    .await
    .expect("terminal release timed out");
    server.unwrap();
    assert_eq!(fence.operation_drained(operation, digest), Ok(true));
    fence
        .finish_after_external_reconciliation(operation, digest)
        .unwrap();
    observed
}

pub(super) async fn assert_http_response_holds_fence(
    router: Router,
    context: &UnifiedGatewayContext,
    path: &str,
    fence: &LocalRequestFence,
    identity: CandidateIdentity,
) {
    let observed = cut_before_write(router, context, path, fence, identity).await;
    assert_eq!(observed.status, StatusCode::OK);
    assert!(observed.bytes > 0);
}

pub(super) async fn assert_denial_holds_fence(
    pool: &MySqlPool,
    router: Router,
    context: &UnifiedGatewayContext,
    path: &str,
    fence: &LocalRequestFence,
    identity: CandidateIdentity,
) {
    let observed = cut_before_write(router, context, path, fence, identity).await;
    assert_eq!(observed.status, StatusCode::FORBIDDEN);
    assert_eq!(observed.bytes, 0);
    let audit = observed.audit.expect("denial audit");
    let stored: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM unified_auth_deny_audit WHERE audit_id=? AND tenant_id=?",
    )
    .bind(audit.as_bytes().as_slice())
    .bind(identity.tenant_id.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(stored, 1);
}
