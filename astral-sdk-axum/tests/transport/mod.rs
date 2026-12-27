mod websocket;
use super::{input, Harness, UnifiedBusinessError, BUDGET};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::StatusCode,
    routing::any,
    Router,
};
use std::sync::Arc;
use tower::ServiceExt;

async fn handler(State(server): State<Arc<Harness>>, req: Request) -> StatusCode {
    let (parts, body) = req.into_parts();
    let Ok(body) = to_bytes(body, 1024).await else {
        return StatusCode::BAD_REQUEST;
    };
    if !body.is_empty() {
        return StatusCode::BAD_REQUEST;
    }
    let facts = server.owner.lock().unwrap().record();
    match server
        .api()
        .write(
            input(&server, &parts, &facts, "http"),
            &body,
            b"",
            &server.claims,
            BUDGET,
        )
        .await
    {
        Ok(_) => StatusCode::OK,
        Err(UnifiedBusinessError::Request(_)) => StatusCode::BAD_REQUEST,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}
#[tokio::test]
async fn axum_binds_real_parts_and_rejects_undeclared_methods_and_targets_before_dispatch() {
    let server = Arc::new(Harness::start().await);
    let router = Router::new()
        .route("/records/{id}", any(handler))
        .with_state(server.clone());
    for (method, id, body) in [
        ("DELETE", 1, ""),
        ("HEAD", 1, ""),
        ("PUT", 2, ""),
        ("PUT", 1, "unexpected"),
    ] {
        let request = axum::http::Request::builder()
            .method(method)
            .uri(format!("/records/{id}"))
            .body(Body::from(body))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(request).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(server.calls(), 0);
    let request = axum::http::Request::put("/records/1")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.oneshot(request).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(server.calls(), 1);
    assert_eq!(server.owner.lock().unwrap().record().revision, 2);
}
