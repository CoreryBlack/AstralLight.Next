use super::{
    is_login_route, prepare_request, undispatched, LocalScopeUndispatched, MAX_LOGIN_BODY_BYTES,
};
use astral_common::config::AppConfig;
use axum::{body::Body, extract::Request, http::StatusCode};

// memory—v1: Keep the local duplicate in sync without exporting an Identity API.
#[test]
fn login_bound_matches_identity_and_canonical_route_contract() {
    let identity = include_str!("../../../astral-identity/src/memory_v1_service.rs")
        .split_once("\n#[cfg(test)]\nmod tests {")
        .unwrap()
        .0;
    let gateway = include_str!("../runtime.rs")
        .split_once("\n#[cfg(test)]\nmod tests {")
        .unwrap()
        .0;
    assert!(identity.contains("const MAX_LOGIN_BODY_BYTES: usize = 8 * 1024;"));
    assert!(identity.contains("to_bytes(request.into_body(), MAX_LOGIN_BODY_BYTES)"));
    assert!(identity.contains(".route(\"/api/v1/auth/sessions\", post(login))"));
    assert!(identity.contains("\"BODY_TOO_LARGE\""));
    assert!(gateway.contains("post(proxy::forward_to_identity_sessions_root)"));
    assert!(!is_login_route(
        &axum::http::Method::POST,
        "/api/v1/auth/login"
    ));
    assert!(!is_login_route(
        &axum::http::Method::POST,
        "/api/v1/auth/sessions/refresh"
    ));
    assert!(!is_login_route(
        &axum::http::Method::GET,
        "/api/v1/auth/sessions"
    ));
}

// memory—v1: In-process dispatch uses preparation; frames need no length header.
#[tokio::test]
async fn login_body_bound_preserves_other_routes_and_error_envelope() {
    use axum::body::to_bytes;
    use std::convert::Infallible;

    let config = AppConfig::default();
    for size in [MAX_LOGIN_BODY_BYTES - 1, MAX_LOGIN_BODY_BYTES] {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/sessions?next=home")
            .body(Body::from(vec![b'x'; size]))
            .unwrap();
        let prepared = prepare_request(&config, "/api/v1/auth/sessions", req)
            .await
            .unwrap_or_else(|_| panic!("{size} bytes must be accepted"));
        assert_eq!(prepared.body.len(), size);
    }
    for framed in [false, true] {
        let body = if framed {
            Body::from_stream(futures_util::stream::iter(vec![
                Ok::<_, Infallible>(bytes::Bytes::from(vec![b'x'; 4096])),
                Ok(bytes::Bytes::from(vec![b'x'; 4096])),
                Ok(bytes::Bytes::from_static(b"x")),
            ]))
        } else {
            Body::from(vec![b'x'; MAX_LOGIN_BODY_BYTES + 1])
        };
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/sessions")
            .body(body)
            .unwrap();
        assert!(!req
            .headers()
            .contains_key(axum::http::header::CONTENT_LENGTH));
        let response = match prepare_request(&config, "/api/v1/auth/sessions", req).await {
            Ok(_) => panic!("oversized login accepted"),
            Err(response) => *response,
        };
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response.headers()[axum::http::header::CACHE_CONTROL],
            "no-store"
        );
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["success"], false);
        assert_eq!(body["code"], 413);
        assert_eq!(body["reasonCode"], "BODY_TOO_LARGE");
        assert_eq!(body["message"], "request body is too large");
    }
    let path = "/api/v1/auth/sessions";
    let frames: Vec<Result<bytes::Bytes, std::io::Error>> = vec![
        Ok(bytes::Bytes::from_static(b"left")),
        Ok(bytes::Bytes::new()),
        Ok(bytes::Bytes::from_static(b"+")),
        Ok(bytes::Bytes::from_static(b"right")),
    ];
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .body(Body::from_stream(futures_util::stream::iter(frames)))
        .unwrap();
    let buffered = prepare_request(&config, path, req)
        .await
        .unwrap_or_else(|_| panic!("framed login within bound"));
    assert_eq!(buffered.body.as_ref(), b"left+right");
    let broken = futures_util::stream::iter([
        Ok(bytes::Bytes::from_static(b"partial")),
        Err(std::io::Error::other("fixture body read failed")),
    ]);
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .body(Body::from_stream(broken))
        .unwrap();
    let response = undispatched(
        *prepare_request(&config, path, req)
            .await
            .err()
            .expect("invalid login body"),
    );
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .body(Body::from(vec![0; MAX_LOGIN_BODY_BYTES + 1]))
        .unwrap();
    // No network client is needed: preparation must stop before building the URL.
    let rejected = undispatched(
        *prepare_request(&config, path, req)
            .await
            .err()
            .expect("invalid login body"),
    );
    assert_eq!(rejected.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(rejected
        .extensions()
        .get::<LocalScopeUndispatched>()
        .is_some());
    for (method, path) in [
        ("POST", "/api/v1/auth/sessions/refresh"),
        ("POST", "/api/v1/auth/login"),
        ("GET", "/api/v1/auth/sessions"),
        ("POST", "/main/api/v1/test"),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::from(vec![b'x'; MAX_LOGIN_BODY_BYTES + 1]))
            .unwrap();
        let prepared = prepare_request(&config, path, req)
            .await
            .unwrap_or_else(|_| panic!("unexpected bound for {method} {path}"));
        assert_eq!(prepared.body.len(), MAX_LOGIN_BODY_BYTES + 1);
    }
}
