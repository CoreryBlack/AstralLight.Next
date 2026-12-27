//! Failure-path coverage for the exact internal Gateway forwarders.
use std::{num::NonZeroU64, sync::Arc, time::Duration};

use astral_common::{
    config::JwtTokenProfile,
    unified_gateway::{
        UnifiedAccessClaims, UNIFIED_ACCESS_TYP, UNIFIED_SDK_MAPPING_CHANGE_PATH,
        UNIFIED_SELF_CONTEXT_PATH,
    },
    unified_login_transport::UNIFIED_LOGIN_PATH,
};
use astral_types::unified_authorization::AuthorizationId;
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use tokio::{io::AsyncReadExt, net::TcpListener, task::JoinHandle};
use tower::ServiceExt;

use crate::{
    unified_governance::UnifiedGovernanceGateway, unified_login::UnifiedLoginGateway,
    unified_self_read::UnifiedSelfReadGateway,
};

fn id(byte: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([byte; 16])
}

fn token() -> (JwtTokenProfile, String) {
    let profile = JwtTokenProfile {
        algorithm: "HS256".into(),
        secret: format!("{}{}", uuid::Uuid::new_v4(), uuid::Uuid::new_v4()),
        kid: "forward-test".into(),
        issuer: "identity-test".into(),
        audience: "gateway-test".into(),
        expiry_seconds: 120,
        ..Default::default()
    };
    let now = jsonwebtoken::get_current_timestamp();
    let claims = UnifiedAccessClaims {
        claims_version: 1,
        issuer: profile.issuer.clone(),
        audience: profile.audience.clone(),
        user_id: id(1),
        token_id: id(2),
        session_id: id(3),
        family_id: id(4),
        identity_card_id: id(5),
        user_card_id: id(6),
        user_card_tenant_id: id(7),
        session_version: NonZeroU64::new(1).unwrap(),
        session_epoch: NonZeroU64::new(1).unwrap(),
        token_use: "ACCESS".into(),
        principal_kind: "PLATFORM_USER".into(),
        iat: now,
        nbf: now,
        exp: now + 60,
    };
    let mut header = Header::new(Algorithm::HS256);
    header.typ = Some(UNIFIED_ACCESS_TYP.into());
    header.kid = Some(profile.kid.clone());
    let bearer = encode(
        &header,
        &claims,
        &EncodingKey::from_secret(profile.secret.as_bytes()),
    )
    .unwrap();
    (profile, bearer)
}

/// Read a complete request, then lose its response. The listener remains
/// available briefly so a transparent second connection is observable.
async fn disconnecting_upstream() -> (String, JoinHandle<bool>) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                received.extend_from_slice(&buf[..n]);
                assert!(received.len() <= 32 * 1024);
                if let Some(end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&received[..end]).unwrap();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if received.len() >= end + 4 + length {
                        break;
                    }
                }
            }
        })
        .await
        .unwrap();
        drop(socket);
        tokio::time::timeout(Duration::from_millis(500), listener.accept())
            .await
            .is_ok()
    });
    (format!("http://{address}/"), task)
}

async fn expect_single_unknown(
    router: Router,
    request: Request<Body>,
    upstream: JoinHandle<bool>,
) -> axum::response::Response {
    let response = tokio::time::timeout(Duration::from_secs(5), router.oneshot(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        !upstream.await.unwrap(),
        "the Gateway made a second upstream connection"
    );
    response
}

#[tokio::test]
async fn internal_forwarders_do_not_replay_when_the_upstream_response_is_lost() {
    let (profile, bearer) = token();

    let (upstream, server) = disconnecting_upstream().await;
    let login = Arc::new(
        UnifiedLoginGateway::new(
            vec![42; 32],
            crate::GatewayTarget::loopback_fixture(&upstream).unwrap(),
        )
        .unwrap(),
    )
    .router();
    let request = Request::builder()
        .method("POST")
        .uri(UNIFIED_LOGIN_PATH)
        .header("content-type", "application/json")
        .body(Body::from("{\"operationId\":\"test\"}"))
        .unwrap();
    expect_single_unknown(login, request, server).await;

    let (upstream, server) = disconnecting_upstream().await;
    let governance = Arc::new(
        UnifiedGovernanceGateway::new(
            &profile,
            vec![42; 32],
            crate::GatewayTarget::loopback_fixture(&upstream).unwrap(),
        )
        .unwrap(),
    )
    .sdk_mapping_router();
    let operation = id(9);
    let request = Request::builder()
        .method("POST")
        .uri(UNIFIED_SDK_MAPPING_CHANGE_PATH)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::from(format!("{{\"operationId\":\"{operation}\"}}")))
        .unwrap();
    let response = expect_single_unknown(governance, request, server).await;
    assert_eq!(
        response.headers().get("x-operation-id").unwrap(),
        operation.to_string().as_str()
    );

    let (upstream, server) = disconnecting_upstream().await;
    let reads = Arc::new(
        UnifiedSelfReadGateway::new(
            &profile,
            vec![42; 32],
            crate::GatewayTarget::loopback_fixture(&upstream).unwrap(),
            UNIFIED_SELF_CONTEXT_PATH.into(),
        )
        .unwrap(),
    )
    .router();
    let request = Request::builder()
        .method("GET")
        .uri(UNIFIED_SELF_CONTEXT_PATH)
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap();
    expect_single_unknown(reads, request, server).await;
}
