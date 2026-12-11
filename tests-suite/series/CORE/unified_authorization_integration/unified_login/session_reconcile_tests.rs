//! Read-only session recovery through real Gateway and Identity adapters.
use super::*;
use astral_common::unified_login_transport::{
    UNIFIED_ISSUE_RECONCILE_PATH, UNIFIED_SESSION_RECONCILE_PATH,
};
use axum::{body::Body, http::Request};
use tower::ServiceExt;

#[tokio::test]
#[ignore = "requires a fresh guarded MySQL 8 schema with session and credential migrations"]
async fn session_reconcile_requires_exact_operation_and_intact_invalidation() {
    let f = fixture().await;
    let target = CandidateIdentity {
        user_card_id: id(),
        ..f.identity
    };
    insert_card(&f.pool, target).await;
    let issue_op = id();
    let initial = f
        .service
        .issue(
            issue_op,
            &f.login,
            f.password.clone(),
            f.identity.user_card_id,
        )
        .await
        .unwrap();
    let server = http(f.service.clone()).await;
    let client = reqwest::Client::new();
    let url = format!("{}{}", server.base, UNIFIED_SESSION_RECONCILE_PATH);
    let issue_url = format!("{}{}", server.base, UNIFIED_ISSUE_RECONCILE_PATH);
    let issue_body = serde_json::json!({"operationId":issue_op,"loginName":f.login,"password":f.password,"userCardId":f.identity.user_card_id});
    let response = client
        .post(&issue_url)
        .json(&issue_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let issued: serde_json::Value = response.json().await.unwrap();
    assert_eq!(issued["accessToken"], initial.access_token());
    assert_eq!(issued["refreshToken"], initial.refresh_token());
    let stray_issue_access = id();
    let inserted = sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) SELECT ?,session_id,family_id,?,1,'ACTIVE',UNIX_TIMESTAMP()+3600 FROM unified_auth_session_issue WHERE operation_id=?")
        .bind(stray_issue_access.as_bytes().as_slice())
        .bind([82u8; 32].as_slice())
        .bind(issue_op.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    assert_eq!(inserted.rows_affected(), 1);
    assert_eq!(
        client
            .post(&issue_url)
            .json(&issue_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("DELETE FROM unified_auth_access_token WHERE token_id=?")
        .bind(stray_issue_access.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let mut unknown_issue = issue_body.clone();
    let unknown_issue_id = id();
    unknown_issue["operationId"] = serde_json::json!(unknown_issue_id);
    assert_eq!(
        client
            .post(&issue_url)
            .json(&unknown_issue)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let absent:i64=sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_session_operation_key WHERE operation_id=?")
        .bind(unknown_issue_id.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(absent, 0);
    let mut wrong_password = issue_body.clone();
    wrong_password["password"] = serde_json::json!("wrong-test-password");
    assert_eq!(
        client
            .post(&issue_url)
            .json(&wrong_password)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let mut wrong_card = issue_body.clone();
    wrong_card["userCardId"] = serde_json::json!(target.user_card_id);
    assert_eq!(
        client
            .post(&issue_url)
            .json(&wrong_card)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let direct_issue = Arc::new(
        UnifiedLoginHttp::new(f.service.clone(), vec![42; 32], "test-region".into(), None).unwrap(),
    )
    .router();
    let direct_request = Request::builder()
        .method("POST")
        .uri(UNIFIED_ISSUE_RECONCILE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&issue_body).unwrap()))
        .unwrap();
    assert_eq!(
        direct_issue.oneshot(direct_request).await.unwrap().status(),
        axum::http::StatusCode::UNAUTHORIZED
    );
    let missing = id();
    let missing_body = serde_json::json!({"kind":"REFRESH","operationId":missing,"refreshToken":initial.refresh_token()});
    assert_eq!(
        client
            .post(&url)
            .json(&missing_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let keys:i64=sqlx::query_scalar("SELECT CAST(COUNT(*) AS SIGNED) FROM unified_auth_session_operation_key WHERE operation_id=?")
        .bind(missing.as_bytes().as_slice()).fetch_one(&f.pool).await.unwrap();
    assert_eq!(keys, 0);

    let refresh_op = id();
    let refreshed = f
        .service
        .refresh_session(
            refresh_op,
            initial.refresh_token(),
            &test_fence_context(refresh_op),
        )
        .await
        .unwrap();
    assert_eq!(
        client
            .post(&issue_url)
            .json(&issue_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let refresh_body = serde_json::json!({"kind":"REFRESH","operationId":refresh_op,"refreshToken":initial.refresh_token()});
    let response = client.post(&url).json(&refresh_body).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let recovered: serde_json::Value = response.json().await.unwrap();
    assert_eq!(recovered["accessToken"], refreshed.access_token());
    assert_eq!(recovered["refreshToken"], refreshed.refresh_token());

    // A second active access token in the same family makes the committed
    // source state ambiguous even when the rotation receipt is intact.
    let stray_access = id();
    let inserted = sqlx::query("INSERT INTO unified_auth_access_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) SELECT ?,session_id,family_id,?,1,'ACTIVE',UNIX_TIMESTAMP()+3600 FROM unified_auth_session_rotation WHERE operation_id=?")
        .bind(stray_access.as_bytes().as_slice())
        .bind([83u8; 32].as_slice())
        .bind(refresh_op.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    assert_eq!(inserted.rows_affected(), 1);
    assert_eq!(
        client
            .post(&url)
            .json(&refresh_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("DELETE FROM unified_auth_access_token WHERE token_id=?")
        .bind(stray_access.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();

    let wrong = astral_mq::unified_session_fence::SessionFenceContext::new(
        "other-region".into(),
        refresh_op.to_string(),
    )
    .unwrap();
    assert!(matches!(
        f.service
            .reconcile_refresh(refresh_op, initial.refresh_token(), &wrong)
            .await,
        Err(UnifiedLoginError::Unknown)
    ));

    let original: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_sha256 FROM unified_auth_session_rotation_outbox WHERE operation_id=?",
    )
    .bind(refresh_op.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_sha256=? WHERE operation_id=?",
    )
    .bind([77u8; 32].as_slice())
    .bind(refresh_op.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        client
            .post(&url)
            .json(&refresh_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_sha256=? WHERE operation_id=?",
    )
    .bind(&original)
    .bind(refresh_op.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let original_wire: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_envelope FROM unified_auth_session_rotation_outbox WHERE operation_id=?",
    )
    .bind(refresh_op.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_envelope=? WHERE operation_id=?",
    )
    .bind(b"corrupt-test-envelope".as_slice())
    .bind(refresh_op.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        client
            .post(&url)
            .json(&refresh_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_envelope=? WHERE operation_id=?",
    )
    .bind(&original_wire)
    .bind(refresh_op.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let original_intent: Vec<u8> = sqlx::query_scalar(
        "SELECT intent_digest FROM unified_auth_session_rotation WHERE operation_id=?",
    )
    .bind(refresh_op.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE unified_auth_session_rotation SET intent_digest=? WHERE operation_id=?")
        .bind([78u8; 32].as_slice())
        .bind(refresh_op.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        client
            .post(&url)
            .json(&refresh_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("UPDATE unified_auth_session_rotation SET intent_digest=? WHERE operation_id=?")
        .bind(&original_intent)
        .bind(refresh_op.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();

    let switch_op = id();
    let switched = f
        .service
        .switch_session(
            switch_op,
            refreshed.refresh_token(),
            target.user_card_id,
            target.tenant_id,
            &test_fence_context(switch_op),
        )
        .await
        .unwrap();
    let switch_body = serde_json::json!({"kind":"SWITCH","operationId":switch_op,"refreshToken":refreshed.refresh_token(),
        "targetUserCardId":target.user_card_id,"targetTenantId":target.tenant_id});
    let response = client.post(&url).json(&switch_body).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let recovered: serde_json::Value = response.json().await.unwrap();
    assert_eq!(recovered["accessToken"], switched.access_token());
    assert_eq!(recovered["refreshToken"], switched.refresh_token());
    let mut wrong_target = switch_body.clone();
    wrong_target["targetUserCardId"] = serde_json::json!(id());
    assert_eq!(
        client
            .post(&url)
            .json(&wrong_target)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );

    let logout_op = id();
    f.service
        .logout(
            logout_op,
            switched.refresh_token(),
            &test_fence_context(logout_op),
        )
        .await
        .unwrap();
    let logout_body = serde_json::json!({"kind":"LOGOUT","operationId":logout_op,"refreshToken":switched.refresh_token()});
    let response = client.post(&url).json(&logout_body).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["status"],
        "RECONCILED"
    );
    // Logout left no active refresh credential, so an unexpected active row
    // must prevent the read-only receipt from claiming complete revocation.
    let stray_refresh = id();
    let inserted = sqlx::query("INSERT INTO unified_auth_refresh_token (token_id,session_id,family_id,token_digest,generation,token_state,expires_at) SELECT ?,session_id,family_id,?,1,'ACTIVE',UNIX_TIMESTAMP()+3600 FROM unified_auth_session_rotation WHERE operation_id=?")
        .bind(stray_refresh.as_bytes().as_slice())
        .bind([84u8; 32].as_slice())
        .bind(logout_op.as_bytes().as_slice())
        .execute(&f.pool).await.unwrap();
    assert_eq!(inserted.rows_affected(), 1);
    assert_eq!(
        client
            .post(&url)
            .json(&logout_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("DELETE FROM unified_auth_refresh_token WHERE token_id=?")
        .bind(stray_refresh.as_bytes().as_slice())
        .execute(&f.pool)
        .await
        .unwrap();
    let original: Vec<u8> = sqlx::query_scalar(
        "SELECT wire_sha256 FROM unified_auth_session_rotation_outbox WHERE operation_id=?",
    )
    .bind(logout_op.as_bytes().as_slice())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_sha256=? WHERE operation_id=?",
    )
    .bind([79u8; 32].as_slice())
    .bind(logout_op.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        client
            .post(&url)
            .json(&logout_body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query(
        "UPDATE unified_auth_session_rotation_outbox SET wire_sha256=? WHERE operation_id=?",
    )
    .bind(&original)
    .bind(logout_op.as_bytes().as_slice())
    .execute(&f.pool)
    .await
    .unwrap();
    let mut unexpected = logout_body.clone();
    unexpected["targetTenantId"] = serde_json::json!(target.tenant_id);
    assert_eq!(
        client
            .post(&url)
            .json(&unexpected)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    let direct = Arc::new(
        UnifiedLoginHttp::new(f.service.clone(), vec![42; 32], "test-region".into(), None).unwrap(),
    )
    .router();
    let request = Request::builder()
        .method("POST")
        .uri(UNIFIED_SESSION_RECONCILE_PATH)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&logout_body).unwrap()))
        .unwrap();
    assert_eq!(
        direct.oneshot(request).await.unwrap().status(),
        axum::http::StatusCode::UNAUTHORIZED
    );
}
