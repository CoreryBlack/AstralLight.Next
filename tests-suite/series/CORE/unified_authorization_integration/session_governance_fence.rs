//! Exercise the actual rotation writer against the shared access-session lock.

use astral_common::unified_gateway::{
    sign_unified_gateway_context, unified_gateway_body_digest, verify_unified_gateway_context,
    ObservedGatewayRequest, UnifiedGatewayContext,
};
use astral_db::unified_session_candidate::lock_access_session_candidate;

use super::*;

#[tokio::test]
#[ignore = "requires explicitly guarded, run-owned MySQL 8 schema"]
async fn actual_rotation_waits_for_access_lock_and_fences_the_old_context() {
    let f = fixture().await;
    let prepared = prepared(&f, f.target, id()).await;
    let expires_at: i64 =
        sqlx::query_scalar("SELECT expires_at FROM unified_auth_access_token WHERE token_id=?")
            .bind(f.old_access.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    let now = jsonwebtoken::get_current_timestamp() as i64;
    let context = UnifiedGatewayContext {
        identity: f.source,
        session_id: f.session,
        session_generation: NonZeroU64::new(8).unwrap(),
        session_epoch: NonZeroU64::new(9).unwrap(),
        token_id: f.old_access,
        family_id: f.family,
        token_expires_at: expires_at,
        token_digest: Sha256::digest(f.old_access.as_bytes()).into(),
        audience: "trustgraph".into(),
        method: "GET".into(),
        path_and_query: "/main/api/v1/test".into(),
        body_digest: unified_gateway_body_digest(b""),
        operation_id: None,
        issued_at_ms: now * 1000,
    };
    let signature = sign_unified_gateway_context(&[42; 32], &context).unwrap();
    let observed = ObservedGatewayRequest {
        audience: &context.audience,
        method: &context.method,
        path_and_query: &context.path_and_query,
        body: b"",
        operation_id: None,
    };
    let gateway = verify_unified_gateway_context(
        &[42; 32],
        context.clone(),
        &signature,
        &observed,
        now * 1000,
        30_000,
        1024,
    )
    .unwrap();
    let mut tx = f.pool.begin().await.unwrap();
    let locked = lock_access_session_candidate(&mut tx, &f.authority, &gateway, now, DEADLINE)
        .await
        .unwrap();
    assert_eq!(locked.dependency().coverage, CaptureCoverage::Unknown);

    let rotation = commit_session_rotation(
        &f.pool,
        &f.authority,
        &f.refresh,
        &prepared,
        &f.context,
        DEADLINE,
    );
    let observe_and_release = async {
        let waited = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE 'SELECT LEFT(family_id,17)%unified_auth_session_family%FOR UPDATE'",
                )
                .fetch_one(&f.pool)
                .await
                .unwrap();
                if count > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .is_ok();
        tx.rollback().await.unwrap();
        waited
    };
    let (result, waited) = tokio::join!(rotation, observe_and_release);
    assert!(waited, "rotation did not reach the held family lock");
    assert!(result.unwrap().matches(&f.authority, &prepared, &f.context));
    let mut tx = f.pool.begin().await.unwrap();
    assert!(
        lock_access_session_candidate(&mut tx, &f.authority, &gateway, now, DEADLINE)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    let state: Vec<u8> =
        sqlx::query_scalar("SELECT token_state FROM unified_auth_access_token WHERE token_id=?")
            .bind(f.old_access.as_bytes().as_slice())
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(state, b"REVOKED");
}
