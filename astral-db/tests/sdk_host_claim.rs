//! Explicitly ignored: ZCode may run this only against a run-owned MySQL
//! namespace provisioned with the reviewed SDK host migration.

use std::{net::IpAddr, str::FromStr, sync::Arc, time::Duration};

use astral_db::{
    sdk_host_claim::{SdkHostClaim, SdkHostClaimError, SdkHostClaimStore},
    UnifiedDatabaseAuthority,
};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires preprovisioned run-owned MySQL host claim namespace through loopback"]
async fn concurrent_claims_and_reopen_preserve_exact_original_identity() {
    assert_eq!(
        std::env::var("RUST_INTEGRATION_REQUIRED").as_deref(),
        Ok("1")
    );
    let database = std::env::var("ASTRAL_UNIFIED_DATABASE_NAME").unwrap();
    assert!(database.starts_with("astral_rehearsal_") && database.len() <= 64);
    let app_id = std::env::var("ASTRAL_SDK_HOST_TEST_APP_ID").unwrap();
    let server_id = std::env::var("ASTRAL_UNIFIED_DATABASE_SERVER_ID")
        .unwrap()
        .parse()
        .unwrap();
    let url = std::env::var("ASTRAL_UNIFIED_DATABASE_URL").unwrap();
    assert!(!url.contains('?') && !url.contains('#'));
    let options = MySqlConnectOptions::from_str(&url).unwrap();
    let host = options.get_host();
    assert!(host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
    let authority = UnifiedDatabaseAuthority::new(server_id, database).unwrap();
    let pool = MySqlPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .unwrap();
    let store = Arc::new(
        SdkHostClaimStore::open(
            pool.clone(),
            authority.clone(),
            app_id.clone(),
            Duration::from_secs(20),
        )
        .await
        .unwrap(),
    );
    let claim = SdkHostClaim {
        app_id: app_id.clone(),
        operation_id: format!("op_{}", Uuid::new_v4().simple()),
        operation_digest: [1; 32],
        request_digest: [2; 32],
    };
    let (left, right) = tokio::join!(store.claim_once(&claim), store.claim_once(&claim));
    assert!(matches!(
        (&left, &right),
        (Ok(_), Err(SdkHostClaimError::Duplicate)) | (Err(SdkHostClaimError::Duplicate), Ok(_))
    ));
    let mut conflicting = claim.clone();
    conflicting.request_digest = [3; 32];
    assert!(matches!(
        store.claim_once(&conflicting).await,
        Err(SdkHostClaimError::Conflict)
    ));
    drop(store);
    let reopened =
        SdkHostClaimStore::open(pool.clone(), authority, app_id, Duration::from_secs(20))
            .await
            .unwrap();
    assert_eq!(reopened.load(&claim.operation_id).await.unwrap(), claim);
    assert!(matches!(
        reopened
            .load(&format!("op_{}", Uuid::new_v4().simple()))
            .await,
        Err(SdkHostClaimError::Unknown)
    ));
    pool.close().await;
}
